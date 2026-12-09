/*
 * Silent Auth SAS — Restlink (Ethiopia).
 * micro-jainslee application. Java 25. R&D only — never production.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */

package et.restlink.sas.oauth;

import et.restlink.sas.id.PhoneNumberNormalizer;
import et.restlink.sas.security.RequestValidator;

import io.vertx.core.http.HttpServerRequest;
import io.vertx.core.net.SocketAddress;

import jakarta.inject.Inject;
import jakarta.ws.rs.GET;
import jakarta.ws.rs.HeaderParam;
import jakarta.ws.rs.Path;
import jakarta.ws.rs.Produces;
import jakarta.ws.rs.QueryParam;
import jakarta.ws.rs.core.Context;
import jakarta.ws.rs.core.MediaType;
import jakarta.ws.rs.core.Response;
import jakarta.ws.rs.core.UriBuilder;

import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.eclipse.microprofile.config.inject.ConfigProperty;

import java.net.URI;
import java.util.List;
import java.util.Map;
import java.util.Optional;

/**
 * OIDC authorization endpoint ({@code GET /authorize}) — the front-channel leg of the
 * Authorization Code flow CAMARA Number Verification uses.
 *
 * <h2>Sequence</h2>
 * <pre>
 *  device ──(cellular)── GET /authorize?response_type=code&amp;client_id&amp;redirect_uri
 *                                  &amp;scope&amp;state&amp;nonce&amp;code_challenge&amp;code_challenge_method=S256
 *                                  &amp;prompt=none   (login/consent/select_account → *_required)
 *     SAS: client + exact redirect_uri check ─► PKCE present ─► scope policy
 *          ─► network-based authentication: source IP:port:now ─► Resolver ─► one MSISDN
 *             (or login_hint=operatortoken:&lt;tk&gt; for the TS.43 / Wi-Fi path — only when
 *              sas.oauth.authorize.operatortoken-hint-enabled; off in production)
 *  ◄── 302 redirect_uri?code=&lt;one-time&gt;&amp;state&amp;iss
 *  client backend ── POST /token grant_type=authorization_code + code_verifier + client auth
 * </pre>
 *
 * <h2>Error handling (RFC 6749 §4.1.2.1)</h2>
 * An unknown client or a redirect URI that is not registered verbatim is answered
 * directly with {@code 400} — never redirected, so the endpoint cannot be turned into
 * an open redirector. Every later failure redirects back with {@code error} and the
 * caller's {@code state}.
 *
 * <h2>Issuer identification (RFC 9207)</h2>
 * Every redirect to the client — the success response and every error response —
 * carries {@code iss}, byte-for-byte the {@code issuer} of this server's discovery
 * document (RFC 9207 §2; the client compares it by simple string comparison, §2.4).
 * Discovery advertises {@code authorization_response_iss_parameter_supported} (§3).
 * It is the issuer-identification mix-up defence of RFC 9700 §4.4.2.1. The direct
 * {@code 400} answers above are not authorization responses and carry no {@code iss}.
 *
 * <h2>Source address</h2>
 * The subscriber is identified from the <em>connection</em> source (the post-CGNAT
 * public address and port the network sees). {@code X-Sas-Src-Ip/Port} are honoured
 * only when {@code sas.oauth.authorize.trust-src-header=true}, i.e. behind an edge
 * proxy that overwrites them; trusting them otherwise would let any caller claim any
 * subscriber's address.
 */
@Path(OAuthMetadataService.AUTHORIZATION_PATH)
public class AuthorizeResource {

    private static final Logger LOG = LogManager.getLogger(AuthorizeResource.class);

    /** RFC 8176 has no value for network-based (bearer IP) authentication; the SAS
     *  resource servers accept {@code mno} as mobile-network authentication. */
    public static final List<String> AMR_NETWORK = AuthMethods.NETWORK;

    @Inject
    OAuthClientRegistry registry;

    @Inject
    AuthorizationRequestService networkAuth;

    @Inject
    AuthorizationCodeService codes;

    @Inject
    IdentityAnchor operatorAnchor;

    /** Source of the discovery {@code issuer}, echoed as {@code iss} (RFC 9207 §2). */
    @Inject
    OAuthMetadataService metadata;

    @Inject
    @ConfigProperty(name = "sas.oauth.authorize.trust-src-header", defaultValue = "false")
    boolean trustSrcHeader;

    /**
     * Whether {@code login_hint=operatortoken:<tk>} is accepted here (audit proposal P12).
     * On this front-channel endpoint the token is carried by the device in a URL, where
     * browser history, referrers and the redirect chain can see it; the backend forms
     * (CIBA {@code login_hint}, the JWT bearer grant {@code sub}) keep it off the device.
     * Lab: on. Production: off (preflight PRO-41). Default off — fail closed.
     */
    @Inject
    @ConfigProperty(name = "sas.oauth.authorize.operatortoken-hint-enabled", defaultValue = "false")
    boolean operatorTokenHintEnabled;

    static final String OPERATOR_TOKEN_HINT_REFUSED = "operatortoken login_hint is not accepted on "
            + "/authorize; present the token from the backend (CIBA or the JWT bearer grant)";

    @GET
    @Produces(MediaType.APPLICATION_JSON)
    public Response authorize(@QueryParam("response_type") String responseType,
                              @QueryParam("client_id") String clientId,
                              @QueryParam("redirect_uri") String redirectUri,
                              @QueryParam("scope") String scope,
                              @QueryParam("state") String state,
                              @QueryParam("nonce") String nonce,
                              @QueryParam("code_challenge") String codeChallenge,
                              @QueryParam("code_challenge_method") String codeChallengeMethod,
                              @QueryParam("login_hint") String loginHint,
                              @QueryParam("prompt") String prompt,
                              @HeaderParam("X-Sas-Src-Ip") String srcIpHeader,
                              @HeaderParam("X-Sas-Src-Port") String srcPortHeader,
                              @Context HttpServerRequest request) {
        // 1-2. Client and redirect URI — failures here are NOT redirected.
        Optional<OAuthClient> found = registry == null ? Optional.empty() : registry.find(clientId);
        if (found.isEmpty()) {
            return direct("invalid_request", "unknown client_id");
        }
        OAuthClient client = found.get();
        if (redirectUri == null || !client.redirectUris().contains(redirectUri)) {
            return direct("invalid_request", "redirect_uri is not registered for this client");
        }

        try {
            // 3. Protocol checks — failures redirect with error + state.
            if (!"code".equals(responseType)) {
                return redirectError(redirectUri, state, "unsupported_response_type",
                        "only response_type=code is supported");
            }
            client.authorizeGrant(TokenResource.AUTHORIZATION_CODE_GRANT_TYPE);
            if (!"S256".equals(codeChallengeMethod) || !AuthorizationCodeService.validChallenge(codeChallenge)) {
                return redirectError(redirectUri, state, "invalid_request",
                        "PKCE with code_challenge_method=S256 is required");
            }
            OAuthScopePolicy.ScopeGrant grant = OAuthScopePolicy.parse(scope);
            client.authorizeScope(grant, false);
            String interaction = interactionError(prompt);
            if (interaction != null) {
                return redirectError(redirectUri, state, interaction,
                        "this authorization server authenticates silently only (prompt=none)");
            }

            // 4. Authenticate the subscriber.
            String msisdn;
            List<String> amr;
            if (!operatorTokenHintEnabled && operatorTokenShaped(loginHint)) {
                // Refused on the prefix alone: the token is not parsed, redeemed or logged.
                LOG.info("[SAS] /authorize refused a device-carried operator token for client {}",
                        client.clientId());
                return redirectError(redirectUri, state, "invalid_request", OPERATOR_TOKEN_HINT_REFUSED);
            }
            String operatorToken = IdentityAnchor.parseLoginHint(loginHint);
            if (operatorToken != null) {
                IdentityAnchor.OperatorBinding binding = operatorAnchor == null ? null
                        : operatorAnchor.resolveOperatorToken(operatorToken);
                if (binding == null || binding.msisdn() == null) {
                    return redirectError(redirectUri, state, "access_denied",
                            "operator token is invalid, expired or already used");
                }
                msisdn = binding.msisdn();
                amr = AuthMethods.SIM;
            } else if (loginHint != null && !loginHint.isBlank()) {
                return redirectError(redirectUri, state, "invalid_request",
                        "login_hint must be operatortoken:<token> or absent");
            } else {
                Source source = source(srcIpHeader, srcPortHeader, request);
                IdentityAnchor.OperatorBinding binding =
                        networkAuth.resolveNetworkAnchor(source.ip(), source.port());
                msisdn = binding.msisdn();
                amr = AMR_NETWORK;
            }
            String e164 = PhoneNumberNormalizer.toE164(msisdn).orElse(null);
            if (e164 == null) {
                return redirectError(redirectUri, state, "access_denied",
                        "authenticated identity is not an E.164 subscriber");
            }

            // 5. Issue the code.
            String code = codes.mint(client.clientId(), redirectUri, grant.responseScopes(),
                    grant.openid(), e164, codeChallenge, nonce, amr);
            LOG.info("[SAS] /authorize issued a code for client {} ({} auth)", client.clientId(),
                    amr.isEmpty() ? "operator-token" : "network");
            UriBuilder target = UriBuilder.fromUri(redirectUri).queryParam("code", code);
            if (state != null) {
                target.queryParam("state", state);
            }
            target.queryParam("iss", issuer());
            return Response.status(Response.Status.FOUND).location(target.build()).build();
        } catch (OAuthException e) {
            LOG.warn("[SAS] /authorize refused for client {}: {} ({})", clientId, e.error(), e.getMessage());
            return redirectError(redirectUri, state, e.error(), e.getMessage());
        }
    }

    /**
     * OIDC Core §3.1.2.1 {@code prompt}. Number Verification authenticates without
     * any page, so {@code none} (or no prompt) is served. A value asking for a page
     * gets the OIDC error that says "interaction needed" (§3.1.2.6), and {@code none}
     * combined with anything else is malformed. Returns null when the request may
     * proceed silently.
     */
    static String interactionError(String prompt) {
        if (prompt == null || prompt.isBlank()) {
            return null;
        }
        java.util.Set<String> values = new java.util.LinkedHashSet<>(
                java.util.Arrays.asList(prompt.trim().split("\\s+")));
        if (values.contains("none")) {
            return values.size() == 1 ? null : "invalid_request";
        }
        if (values.contains("login")) {
            return "login_required";
        }
        if (values.contains("consent")) {
            return "consent_required";
        }
        if (values.contains("select_account")) {
            return "account_selection_required";
        }
        return "invalid_request";
    }

    /** True when the hint names the {@code operatortoken:} scheme (case-insensitive). */
    static boolean operatorTokenShaped(String loginHint) {
        if (loginHint == null) {
            return false;
        }
        String hint = loginHint.trim();
        String prefix = IdentityAnchor.OPERATOR_SCHEME_PREFIX;
        return hint.regionMatches(true, 0, prefix, 0, prefix.length());
    }

    record Source(String ip, int port) {}

    Source source(String ipHeader, String portHeader, HttpServerRequest request) {
        if (trustSrcHeader && ipHeader != null && !ipHeader.isBlank()) {
            return new Source(ipHeader.trim(), parsePort(portHeader));
        }
        SocketAddress remote = request == null ? null : request.remoteAddress();
        if (remote == null || remote.hostAddress() == null) {
            throw OAuthException.accessDenied("connection source address is unavailable");
        }
        return new Source(remote.hostAddress(), remote.port());
    }

    private static int parsePort(String raw) {
        if (raw == null || raw.isBlank()) {
            return 0;
        }
        try {
            int p = Integer.parseInt(raw.trim());
            return p < 0 || p > 65535 ? 0 : p;
        } catch (NumberFormatException e) {
            return 0;
        }
    }

    private static Response direct(String error, String description) {
        return Response.status(Response.Status.BAD_REQUEST)
                .type(MediaType.APPLICATION_JSON)
                .entity(Map.of("error", error, "error_description", description))
                .build();
    }

    /**
     * The value of {@code iss} on every authorization response: exactly the
     * discovery document's {@code issuer} (RFC 9207 §2), from the same source the
     * discovery resource reads, so the two can never drift apart.
     */
    String issuer() {
        return metadata == null ? AccessTokenService.ISSUER : metadata.issuer();
    }

    private Response redirectError(String redirectUri, String state, String error,
                                   String description) {
        UriBuilder target = UriBuilder.fromUri(URI.create(redirectUri))
                .queryParam("error", error)
                .queryParam("error_description", description);
        if (state != null) {
            target.queryParam("state", state);
        }
        // RFC 9207 §2: error responses carry iss as well.
        target.queryParam("iss", issuer());
        return Response.status(Response.Status.FOUND).location(target.build()).build();
    }
}
