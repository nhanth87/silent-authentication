/*
 * HSS / 3GPP AAA simulator for the Silent Auth SAS lab (Restlink, Ethiopia).
 * Java 25. R&D only — never production.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */

package et.restlink.testapp.diameter;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;

import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;

import com.mobius.software.telco.protocols.diameter.AsyncCallback;
import com.mobius.software.telco.protocols.diameter.app.ServerAuthSessionStateless;
import com.mobius.software.telco.protocols.diameter.app.swx.AvpFactory;
import com.mobius.software.telco.protocols.diameter.app.swx.MessageFactory;
import com.mobius.software.telco.protocols.diameter.commands.DiameterRequest;
import com.mobius.software.telco.protocols.diameter.commands.swx.MultimediaAuthAnswer;
import com.mobius.software.telco.protocols.diameter.commands.swx.MultimediaAuthRequest;
import com.mobius.software.telco.protocols.diameter.commands.swx.PushProfileAnswer;
import com.mobius.software.telco.protocols.diameter.commands.swx.PushProfileRequest;
import com.mobius.software.telco.protocols.diameter.commands.swx.SwxAnswer;
import com.mobius.software.telco.protocols.diameter.commands.swx.SwxRequest;
import com.mobius.software.telco.protocols.diameter.commands.swx.ServerAssignmentAnswer;
import com.mobius.software.telco.protocols.diameter.commands.swx.ServerAssignmentRequest;
import com.mobius.software.telco.protocols.diameter.exceptions.DiameterException;
import com.mobius.software.telco.protocols.diameter.impl.primitives.creditcontrol.SubscriptionIdImpl;
import com.mobius.software.telco.protocols.diameter.impl.primitives.swx.Non3GPPUserDataImpl;
import com.mobius.software.telco.protocols.diameter.primitives.cxdx.SIPAuthDataItem;
import com.mobius.software.telco.protocols.diameter.primitives.creditcontrol.SubscriptionIdTypeEnum;
import com.mobius.software.telco.protocols.diameter.primitives.swx.Non3GPPUserData;

import io.netty.buffer.Unpooled;

import et.restlink.testapp.HssSimulator;
import et.restlink.testapp.MessageLog;
import et.restlink.testapp.SubscriberState;

/**
 * SWx server side (TS 29.273): MAR to MAA (§6.2.2), SAR to SAA (§6.3.2),
 * PPR to PPA (§6.6.2).
 *
 * <p>Answer policy mirrors {@link S6aHandler} (errors ride the base
 * Result-Code; corsac forbids Experimental-Result on these answers): unknown
 * user 5001, detached UE 5421 (DIAMETER_ERROR_USER_NO_NON_3GPP_SUBSCRIPTION
 * shares the 5421 value), zero vectors = success MAA with no
 * SIP-Auth-Data-Item (SAS fails closed on the empty set), otherwise real
 * EAP-AKA items — MILENAGE quintuplets from the subscriber's K/OPc/SQN, laid
 * out as TS 29.273 table 8.1.2.1.1/5 says — honouring the same vector-count
 * state as S6a. A MAR that reports a synchronisation failure (SIP-Authorization
 * = RAND||AUTS, table 8.1.2.1.1/3) resynchronises the sequence number first; an
 * AUTS that does not verify, a malformed value or a scheme this simulator does
 * not derive keys for (EAP-AKA') gets DIAMETER_UNABLE_TO_COMPLY and no
 * authentication information (clause 8.1.2.1.2). A non-empty MAA also stamps the
 * subscriber's lastEapAuthSuccess timestamp.</p>
 */
final class SwxHandler implements com.mobius.software.telco.protocols.diameter.app.swx.ServerListener {

    private static final Logger LOG = LogManager.getLogger(SwxHandler.class);

    static final String EAP_AKA_SCHEME = "EAP-AKA";
    static final long UNABLE_TO_COMPLY =
            com.mobius.software.telco.protocols.diameter.ResultCodes.DIAMETER_UNABLE_TO_COMPLY;
    static final String AAA_SERVER_NAME = "aaa.restlink.et";

    private final HssSimulator hss;

    /** RAND and AUTN are 16 octets each, AUTS is 14 (3GPP TS 33.102 clauses 6.3.2, 6.3.3, 6.3.7). */
    private static final int RAND_LEN = 16;
    private static final int AUTS_LEN = 14;

    /**
     * SIP-Authenticate of an answer item: RAND followed by AUTN, binary (3GPP TS 29.273
     * table 8.1.2.1.1/5).
     *
     * @param quintuplet {@code {RAND, XRES, CK, IK, AUTN}}
     */
    static byte[] challenge(byte[][] quintuplet) {
        byte[] out = new byte[quintuplet[0].length + quintuplet[4].length];
        System.arraycopy(quintuplet[0], 0, out, 0, quintuplet[0].length);
        System.arraycopy(quintuplet[4], 0, out, quintuplet[0].length, quintuplet[4].length);
        return out;
    }

    /**
     * SIP-Authorization of a request that reports a synchronisation failure: Rand as sent to
     * the terminal followed by auts as received from it, binary (3GPP TS 29.273 table
     * 8.1.2.1.1/3).
     *
     * @return {@code {RAND, AUTS}}, or {@code null} when the value is not exactly 16 + 14
     *         octets — the caller then refuses the request instead of guessing
     */
    static byte[][] resyncParts(byte[] sipAuthorization) {
        if (sipAuthorization == null || sipAuthorization.length != RAND_LEN + AUTS_LEN) {
            return null;
        }
        return new byte[][] {
            java.util.Arrays.copyOfRange(sipAuthorization, 0, RAND_LEN),
            java.util.Arrays.copyOfRange(sipAuthorization, RAND_LEN, RAND_LEN + AUTS_LEN)};
    }
    private final MessageFactory messages;
    private final AvpFactory avps;

    SwxHandler(HssSimulator hss, MessageFactory messages, AvpFactory avps) {
        this.hss = hss;
        this.messages = messages;
        this.avps = avps;
    }

    @Override
    public void onInitialRequest(SwxRequest request,
            ServerAuthSessionStateless<SwxAnswer> session, String linkID,
            AsyncCallback callback) {
        try {
            SwxAnswer answer = build(request);
            session.sendInitialAnswer(answer, callback);
        } catch (Exception e) {
            LOG.warn("SWx handler failure on {} — fail-safe {} answer",
                    request.getClass().getSimpleName(), Answers.UNABLE_TO_DELIVER, e);
            try {
                session.sendInitialAnswer(unableToDeliver(request), callback);
            } catch (Exception fatal) {
                LOG.error("SWx fail-safe answer failed", fatal);
                callback.onError(new DiameterException("handler failure", null,
                        Answers.UNABLE_TO_DELIVER, null));
            }
        }
    }

    private SwxAnswer build(SwxRequest request) throws Exception {
        if (request instanceof MultimediaAuthRequest mar) {
            return onMar(mar);
        }
        if (request instanceof ServerAssignmentRequest sar) {
            return onSar(sar);
        }
        if (request instanceof PushProfileRequest ppr) {
            return onPpr(ppr);
        }
        throw new IllegalStateException("unsupported SWx command " + request.getClass().getName());
    }

    private MultimediaAuthAnswer onMar(MultimediaAuthRequest mar) throws Exception {
        String username = Answers.usernameOf(mar);
        SIPAuthDataItem requested = mar.getSIPAuthDataItem();
        String scheme = requested == null || requested.getSIPAuthenticationScheme() == null
                ? EAP_AKA_SCHEME : requested.getSIPAuthenticationScheme().trim();
        byte[] resyncValue = requested == null ? null : bytes(requested.getSIPAuthorization());
        Answers.received(hss, "MAR", mar, "user=" + username + " scheme-request=" + scheme
                + (resyncValue == null ? "" : " synchronization-failure"));
        SubscriberState state = hss.find(username).orElse(null);
        long resultCode = state == null ? Answers.ER_USER_UNKNOWN
                : !state.attached() ? Answers.ER_NO_SUBSCRIPTION : Answers.SUCCESS;
        if (resultCode != Answers.SUCCESS) {
            sent("MAA", mar, Long.toString(resultCode),
                    state == null ? "user unknown" : "user detached");
            return answer(mar, resultCode, username);
        }
        if (!EAP_AKA_SCHEME.equals(scheme)) {
            // EAP-AKA' needs CK' and IK' (3GPP TS 29.273 clause 8.2.3.10/8.2.3.11); this
            // simulator derives neither, and plain CK/IK under that label would be a lie.
            return unableToComply(mar, username, "scheme " + scheme + " not simulated");
        }
        String resyncNote = "";
        if (resyncValue != null) {
            // 3GPP TS 29.273 clause 8.1.2.1.2 step 8: process AUTS, then return vectors.
            byte[][] parts = resyncParts(resyncValue);
            SubscriberState.Resync outcome = parts == null
                    ? SubscriberState.Resync.REJECTED : state.resynchronise(parts[0], parts[1]);
            if (outcome == SubscriberState.Resync.REJECTED) {
                return unableToComply(mar, username, parts == null
                        ? "SIP-Authorization is not RAND||AUTS (30 octets)" : "AUTS did not verify");
            }
            resyncNote = " resync=" + outcome;
        }
        long wanted = mar.getSIPNumberAuthItems() == null ? 1L : mar.getSIPNumberAuthItems();
        int count = (int) Math.max(0L, Math.min(wanted, state.authVectorsAvailable()));
        MultimediaAuthAnswer maa = answer(mar, Answers.SUCCESS, username);
        // 3GPP TS 29.273 table 8.1.2.1.1/4: the item count is present on success, the items
        // only when it is not zero. The SAS fails closed on the empty set.
        maa.setSIPNumberAuthItems((long) count);
        if (count > 0) {
            maa.setSIPAuthDataItem(mintItems(state, count));
            state.markEapAuthSuccess(System.currentTimeMillis());
        }
        sent("MAA", mar, Long.toString(Answers.SUCCESS), "items=" + count + resyncNote);
        return maa;
    }

    private MultimediaAuthAnswer answer(MultimediaAuthRequest mar, long resultCode, String username)
            throws Exception {
        return messages.createMultimediaAuthAnswer(mar, mar.getHopByHopIdentifier(),
                mar.getEndToEndIdentifier(), resultCode, username);
    }

    /**
     * 3GPP TS 29.273 clause 8.1.2.1.2: anything outside the specified cases is
     * DIAMETER_UNABLE_TO_COMPLY and no authentication information is returned.
     */
    private MultimediaAuthAnswer unableToComply(MultimediaAuthRequest mar, String username, String why)
            throws Exception {
        sent("MAA", mar, Long.toString(UNABLE_TO_COMPLY), why);
        return answer(mar, UNABLE_TO_COMPLY, username);
    }

    /**
     * EAP-AKA answer items (3GPP TS 29.273 table 8.1.2.1.1/5): SIP-Authenticate = RAND||AUTN,
     * SIP-Authorization = XRES, Confidentiality-Key = CK, Integrity-Key = IK, computed with
     * MILENAGE from the subscriber's K/OPc and sequence number.
     */
    private List<SIPAuthDataItem> mintItems(SubscriberState state, int count) throws DiameterException {
        List<byte[]> rands = new ArrayList<>(count);
        for (int i = 0; i < count; i++) {
            rands.add(Answers.randomBytes(RAND_LEN));
        }
        List<SIPAuthDataItem> items = new ArrayList<>(count);
        long number = 1;
        for (byte[][] q : state.mintQuintuplets(rands)) {
            SIPAuthDataItem item = avps.getSIPAuthDataItem();
            item.setSIPAuthenticationScheme(EAP_AKA_SCHEME);
            item.setSIPAuthenticate(Unpooled.wrappedBuffer(challenge(q)));
            item.setSIPAuthorization(Unpooled.wrappedBuffer(q[1]));
            item.setConfidentialityKey(Unpooled.wrappedBuffer(q[2]));
            item.setIntegrityKey(Unpooled.wrappedBuffer(q[3]));
            item.setSIPItemNumber(number++);
            items.add(item);
        }
        return items;
    }

    /** Copies an OctetString AVP value without disturbing the buffer; {@code null} stays {@code null}. */
    private static byte[] bytes(io.netty.buffer.ByteBuf buffer) {
        if (buffer == null) {
            return null;
        }
        byte[] out = new byte[buffer.readableBytes()];
        buffer.getBytes(buffer.readerIndex(), out);
        return out;
    }

    private ServerAssignmentAnswer onSar(ServerAssignmentRequest sar) throws Exception {
        String username = Answers.usernameOf(sar);
        String assignmentType = sar.getServerAssignmentType() == null
                ? "-" : sar.getServerAssignmentType().toString();
        Answers.received(hss, "SAR", sar,
                "user=" + username + " type=" + assignmentType);

        SubscriberState state = hss.find(username).orElse(null);
        long resultCode = state == null ? Answers.ER_USER_UNKNOWN
                : !state.attached() ? Answers.ER_NO_SUBSCRIPTION : Answers.SUCCESS;
        ServerAssignmentAnswer saa = messages.createServerAssignmentAnswer(sar,
                sar.getHopByHopIdentifier(), sar.getEndToEndIdentifier(),
                resultCode, username);

        if (resultCode != Answers.SUCCESS) {
            sent("SAA", sar, Long.toString(resultCode),
                    state == null ? "user unknown" : "user detached");
            return saa;
        }

        Non3GPPUserData userData = new Non3GPPUserDataImpl();
        userData.setSubscriptionId(new SubscriptionIdImpl(
                SubscriptionIdTypeEnum.END_USER_E164, state.msisdn()));
        saa.setNon3GPPUserData(userData);
        saa.set3GPPAAAServerName(AAA_SERVER_NAME);
        sent("SAA", sar, Long.toString(Answers.SUCCESS), "ack + non-3gpp-user-data");
        return saa;
    }

    private PushProfileAnswer onPpr(PushProfileRequest ppr) throws Exception {
        String username = Answers.usernameOf(ppr);
        Answers.received(hss, "PPR", ppr, "user=" + username);

        SubscriberState state = hss.find(username).orElse(null);
        long resultCode = state == null ? Answers.ER_USER_UNKNOWN : Answers.SUCCESS;
        PushProfileAnswer ppa = messages.createPushProfileAnswer(ppr,
                ppr.getHopByHopIdentifier(), ppr.getEndToEndIdentifier(), resultCode);
        sent("PPA", ppr, Long.toString(resultCode), state == null ? "user unknown" : "ack");
        return ppa;
    }

    private SwxAnswer unableToDeliver(SwxRequest request) throws Exception {
        if (request instanceof MultimediaAuthRequest mar) {
            return messages.createMultimediaAuthAnswer(mar, mar.getHopByHopIdentifier(),
                    mar.getEndToEndIdentifier(), Answers.UNABLE_TO_DELIVER,
                    Answers.usernameOf(mar));
        }
        if (request instanceof ServerAssignmentRequest sar) {
            return messages.createServerAssignmentAnswer(sar, sar.getHopByHopIdentifier(),
                    sar.getEndToEndIdentifier(), Answers.UNABLE_TO_DELIVER,
                    Answers.usernameOf(sar));
        }
        if (request instanceof PushProfileRequest ppr) {
            return messages.createPushProfileAnswer(ppr, ppr.getHopByHopIdentifier(),
                    ppr.getEndToEndIdentifier(), Answers.UNABLE_TO_DELIVER);
        }
        throw new IllegalStateException("no factory for " + request.getClass().getName());
    }

    private void sent(String command, DiameterRequest request, String result, String details) {
        Answers.log(hss).add(new MessageLog.Entry(Instant.now(), "ans", command,
                Answers.sessionId(request), result, details));
    }

    @Override
    public void onTimeout(DiameterRequest request,
            com.mobius.software.telco.protocols.diameter.DiameterSession session) {
        LOG.warn("SWx server timeout session={}", session == null ? "?" : session.getID());
    }

    @Override
    public void onIdleTimeout(com.mobius.software.telco.protocols.diameter.DiameterSession session) {
        // stateless — nothing to clean up
    }
}
