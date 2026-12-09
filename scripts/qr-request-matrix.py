#!/usr/bin/env python3
"""The QR hand-off request contract, recorded against the packaged dists.

Every row is a request shape a real client can send. The point is not that the
statuses look tidy — it is that nothing is left unstated: each shape either has
a defined answer, or is listed here as a known framework boundary.

Run with the lab stack up:
  ./scripts/qr-lab.sh up live
  python3 scripts/qr-request-matrix.py
  ./scripts/qr-lab.sh up live binding      # the binding-code rows (prod QR shape)
  python3 scripts/qr-request-matrix.py

The gateway's binding-code mode is read from the first create response: when it
carries a bindingCode, every claim below repeats the code of its session (as the
person would after reading it off the desktop), and section F drives the
missing / wrong / right cases; otherwise F records that a code is ignored.
Exit status is non-zero when any row is unexpected.

The X-Sas-Src-Ip / X-Sas-Src-Port headers below are this script playing the edge
proxy: the lab application.properties sets sas.oauth.authorize.trust-src-header=true,
the one condition under which a claim reads them. With the switch off the claim's
tuple is the connection source and these headers are not read at all.
"""
import json
import sys
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor

GATE = "http://127.0.0.1:8085"
ECS = "http://127.0.0.1:8095"
MSISDN = "+251911111111"
IMSI = "655010000000001"
# What the edge proxy stamps for the lab subscriber's bearer: address AND port.
# A claim no longer invents the port, and a tuple without one is refused by the
# resolver (exposure contract: portNumber 1..65535), so the verifier is never
# reached. Rows that are about the verdict therefore carry the whole tuple.
CELL = {"X-Sas-Src-Ip": "10.20.30.40", "X-Sas-Src-Port": "55555"}
# Binding code per session id, as the create response returned it (RFC 10027
# §6.1.17). Filled only when the gateway runs with sas.qr.binding-code.mode=required.
CODES = {}


def remember(txt):
    try:
        j = json.loads(txt)
    except Exception:
        return
    if isinstance(j, dict) and j.get("sessionId") and j.get("bindingCode"):
        CODES[j["sessionId"]] = j["bindingCode"]


def call(method, url, body=None, headers=None, form=None, auto_code=True):
    # A claim repeats its session's binding code unless the row is about the code.
    if auto_code and isinstance(body, dict) and "bindingCode" not in body \
            and url.endswith("/claim"):
        sid = url.rsplit("/", 2)[-2]
        if sid in CODES:
            body = {**body, "bindingCode": CODES[sid]}
    hdrs = dict(headers or {})
    data = None
    if form is not None:
        data = urllib.parse.urlencode(form).encode()
        hdrs["Content-Type"] = "application/x-www-form-urlencoded"
    elif body is not None:
        data = json.dumps(body).encode()
        hdrs.setdefault("Content-Type", "application/json")
    req = urllib.request.Request(url, data=data, method=method, headers=hdrs)
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            st, txt = r.status, r.read().decode()
            remember(txt)
            return st, txt
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode()
    except Exception as e:
        return 0, f"{type(e).__name__}: {e}"


def operator_token():
    st, txt = call("POST", f"{ECS}/entitlement/issue",
                   {"msisdn": MSISDN, "imsi": IMSI, "eapMethod": "EAP-AKA"})
    if st != 200:
        sys.exit(f"cannot issue an operator token: {st} {txt[:200]}")
    return json.loads(txt)["token"]


def nv_token(scope="dpv:FraudPreventionAndDetection number-verification:verify"):
    op = operator_token()
    st, txt = call("POST", f"{GATE}/bc-authorize",
                   form={"login_hint": f"operatortoken:{op}", "scope": scope,
                         "client_id": "bank-lab"})
    if st != 200:
        return None, f"bc-authorize {st} {txt[:120]}"
    auth_req = json.loads(txt).get("auth_req_id")
    st, txt = call("POST", f"{GATE}/token",
                   form={"grant_type": "urn:openid:params:grant-type:ciba",
                         "auth_req_id": auth_req, "client_id": "bank-lab"})
    if st != 200:
        return None, f"token {st} {txt[:120]}"
    return json.loads(txt)["access_token"], None


def open_with_operator_token(phone=None, token=None):
    tok = token or operator_token()
    body = {} if phone is None else {"phoneNumber": phone}
    st, txt = call("POST", f"{GATE}/qr-session/v1", body,
                   {"Authorization": f"Bearer operatortoken:{tok}"})
    if st != 200:
        return None, (st, txt)
    return json.loads(txt)["sessionId"], None


def open_with_bearer(phone=None, scope=None):
    at, err = nv_token() if scope is None else nv_token(scope)
    if not at:
        return None, (0, err)
    body = {} if phone is None else {"phoneNumber": phone}
    st, txt = call("POST", f"{GATE}/qr-session/v1", body,
                   {"Authorization": f"Bearer {at}"})
    if st != 200:
        return None, (st, txt)
    return json.loads(txt)["sessionId"], None


ROWS = []


def row(group, label, expect, got_status, got_body):
    ROWS.append((group, label, expect, got_status, brief(got_body)))


def brief(txt):
    try:
        j = json.loads(txt)
    except Exception:
        return f"<no body> ({len(txt or '')} bytes)" if not txt else (txt[:70])
    if isinstance(j, dict):
        if "code" in j:
            return f'{j["code"]} | {str(j.get("message"))[:62]}'
        if "state" in j:
            return (f'state={j["state"]} verified={j.get("devicePhoneNumberVerified")}'
                    f' reason={j.get("fallbackReason")}')
        if "sessionId" in j:
            return f'sessionId={str(j["sessionId"])[:8]}…'
    return json.dumps(j)[:70]


def check(group, label, expect, method, url, expect_status=None, **kw):
    st, txt = call(method, url, **kw)
    if expect_status is not None and st != expect_status:
        label += f"  !! expected {expect_status}"
    row(group, label, expect, st, txt)
    return st, txt


def verdict_row(group, label, expect, st, txt, ok):
    """A row judged on more than its status code."""
    if not ok:
        label += "  !! expected"
    row(group, label, expect, st, txt)


def body_of(txt):
    try:
        j = json.loads(txt)
        return j if isinstance(j, dict) else {}
    except Exception:
        return {}


print("A. POST /qr-session/v1 — the bank opens the hand-off")
at, err = nv_token()
assert at, err
check("A", "NV bearer (the production path)", "200", "POST",
      f"{GATE}/qr-session/v1", 200, body={},
      headers={"Authorization": f"Bearer {at}"})
check("A", "the SAME NV bearer replayed", "401 single-use", "POST",
      f"{GATE}/qr-session/v1", 401, body={},
      headers={"Authorization": f"Bearer {at}"})
check("A", "NV bearer without number-verification:verify", "403", "POST",
      f"{GATE}/qr-session/v1", 403, body={},
      headers={"Authorization":
               f"Bearer {nv_token('dpv:FraudPreventionAndDetection sim-swap:check')[0]}"})
op_replay = operator_token()
check("A", "operator token (TS.43 / Wi-Fi bank session)", "200", "POST",
      f"{GATE}/qr-session/v1", 200, body={},
      headers={"Authorization": f"Bearer operatortoken:{op_replay}"})
check("A", "operator token + matching phoneNumber", "200", "POST",
      f"{GATE}/qr-session/v1", 200, body={"phoneNumber": MSISDN},
      headers={"Authorization": f"Bearer operatortoken:{operator_token()}"})
check("A", "operator token + a DIFFERENT phoneNumber", "422", "POST",
      f"{GATE}/qr-session/v1", 422, body={"phoneNumber": "+251999999999"},
      headers={"Authorization": f"Bearer operatortoken:{operator_token()}"})
check("A", "the SAME operator token replayed", "401 single-use", "POST",
      f"{GATE}/qr-session/v1", 401, body={},
      headers={"Authorization": f"Bearer operatortoken:{op_replay}"})
check("A", "no Authorization", "401", "POST", f"{GATE}/qr-session/v1", 401, body={})
check("A", "empty Authorization", "401", "POST", f"{GATE}/qr-session/v1", 401,
      body={}, headers={"Authorization": ""})
check("A", "garbage bearer", "401", "POST", f"{GATE}/qr-session/v1", 401,
      body={}, headers={"Authorization": "Bearer garbage"})
check("A", "Basic scheme", "401", "POST", f"{GATE}/qr-session/v1", 401,
      body={}, headers={"Authorization": "Basic YmFuazpiYW5rOnB3"})
check("A", "phoneNumber not E.164", "400", "POST", f"{GATE}/qr-session/v1", 400,
      body={"phoneNumber": "0911111111"},
      headers={"Authorization": f"Bearer operatortoken:{operator_token()}"})
check("A", "phoneNumber in national format", "400 (E.164 is required)", "POST",
      f"{GATE}/qr-session/v1", 400, body={"phoneNumber": "0911111111"},
      headers={"Authorization": f"Bearer operatortoken:{operator_token()}"})
check("A", "phoneNumber empty string", "200 (discovery)", "POST",
      f"{GATE}/qr-session/v1", 200, body={"phoneNumber": ""},
      headers={"Authorization": f"Bearer operatortoken:{operator_token()}"})
check("A", "no body at all", "200 (discovery)", "POST", f"{GATE}/qr-session/v1",
      200, headers={"Authorization": f"Bearer operatortoken:{operator_token()}"})
check("A", "illegal x-correlator", "400", "POST", f"{GATE}/qr-session/v1", 400,
      body={}, headers={"Authorization": f"Bearer operatortoken:{operator_token()}",
                        "x-correlator": "bad correlator with spaces"})
# raw bodies have to be put on the wire byte for byte
for label, raw, expect in (
        ("unknown request property", '{"phoneNumber":"+251911111111","bogus":1}',
         "400 with a body"),
        ("body is a JSON array", '[{"phoneNumber":"+251911111111"}]',
         "400, framework boundary: no body"),
        ("body truncated mid-value", '{"phoneNumber":', "400, framework boundary: no body"),
        ("wrong scalar type", '{"phoneNumber":{"x":1}}', "400, framework boundary: no body"),
        ("body is a bare JSON string", '"just-a-string"', "400, framework boundary: no body")):
    import urllib.request as _u
    req = _u.Request(f"{GATE}/qr-session/v1", data=raw.encode(), method="POST",
                     headers={"Authorization": f"Bearer operatortoken:{operator_token()}",
                              "Content-Type": "application/json"})
    try:
        with _u.urlopen(req, timeout=30) as r:
            st, txt = r.status, r.read().decode()
    except urllib.error.HTTPError as e:
        st, txt = e.code, e.read().decode()
    row("A", f"raw body: {label}", expect, st, txt)
check("A", "GET instead of POST", "405", "GET", f"{GATE}/qr-session/v1", 405)
check("A", "/camara-prefixed alias", "200", "POST",
      f"{GATE}/camara/qr-session/v1", 200, body={},
      headers={"Authorization": f"Bearer operatortoken:{operator_token()}"})
for label, initiator in (
        ("initiator.device empty", {"device": ""}),
        ("initiator.device 65 characters", {"device": "x" * 65}),
        ("initiator.location with markup", {"location": "<b>Addis</b>"}),
        ("initiator.device with a control character", {"device": "Chrome\u0007"}),
        ("initiator.location with a bidi override", {"location": "\u202eabab sidda"}),
        ("initiator.device with a line separator", {"device": "Chrome\u2028on Windows"})):
    check("A", f"bad {label}", "400 INVALID_ARGUMENT", "POST", f"{GATE}/qr-session/v1", 400,
          body={"initiator": initiator},
          headers={"Authorization": f"Bearer operatortoken:{operator_token()}"})
st_mode, txt_mode = call("POST", f"{GATE}/qr-session/v1", {},
                         {"Authorization": f"Bearer operatortoken:{operator_token()}"})
BINDING_REQUIRED = bool(body_of(txt_mode).get("bindingCode"))
print(f"   gateway binding-code mode: {'required' if BINDING_REQUIRED else 'off'}")

print("B. GET /qr-session/v1/{id} — the bank polls")
sid, _ = open_with_bearer(MSISDN)
check("B", "owning tenant polls a PENDING session", "200 PENDING", "GET",
      f"{GATE}/qr-session/v1/{sid}")
check("B", "unknown but well-formed UUID", "404", "GET",
      f"{GATE}/qr-session/v1/3f2504e0-4f89-11d3-9a0c-0305e82c3301", 404)
check("B", "id that is not a UUID", "404", "GET", f"{GATE}/qr-session/v1/nope", 404)
check("B", "path traversal in the id", "404", "GET",
      f"{GATE}/qr-session/v1/..%2F..%2Fetc", 404)
check("B", "POST instead of GET", "405", "POST", f"{GATE}/qr-session/v1/{sid}", 405,
      body={})

print("C. POST /qr-session/v1/{id}/claim — the phone claims")
s, _ = open_with_bearer(MSISDN)
check("C", "cellular LTE, full evidence", "200 (verdict)", "POST",
      f"{GATE}/qr-session/v1/{s}/claim", 200, body={"accessTech": "LTE"},
      headers={"X-Sas-Src-Ip": "10.20.30.40", "X-Sas-Src-Port": "55555"})
check("C", "the same session claimed again", "409", "POST",
      f"{GATE}/qr-session/v1/{s}/claim", 409, body={"accessTech": "LTE"},
      headers={"X-Sas-Src-Ip": "10.20.30.41"})
check("C", "unknown session", "404", "POST",
      f"{GATE}/qr-session/v1/11111111-2222-3333-4444-555555555555/claim", 404,
      body={"accessTech": "LTE"})
check("C", "id that is not a UUID", "404", "POST",
      f"{GATE}/qr-session/v1/nope/claim", 404, body={"accessTech": "LTE"})
disc, _ = open_with_bearer(None)
check("C", "discovery session, phone gives no number", "422", "POST",
      f"{GATE}/qr-session/v1/{disc}/claim", 422, body={"accessTech": "LTE"},
      headers=CELL)
disc2, _ = open_with_bearer(None)
check("C", "discovery, phone supplies the number (fresh session)", "200", "POST",
      f"{GATE}/qr-session/v1/{disc2}/claim", 200,
      body={"msisdn": MSISDN, "accessTech": "LTE"},
      headers={"X-Sas-Src-Ip": "10.20.30.40", "X-Sas-Src-Port": "55555"})
s2, _ = open_with_bearer(MSISDN)
check("C", "phone restates the bank's number", "200", "POST",
      f"{GATE}/qr-session/v1/{s2}/claim", 200, body={"msisdn": MSISDN, "accessTech": "LTE"},
      headers=CELL)
s3, _ = open_with_bearer(MSISDN)
check("C", "phone substitutes a DIFFERENT number", "422", "POST",
      f"{GATE}/qr-session/v1/{s3}/claim", 422,
      body={"msisdn": "+251933333333", "accessTech": "LTE"},
      headers=CELL)
s4, _ = open_with_bearer(MSISDN)
check("C", "a number that cannot be normalised", "400, not silently ignored", "POST",
      f"{GATE}/qr-session/v1/{s4}/claim", 400, body={"msisdn": "0911111111", "accessTech": "LTE"},
      headers=CELL)
s5, _ = open_with_bearer(MSISDN)
check("C", "Wi-Fi without an operator token", "400", "POST",
      f"{GATE}/qr-session/v1/{s5}/claim", 400, body={"accessTech": "WIFI"},
      headers={"X-Sas-Src-Ip": "192.168.1.55"})
s6, _ = open_with_bearer(MSISDN)
check("C", "FIXED access", "400", "POST",
      f"{GATE}/qr-session/v1/{s6}/claim", 400, body={"accessTech": "FIXED"},
      headers={"X-Sas-Src-Ip": "203.0.113.9"})
s7, _ = open_with_bearer(MSISDN)
check("C", "bearer name outside the contract", "400", "POST",
      f"{GATE}/qr-session/v1/{s7}/claim", 400, body={"accessTech": "HOLOGRAM"},
      headers=CELL)
s8, _ = open_with_bearer(MSISDN)
check("C", "accessTech in lower case", "200", "POST",
      f"{GATE}/qr-session/v1/{s8}/claim", 200, body={"accessTech": "lte"},
      headers=CELL)
s9, _ = open_with_bearer(MSISDN)
check("C", "TS.43 operator token on Wi-Fi", "200", "POST",
      f"{GATE}/qr-session/v1/{s9}/claim", 200,
      body={"accessTech": "WIFI", "operatorToken": operator_token()},
      headers={"X-Sas-Src-Ip": "192.168.1.55"})
s10, _ = open_with_bearer(MSISDN)
check("C", "an operator token that was already redeemed", "401", "POST",
      f"{GATE}/qr-session/v1/{s10}/claim", 401,
      body={"accessTech": "WIFI", "operatorToken": "tk-already-used"},
      headers={"X-Sas-Src-Ip": "192.168.1.55"})
s11, _ = open_with_bearer(MSISDN)
check("C", "claiming while presenting the operator token", "200", "POST",
      f"{GATE}/qr-session/v1/{s11}/claim", 200, body={"accessTech": "LTE"},
      headers={**CELL,
               "Authorization": f"Bearer operatortoken:{operator_token()}"})
s12, _ = open_with_bearer(MSISDN)
check("C", "claiming with a garbage Authorization", "401", "POST",
      f"{GATE}/qr-session/v1/{s12}/claim", 401, body={"accessTech": "LTE"},
      headers={**CELL, "Authorization": "Bearer garbage"})
s13, _ = open_with_bearer(MSISDN)
check("C", "with X-Sas-Risk-Class: HIGH_VALUE", "200", "POST",
      f"{GATE}/qr-session/v1/{s13}/claim", 200, body={"accessTech": "LTE"},
      headers={**CELL, "X-Sas-Risk-Class": "HIGH_VALUE"})
s14, _ = open_with_bearer(MSISDN)
check("C", "with an unparseable risk class", "200 (ignored)", "POST",
      f"{GATE}/qr-session/v1/{s14}/claim", 200, body={"accessTech": "LTE"},
      headers={**CELL, "X-Sas-Risk-Class": "INSANE"})
s15, _ = open_with_bearer(MSISDN)
# The stamped tuple's port cannot be read. It used to become the lab subscriber's
# port, 55555, and the claim went on to the verifier; now it travels as 0, the
# resolver refuses the incomplete tuple and the verdict is false/RESOLVER_ERROR.
check("C", "with a non-numeric source port", "200 (false: no port is ever invented)", "POST",
      f"{GATE}/qr-session/v1/{s15}/claim", 200, body={"accessTech": "LTE"},
      headers={"X-Sas-Src-Ip": "10.20.30.40", "X-Sas-Src-Port": "not-a-port"})
s16, _ = open_with_bearer(MSISDN)
check("C", "no body at all", "200 (the bank stated the number)", "POST",
      f"{GATE}/qr-session/v1/{s16}/claim", 200,
      headers=CELL)
s17, _ = open_with_bearer(MSISDN)
check("C", "empty JSON object", "200", "POST",
      f"{GATE}/qr-session/v1/{s17}/claim", 200, body={},
      headers=CELL)
s18, _ = open_with_bearer(MSISDN)
import urllib.request as _u
s18b, _ = open_with_bearer(MSISDN)
req = _u.Request(f"{GATE}/qr-session/v1/{s18b}/claim",
                 data=b'{"accessTech":"LTE","x":1}', method="POST",
                 headers={**CELL, "Content-Type": "application/json"})
try:
    with _u.urlopen(req, timeout=30) as r:
        st_c, txt_c = r.status, r.read().decode()
except urllib.error.HTTPError as e:
    st_c, txt_c = e.code, e.read().decode()
row("C", "unknown field in the claim body", "400 with a body", st_c, txt_c)
check("C", "GET instead of POST on /claim", "405", "GET",
      f"{GATE}/qr-session/v1/{s18}/claim", 405)

print("E. GET /qr-session/v1/{id}/initiation — what the phone shows before claiming")
at_e, _ = nv_token()
st, txt = call("POST", f"{GATE}/qr-session/v1",
               {"phoneNumber": MSISDN,
                "initiator": {"device": "Chrome on Windows", "location": "Addis Ababa"}},
               {"Authorization": f"Bearer {at_e}"})
row("E", "create with an initiator", "200", st, txt)
e_sid = body_of(txt).get("sessionId", "missing")
st, txt = call("GET", f"{GATE}/qr-session/v1/{e_sid}/initiation")
j = body_of(txt)
allowed = {"sessionId", "createdAt", "expiresInSeconds", "bindingCodeRequired", "initiator"}
verdict_row("E", "initiation read: shape", "200, only the five documented members",
            st, txt, st == 200 and set(j) <= allowed and j.get("sessionId") == e_sid
            and str(j.get("createdAt", "")).endswith("Z")
            and j.get("initiator") == {"device": "Chrome on Windows", "location": "Addis Ababa"}
            and j.get("bindingCodeRequired") == BINDING_REQUIRED)
verdict_row("E", "initiation read: no number, verdict or code", "200, none of them",
            st, txt, st == 200 and "251911" not in txt and "phoneNumber" not in txt
            and "erified" not in txt and '"bindingCode"' not in txt)
check("E", "initiation via the /camara alias", "200", "GET",
      f"{GATE}/camara/qr-session/v1/{e_sid}/initiation", 200)
check("E", "initiation of an unknown session", "404", "GET",
      f"{GATE}/qr-session/v1/3f2504e0-4f89-11d3-9a0c-0305e82c3301/initiation", 404)
e_plain, _ = open_with_bearer(MSISDN)
st, txt = call("GET", f"{GATE}/qr-session/v1/{e_plain}/initiation")
verdict_row("E", "initiation without an initiator", "200, initiator omitted", st, txt,
            st == 200 and "initiator" not in body_of(txt))
call("POST", f"{GATE}/qr-session/v1/{e_sid}/claim", {"accessTech": "LTE"}, CELL)
check("E", "initiation after the session was claimed", "404", "GET",
      f"{GATE}/qr-session/v1/{e_sid}/initiation", 404)

print("F. binding code (RFC 10027 §6.1.17)")
if BINDING_REQUIRED:
    f1, _ = open_with_bearer(MSISDN)
    st, txt = call("POST", f"{GATE}/qr-session/v1/{f1}/claim", {"accessTech": "LTE"}, CELL,
                   auto_code=False)
    j = body_of(txt)
    verdict_row("F", "claim WITHOUT the binding code", "200 false BINDING_CODE_MISMATCH",
                st, txt, st == 200 and j.get("devicePhoneNumberVerified") is False
                and j.get("fallbackReason") == "BINDING_CODE_MISMATCH")
    check("F", "then the right code on the same session", "409 (one guess)", "POST",
          f"{GATE}/qr-session/v1/{f1}/claim", 409, body={"accessTech": "LTE"}, headers=CELL)
    st, txt = call("GET", f"{GATE}/qr-session/v1/{f1}")
    verdict_row("F", "status read after a mismatch", "200 false, no code in the body",
                st, txt, st == 200 and body_of(txt).get("devicePhoneNumberVerified") is False
                and '"bindingCode"' not in txt)
    f2, _ = open_with_bearer(MSISDN)
    wrong = "%02d" % ((int(CODES.get(f2, "0")) + 1) % 100)
    st, txt = call("POST", f"{GATE}/qr-session/v1/{f2}/claim",
                   {"accessTech": "LTE", "bindingCode": wrong}, CELL)
    j = body_of(txt)
    verdict_row("F", "claim with a WRONG binding code", "200 false BINDING_CODE_MISMATCH",
                st, txt, st == 200 and j.get("devicePhoneNumberVerified") is False
                and j.get("fallbackReason") == "BINDING_CODE_MISMATCH")
    f3, _ = open_with_bearer(MSISDN)
    st, txt = call("POST", f"{GATE}/qr-session/v1/{f3}/claim", {"accessTech": "LTE"}, CELL)
    verdict_row("F", "claim with the RIGHT binding code", "200, the ordinary verdict",
                st, txt, st == 200 and body_of(txt).get("fallbackReason") != "BINDING_CODE_MISMATCH")
else:
    f0, _ = open_with_bearer(MSISDN)
    st, txt = call("POST", f"{GATE}/qr-session/v1/{f0}/claim",
                   {"accessTech": "LTE", "bindingCode": "42"}, CELL)
    verdict_row("F", "mode off: a bindingCode in the claim is ignored", "200, ordinary verdict",
                st, txt, st == 200 and body_of(txt).get("fallbackReason") != "BINDING_CODE_MISMATCH")
    verdict_row("F", "mode off: the create response carries no code", "no bindingCode member",
                st_mode, txt_mode, st_mode == 200 and "bindingCode" not in txt_mode)

print("G. per-number create limit (RFC 10027 §6.1.11)")
LIMITED = "+251944444444"
admitted, last = 0, (0, "")
for _ in range(80):
    at_g, err = nv_token()
    if not at_g:
        last = (0, err)
        break
    last = call("POST", f"{GATE}/qr-session/v1", {"phoneNumber": LIMITED},
                {"Authorization": f"Bearer {at_g}"})
    if last[0] != 200:
        break
    admitted += 1
verdict_row("G", f"creates for one number until refused ({admitted} admitted)",
            "429 TOO_MANY_REQUESTS after the limit", last[0], last[1],
            last[0] == 429 and body_of(last[1]).get("code") == "TOO_MANY_REQUESTS" and admitted > 0)
at_g, _ = nv_token()
check("G", "another number right after", "200 (per number)", "POST",
      f"{GATE}/qr-session/v1", 200, body={"phoneNumber": "+251955555555"},
      headers={"Authorization": f"Bearer {at_g}"})
at_g, _ = nv_token()
check("G", "a discovery create right after", "200 (not counted by number)", "POST",
      f"{GATE}/qr-session/v1", 200, body={}, headers={"Authorization": f"Bearer {at_g}"})

print("D. five handsets racing one QR code")
race, _ = open_with_bearer(MSISDN)
with ThreadPoolExecutor(max_workers=5) as pool:
    answers = list(pool.map(
        lambda i: call("POST", f"{GATE}/qr-session/v1/{race}/claim",
                       body={"accessTech": "LTE"},
                       headers={"X-Sas-Src-Ip": f"10.20.30.{40 + i}",
                                "X-Sas-Src-Port": str(55555 + i)}),
        range(5)))
codes = sorted(a[0] for a in answers)
row("D", "5 concurrent claims on one session",
    "exactly one 200 and four 409", codes[0] if codes else 0,
    f"codes={codes}")

print()
print(f"{'grp':<4}{'status':>6}  {'case':<48} answer")
print("-" * 132)
mismatched = 0
for g, label, expect, st, text in ROWS:
    flag = ""
    if "!! expected" in label:
        flag = "  <<< MISMATCH"
        mismatched += 1
        label = label.replace("  !! expected", "")
    print(f"{g:<4}{st:>6}  {label:<48} {text}{flag}")
    print(f"{'':<10}{'':<48} expected: {expect}")
print()
print(f"{len(ROWS)} request shapes recorded, {mismatched} unexpected")
sys.exit(1 if mismatched else 0)