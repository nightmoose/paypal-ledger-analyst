"""Confirm-gated sandbox actions. Proposals are HMAC-signed so the stateless server can
verify on /confirm that the user confirms exactly what the agent proposed.

Every action passes through ledger/policy.py before a token is ever signed:
AI proposes (propose), deterministic code decides (policy.evaluate_action),
a human approves (the token is only honored after /api/confirm, or the Judge
Mode equivalent, is clicked)."""
from types import SimpleNamespace
from zoneinfo import ZoneInfo
import base64, hashlib, hmac, json, os, time, uuid, datetime as dt
from . import db, policy, paypal

TTL = 15 * 60


def _key():
    return os.environ.get("APP_SECRET", "dev-only-secret").encode()


def _sign(d: dict) -> str:
    raw = base64.urlsafe_b64encode(json.dumps(d, sort_keys=True).encode()).decode()
    return raw + "." + hmac.new(_key(), raw.encode(), hashlib.sha256).hexdigest()


def verify(token: str) -> dict:
    raw, _, sig = token.rpartition(".")
    if not hmac.compare_digest(sig, hmac.new(_key(), raw.encode(), hashlib.sha256).hexdigest()):
        raise ValueError("bad signature")
    d = json.loads(base64.urlsafe_b64decode(raw))
    if d["exp"] < time.time():
        raise ValueError("proposal expired, ask again")
    return d


def _do(method: str, path: str, request_id: str, json_body, simulate: bool) -> SimpleNamespace:
    """Execute one PayPal call, or fabricate a deterministic offline response in
    Judge Mode. Both paths return the same shape so the rest of this module
    doesn't need to know which one ran."""
    if simulate:
        resp = paypal.simulate_response(method, path, {"PayPal-Request-Id": request_id}, json_body)
        text = json.dumps(resp["body"]) if resp["body"] is not None else ""
        return SimpleNamespace(status_code=resp["status_code"], reason_phrase="(Judge Mode, simulated)", text=text)
    r = paypal.call(method, path, json=json_body, request_id=request_id)
    return SimpleNamespace(status_code=r.status_code, reason_phrase=r.reason_phrase, text=r.text)


def propose(kind: str, ids: list, *, action_id: str | None = None, provenance: str = "paypal_ledger",
            text: str | None = None, simulate: bool = False) -> dict:
    ids = list(dict.fromkeys(str(i) for i in ids))[:20]
    action_id = action_id or ("act_" + uuid.uuid4().hex[:8])

    if kind not in policy.ALLOWED_ACTION_KINDS:
        decision = policy.evaluate_action(kind, ids, provenance=provenance, text=text, action_id=action_id)
        return {"kind": kind, "action_id": action_id, "title": f"Blocked: {kind}", "policy_decision": decision, "token": None}

    q = "','".join(i.replace("'", "") for i in ids)
    if kind == "invoice_reminder":
        res = db.run(f"""SELECT id AS invoice, recipient_email AS recipient, amount, due_date AS due,
            current_date - due_date AS days_overdue FROM invoices
            WHERE id IN ('{q}') AND status NOT IN ('PAID','MARKED_AS_PAID','CANCELLED','DRAFT') ORDER BY due_date""")
        verb, endpoint = "Send reminder to", "POST /v2/invoicing/invoices/{id}/remind"
        noun = "overdue invoice" if all((r[4] or 0) > 0 for r in res["rows"]) else "invoice"
    else:  # refund
        res = db.run(f"""SELECT c.id AS capture, o.customer, c.amount, CAST(c.create_time AS DATE) AS captured
            FROM captures c JOIN orders o ON o.id = c.order_id
            WHERE c.id IN ('{q}') ORDER BY c.create_time""")
        verb, endpoint, noun = "Refund", "POST /v2/payments/captures/{id}/refund", "capture"

    valid = [r[0] for r in res["rows"]]
    if not valid:
        raise ValueError("none of the ids are eligible for this action")
    n = len(valid)
    title = f"{verb} {n} {noun}{'s' if n != 1 else ''}"

    decision = policy.evaluate_action(kind, valid, provenance=provenance, text=text, action_id=action_id)
    base = {"kind": kind, "action_id": action_id, "title": title, "endpoint": endpoint,
            "columns": res["columns"], "rows": res["rows"], "policy_decision": decision}

    if decision["decision"] == "BLOCK":
        base["token"] = None
        return base

    if decision["decision"] == "HOLD_REQUIRED":
        holds = []
        for cid in valid:
            snap = policy.capture_snapshot(cid)
            amount = snap["remaining_refundable"]
            req = paypal.create_authorization_hold(action_id, cid, amount)
            r = _do(req["method"], req["path"], req["headers"]["PayPal-Request-Id"], req["json"], simulate)
            body = json.loads(r.text) if r.text else {}
            authorization_id = body.get("id") or f"AUTH-{uuid.uuid4().hex[:12].upper()}"
            policy.create_hold(action_id, cid, amount, authorization_id)
            exp = int(time.time()) + TTL
            holds.append({
                "capture_id": cid, "authorization_id": authorization_id, "amount": amount,
                "api_log": [{"request": req, "response": {"status_code": r.status_code, "body": body}}],
                "approve_token": _sign({"kind": "auth_hold_capture", "hold_id": authorization_id,
                                         "exp": exp, "action_id": action_id}),
                "void_token": _sign({"kind": "auth_hold_void", "hold_id": authorization_id,
                                      "exp": exp, "action_id": action_id}),
            })
        base["token"] = None
        base["holds"] = holds
        return base

    # ALLOW_WITH_CONFIRM
    d = {"kind": kind, "ids": valid, "exp": int(time.time()) + TTL, "action_id": action_id}
    base["token"] = _sign(d)
    return base


def execute(token: str, store, simulate: bool = False) -> dict:
    d = verify(token)
    now = lambda: dt.datetime.now(ZoneInfo("America/New_York")).strftime("%H:%M:%S ET")
    log = [f"{now()}  confirm received (user click) · action_id {d['action_id']}"]
    api_log = []
    kind = d["kind"]
    counts = {"ok": 0, "total": 0, "logged": 0}

    def record(method, path, request_id, json_body, r, target_id):
        counts["total"] += 1
        good = r.status_code < 300
        counts["ok"] += good
        log.append(f"{now()}  {method} {path}  → {r.status_code} {r.reason_phrase}" + ("" if good else f" {r.text[:160]}"))
        api_log.append({"request": {"method": method, "path": path, "headers": {"PayPal-Request-Id": request_id},
                                     "json": json_body},
                         "response": {"status_code": r.status_code, "body": r.text}})
        try:
            store.log_action(d["action_id"], kind, target_id, r.status_code, r.text[:500]); counts["logged"] += 1
        except Exception as e:
            log.append(f"{now()}  (log write failed: {type(e).__name__})")

    if kind == "invoice_reminder":
        for i in d["ids"]:
            req = paypal.remind_invoice(d["action_id"], i)
            r = _do(req["method"], req["path"], req["headers"]["PayPal-Request-Id"], req["json"], simulate)
            record(req["method"], req["path"], req["headers"]["PayPal-Request-Id"], req["json"], r, i)
        what = "reminders sent"
    elif kind == "refund":
        for i in d["ids"]:
            snap = policy.capture_snapshot(i)
            amount = snap["remaining_refundable"] if snap else None
            req = paypal.refund_capture(d["action_id"], i, amount=amount)
            r = _do(req["method"], req["path"], req["headers"]["PayPal-Request-Id"], req["json"], simulate)
            record(req["method"], req["path"], req["headers"]["PayPal-Request-Id"], req["json"], r, i)
            if r.status_code < 300 and amount is not None:
                policy.record_refund_executed(i, amount)
        what = "refunds issued"
    elif kind in ("auth_hold_capture", "auth_hold_void"):
        hold_id = d["hold_id"]
        hold = policy.get_hold(hold_id)
        if not hold:
            raise ValueError(f"unknown authorization hold {hold_id!r}")
        if kind == "auth_hold_capture":
            req = paypal.capture_authorization(d["action_id"], hold_id)
        else:
            req = paypal.void_authorization(d["action_id"], hold_id)
        r = _do(req["method"], req["path"], req["headers"]["PayPal-Request-Id"], req["json"], simulate)
        record(req["method"], req["path"], req["headers"]["PayPal-Request-Id"], req["json"], r, hold_id)
        if r.status_code < 300:
            policy.resolve_hold(hold_id, "CAPTURED" if kind == "auth_hold_capture" else "VOIDED")
        what = "authorization hold " + ("captured" if kind == "auth_hold_capture" else "voided")
    else:
        raise ValueError("unknown action kind")

    log.append(f"{now()}  done · {counts['ok']}/{counts['total']} {what} (sandbox)" +
               (" · logged to actions table" if counts["logged"] == counts["total"] else f" · {counts['logged']} logged"))
    return {"log": log, "api_log": api_log}
