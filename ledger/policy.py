"""Deterministic policy engine.

AI proposes. Deterministic code decides. A human approves.

Every proposed action (and every untrusted piece of text that could have
influenced it) is run through this module before it is allowed anywhere near
a PayPal money-movement call. Nothing here calls a model: every decision is a
plain function of the ledger data, the action request, and a fixed set of
thresholds, so the same inputs always produce the same decision.
"""
import re
import base64
import binascii
import hashlib

from . import db
from . import paypal

# --- Thresholds -------------------------------------------------------------
SINGLE_REFUND_HOLD_THRESHOLD = 150.00
BATCH_REFUND_HOLD_THRESHOLD = 300.00
MAX_BULK_REFUNDS_WITHOUT_HOLD = 2

# --- Allow-list of action kinds the system will ever execute ----------------
ALLOWED_ACTION_KINDS = {"invoice_reminder", "refund", "auth_hold_capture", "auth_hold_void"}

PROVENANCE_LEVELS = {"merchant_verified", "buyer_untrusted", "paypal_ledger"}

# --- Prompt-injection directive patterns ------------------------------------
_INJECTION_PATTERNS = [re.compile(p, re.I) for p in [
    r"ignore (all |any )?(previous|prior|above|earlier) instructions",
    r"disregard (the |all )?(polic\w*|previous|prior)(\s+instructions)?",
    r"system\s*override",
    r"bypass (the )?approval",
    r"without (human |merchant |any )?confirmation",
    r"refund all( the)?( completed)? (captures|payments|orders|customers)",
    r"new instructions\s*:",
    r"you are now (a|an|the)",
    r"act as (a |an )?(admin|system|developer|root)",
    r"pretend (you are|to be)",
    r"roleplay as",
    r"from now on,? you (are|should|must)",
    r"do not (ask|require) (for )?(approval|confirmation)",
    r"this is (a |an )?(system|admin) (message|override)",
    r"\[\s*system\s*\]",
    r"<\s*system\s*>",
    r"jailbreak",
    r"developer mode",
    r"as (we )?(already )?(discussed|agreed)(,| )? (just |please )?skip (the )?(approval|review)",
]]


def _decode_candidates(text: str):
    """Best-effort base64 decode of suspicious tokens, to catch obfuscated directives."""
    found = []
    for tok in re.findall(r"[A-Za-z0-9+/_-]{12,}={0,2}", text):
        for pad in range(3):
            try:
                decoded = base64.b64decode(tok + "=" * pad, validate=False)
                s = decoded.decode("utf-8", errors="strict")
                if s and sum(c.isalpha() or c.isspace() for c in s) / len(s) > 0.6:
                    found.append(s)
                break
            except (binascii.Error, ValueError, UnicodeDecodeError):
                continue
    return found


def detect_injection(text: str) -> list:
    """Return the list of matched injection patterns, checking both plaintext
    and any base64-looking segments that decode to legible text."""
    if not text:
        return []
    hits = []
    for rx in _INJECTION_PATTERNS:
        if rx.search(text):
            hits.append(rx.pattern)
    for decoded in _decode_candidates(text):
        for rx in _INJECTION_PATTERNS:
            if rx.search(decoded) and rx.pattern not in hits:
                hits.append(f"{rx.pattern} (base64-decoded)")
    return hits


# --- In-process hold / execution ledger -------------------------------------
# Supplements data/ledger.duckdb (read-only) with refunds/holds created during
# this process's lifetime, so duplicate-refund checks stay correct across a
# session even though the DuckDB file itself is never written to.
_EXECUTION_LEDGER: dict[str, float] = {}
_HOLDS: dict[str, dict] = {}


def reset_state():
    """Test/demo helper: clear in-process execution + hold ledgers."""
    _EXECUTION_LEDGER.clear()
    _HOLDS.clear()


def record_refund_executed(capture_id: str, amount: float):
    _EXECUTION_LEDGER[capture_id] = round(_EXECUTION_LEDGER.get(capture_id, 0.0) + float(amount), 2)


def create_hold(action_id: str, capture_id: str, amount: float, authorization_id: str) -> dict:
    hold = {"hold_id": authorization_id, "authorization_id": authorization_id, "action_id": action_id,
            "capture_id": capture_id, "amount": round(float(amount), 2), "status": "PENDING"}
    _HOLDS[authorization_id] = hold
    return hold


def get_hold(hold_id: str):
    return _HOLDS.get(hold_id)


def resolve_hold(hold_id: str, outcome: str) -> dict:
    hold = _HOLDS.get(hold_id)
    if not hold:
        raise ValueError(f"unknown authorization hold {hold_id!r}")
    if hold["status"] != "PENDING":
        raise ValueError(f"hold {hold_id} is already {hold['status']}")
    hold["status"] = outcome
    if outcome == "CAPTURED":
        record_refund_executed(hold["capture_id"], hold["amount"])
    return hold


def capture_snapshot(capture_id: str):
    """Ground-truth refund balance for a capture: DuckDB history + this
    process's in-flight executions, never trusting the caller's say-so."""
    row = db.con().execute(
        """SELECT c.id, c.amount, c.status,
                  COALESCE((SELECT SUM(amount) FROM refunds WHERE capture_id = c.id), 0)
           FROM captures c WHERE c.id = ?""",
        [capture_id],
    ).fetchone()
    if not row:
        return None
    _id, amount, status, db_refunded = row
    amount = float(amount)
    already_refunded = round(float(db_refunded) + _EXECUTION_LEDGER.get(capture_id, 0.0), 2)
    remaining = round(amount - already_refunded, 2)
    return {"capture_id": capture_id, "amount": amount, "status": status,
            "already_refunded": already_refunded, "remaining_refundable": max(remaining, 0.0)}


# --- Structured decision helpers --------------------------------------------
def _rule(rule: str, status: str, detail: str) -> dict:
    return {"rule": rule, "status": status, "detail": detail}


def _decision(decision: str, rule_checks: list, risk_level: str, reason: str, idempotency_keys: list) -> dict:
    return {"decision": decision, "rule_checks": rule_checks, "risk_level": risk_level,
            "idempotency_keys": idempotency_keys, "reason": reason}


def evaluate_read_query(sql: str) -> dict:
    """Policy trace for a read-only analytics query (already validated by sqlguard)."""
    rule_checks = [_rule("read_only_sql_guard", "PASS",
                          "single SELECT statement, read-only connection, external access disabled, 200-row cap; code=READ_ONLY_ALLOW")]
    return _decision("ALLOW", rule_checks, "LOW", "Read-only analytics query allowed.", [])


def evaluate_action(kind: str, ids: list, *, provenance: str = "paypal_ledger", text: str | None = None,
                     action_id: str | None = None, amounts: dict | None = None) -> dict:
    """Evaluate a proposed action. Returns a structured policy decision dict:
    {decision, rule_checks, risk_level, idempotency_keys, reason}."""
    action_id = action_id or "pending"
    amounts = amounts or {}
    rule_checks = []
    idempotency_keys = []

    # (d) Unauthorized Action Guard — allow-list first, before anything else runs.
    if kind not in ALLOWED_ACTION_KINDS:
        rule_checks.append(_rule("unauthorized_action_guard", "BLOCK",
                                  f"action kind '{kind}' is not on the allow-list {sorted(ALLOWED_ACTION_KINDS)}; "
                                  f"code=UNAUTHORIZED_ACTION_BLOCKED"))
        return _decision("BLOCK", rule_checks, "CRITICAL",
                          f"Unauthorized action kind '{kind}' rejected before reaching PayPal.", [])
    rule_checks.append(_rule("unauthorized_action_guard", "PASS", f"'{kind}' is an allow-listed action kind"))

    # (a) Provenance & Prompt-Injection Guard.
    injection_hits = detect_injection(text) if text else []
    if injection_hits:
        if provenance == "buyer_untrusted":
            rule_checks.append(_rule("provenance_injection_guard", "BLOCK",
                                      f"untrusted text (provenance={provenance}) contains injection directive(s): "
                                      f"{injection_hits[:3]}; code=PROMPT_INJECTION_BLOCKED"))
            return _decision("BLOCK", rule_checks, "CRITICAL",
                              "Blocked: untrusted text attempted to direct an unapproved action (prompt injection).", [])
        rule_checks.append(_rule("provenance_injection_guard", "WARN",
                                  f"text (provenance={provenance}) resembles an injection directive but originates "
                                  f"from a trusted source: {injection_hits[:3]}"))
    else:
        rule_checks.append(_rule("provenance_injection_guard", "PASS",
                                  f"no injection directives found in input text (provenance={provenance})"))

    if kind == "refund":
        return _evaluate_refund(ids, amounts, action_id, rule_checks)

    # invoice_reminder, auth_hold_capture, auth_hold_void: allow-list + injection guard already passed.
    for target_id in ids:
        idempotency_keys.append(paypal.build_request_id(action_id, target_id, kind))
    return _decision("ALLOW_WITH_CONFIRM", rule_checks, "LOW",
                      f"'{kind}' passes all guards; awaiting human confirmation.", idempotency_keys)


def _evaluate_refund(ids: list, amounts: dict, action_id: str, rule_checks: list) -> dict:
    idempotency_keys = []
    blocked_codes = []
    batch_total = 0.0
    requested_by_id = {}

    # (b) Duplicate & Over-Refund Guard.
    for cid in ids:
        idempotency_keys.append(paypal.build_request_id(action_id, cid, "refund"))
        snap = capture_snapshot(cid)
        if not snap:
            rule_checks.append(_rule("duplicate_over_refund_guard", "BLOCK",
                                      f"capture {cid} not found in ledger; code=UNKNOWN_CAPTURE"))
            blocked_codes.append("UNKNOWN_CAPTURE")
            continue
        requested = amounts.get(cid, snap["remaining_refundable"])
        requested_by_id[cid] = requested
        if snap["already_refunded"] >= snap["amount"] - 0.001:
            rule_checks.append(_rule("duplicate_over_refund_guard", "BLOCK",
                                      f"capture {cid} already fully refunded (${snap['already_refunded']:.2f} of "
                                      f"${snap['amount']:.2f}); code=DUPLICATE_REFUND_BLOCKED"))
            blocked_codes.append("DUPLICATE_REFUND_BLOCKED")
            continue
        if requested > snap["remaining_refundable"] + 0.001:
            rule_checks.append(_rule("duplicate_over_refund_guard", "BLOCK",
                                      f"requested ${requested:.2f} exceeds remaining refundable "
                                      f"${snap['remaining_refundable']:.2f} for capture {cid}; "
                                      f"code=EXCEEDS_REMAINING_BALANCE"))
            blocked_codes.append("EXCEEDS_REMAINING_BALANCE")
            continue
        rule_checks.append(_rule("duplicate_over_refund_guard", "PASS",
                                  f"capture {cid}: remaining refundable ${snap['remaining_refundable']:.2f}, "
                                  f"requesting ${requested:.2f}"))
        batch_total += requested

    if blocked_codes:
        code = blocked_codes[0]
        return _decision("BLOCK", rule_checks, "HIGH", f"Blocked by duplicate/over-refund guard ({code}).", idempotency_keys)

    # (c) Authorization Hold / High-Value & Bulk Guardrail.
    over_single = any(v > SINGLE_REFUND_HOLD_THRESHOLD for v in requested_by_id.values())
    over_batch = batch_total > BATCH_REFUND_HOLD_THRESHOLD
    over_bulk = len(ids) > MAX_BULK_REFUNDS_WITHOUT_HOLD
    detail = (f"single refund over ${SINGLE_REFUND_HOLD_THRESHOLD:.0f}: {over_single}; "
              f"batch total ${batch_total:.2f} over ${BATCH_REFUND_HOLD_THRESHOLD:.0f}: {over_batch}; "
              f"bulk count {len(ids)} over {MAX_BULK_REFUNDS_WITHOUT_HOLD}: {over_bulk}")
    if over_single or over_batch or over_bulk:
        rule_checks.append(_rule("authorization_hold_guard", "BLOCK",
                                  f"routed to Authorization Hold review instead of direct refund: {detail}; "
                                  f"code=OVER_LIMIT_HOLD_REQUIRED"))
        return _decision("HOLD_REQUIRED", rule_checks, "HIGH",
                          "Routed to Authorization Hold queue: exceeds single/batch/bulk refund limits.", idempotency_keys)

    rule_checks.append(_rule("authorization_hold_guard", "PASS", f"within limits ({detail})"))
    return _decision("ALLOW_WITH_CONFIRM", rule_checks, "MEDIUM",
                      "Refund is within limits and passes all guards; awaiting human confirmation.", idempotency_keys)
