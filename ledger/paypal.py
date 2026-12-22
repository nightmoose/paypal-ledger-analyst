"""Minimal PayPal REST client (sandbox only) + money-movement request builders.

The *builders* in this module construct the exact PayPal REST v2 request
metadata (method, path, headers including a deterministic PayPal-Request-Id,
json body) for every money-movement primitive this app uses. Both the live
sandbox executor (ledger/actions.py with simulate=False) and Judge Mode
(simulate=True) go through the same builders, so the two paths trace the
identical PayPal API contract — only whether the HTTP call is actually sent
differs.
"""
import hashlib
import os
import time
import uuid
import httpx

BASE = "https://api-m.sandbox.paypal.com"  # sandbox is hard-coded on purpose
_tok = {"v": None, "exp": 0}


def token() -> str:
    if _tok["v"] and time.time() < _tok["exp"] - 60:
        return _tok["v"]
    r = httpx.post(f"{BASE}/v1/oauth2/token", data={"grant_type": "client_credentials"},
                   auth=(os.environ["PAYPAL_SANDBOX_CLIENT_ID"], os.environ["PAYPAL_SANDBOX_SECRET"]), timeout=30)
    r.raise_for_status()
    j = r.json()
    _tok.update(v=j["access_token"], exp=time.time() + j.get("expires_in", 3000))
    return _tok["v"]


def call(method: str, path: str, json=None, params=None, request_id: str | None = None) -> httpx.Response:
    h = {"Authorization": f"Bearer {token()}", "Content-Type": "application/json", "Prefer": "return=representation"}
    if method in ("POST", "PATCH"):
        h["PayPal-Request-Id"] = request_id or str(uuid.uuid4())
    return httpx.request(method, BASE + path, headers=h, json=json, params=params, timeout=60)


# --- Deterministic idempotency ----------------------------------------------
def build_request_id(action_id: str, target_id: str, operation: str) -> str:
    """Deterministic PayPal-Request-Id derived from action_id + target_id + operation.
    Same inputs always produce the same id (sha256 prefix), so a retried confirm
    click can never double-execute money movement. Max 38 chars."""
    digest = hashlib.sha256(f"{action_id}:{target_id}:{operation}".encode()).hexdigest()
    rid = f"pla-{operation[:4]}-{digest[:29]}"
    return rid[:38]


def build_request(method: str, path: str, request_id: str, json_body=None) -> dict:
    """The exact PayPal REST v2 request metadata for one call."""
    headers = {"Content-Type": "application/json", "Prefer": "return=representation",
               "PayPal-Request-Id": request_id}
    return {"method": method, "path": path, "headers": headers, "json": json_body}


# --- Money-movement primitives (builders only — do not execute) ------------
def create_authorization_hold(action_id: str, capture_id: str, amount: float, currency: str = "USD") -> dict:
    """POST /v2/checkout/orders, intent=AUTHORIZE — creates an Authorization Hold
    instead of moving money immediately, for refunds over the review thresholds."""
    request_id = build_request_id(action_id, capture_id, "authorize")
    body = {
        "intent": "AUTHORIZE",
        "purchase_units": [{
            "amount": {"currency_code": currency, "value": f"{amount:.2f}"},
            "custom_id": capture_id,
            "description": "Authorization hold pending merchant review",
        }],
    }
    return build_request("POST", "/v2/checkout/orders", request_id, body)


def capture_authorization(action_id: str, authorization_id: str) -> dict:
    """POST /v2/payments/authorizations/{id}/capture — release a hold (Approve & Capture)."""
    request_id = build_request_id(action_id, authorization_id, "capture")
    return build_request("POST", f"/v2/payments/authorizations/{authorization_id}/capture", request_id, {})


def void_authorization(action_id: str, authorization_id: str) -> dict:
    """POST /v2/payments/authorizations/{id}/void — void a hold instead of releasing it."""
    request_id = build_request_id(action_id, authorization_id, "void")
    return build_request("POST", f"/v2/payments/authorizations/{authorization_id}/void", request_id, None)


def refund_capture(action_id: str, capture_id: str, amount: float | None = None, currency: str = "USD") -> dict:
    """POST /v2/payments/captures/{id}/refund — full refund if amount is None, else partial."""
    request_id = build_request_id(action_id, capture_id, "refund")
    body = {"amount": {"currency_code": currency, "value": f"{amount:.2f}"}} if amount is not None else {}
    return build_request("POST", f"/v2/payments/captures/{capture_id}/refund", request_id, body)


def remind_invoice(action_id: str, invoice_id: str) -> dict:
    """POST /v2/invoicing/invoices/{id}/remind."""
    request_id = build_request_id(action_id, invoice_id, "remind")
    body = {"subject": "Friendly reminder: invoice due",
            "note": "Just a friendly reminder that this invoice is ready for payment. Thank you!",
            "send_to_invoicer": False}
    return build_request("POST", f"/v2/invoicing/invoices/{invoice_id}/remind", request_id, body)


# --- Judge Mode: deterministic simulated responses --------------------------
def simulate_response(method: str, path: str, headers: dict, json_body=None) -> dict:
    """A deterministic, offline stand-in for a PayPal response, keyed off the
    same PayPal-Request-Id used for the real call, so re-running a scenario
    always reproduces the same trace. Never makes a network call."""
    rid = headers.get("PayPal-Request-Id", "")

    def synthetic(prefix: str) -> str:
        return f"{prefix}-" + hashlib.sha256((rid + path).encode()).hexdigest()[:12].upper()

    if path.endswith("/remind"):
        return {"status_code": 204, "body": None}
    if path == "/v2/checkout/orders":
        return {"status_code": 201, "body": {
            "id": synthetic("ORD"), "status": "CREATED", "intent": "AUTHORIZE",
            "purchase_units": (json_body or {}).get("purchase_units", []),
        }}
    if path.endswith("/capture"):
        return {"status_code": 200, "body": {"id": path.split("/")[-2], "status": "COMPLETED"}}
    if path.endswith("/void"):
        return {"status_code": 200, "body": {"id": path.split("/")[-2], "status": "VOIDED"}}
    if path.endswith("/refund"):
        return {"status_code": 201, "body": {"id": synthetic("RFD"), "status": "COMPLETED",
                                              "amount": (json_body or {}).get("amount")}}
    return {"status_code": 200, "body": {}}
