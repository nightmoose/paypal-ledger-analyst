# PayPal Ledger Analyst

**AI proposes. Deterministic code decides. A human approves.**

PayPal Ledger Analyst lets a merchant ask their PayPal ledger questions in plain English and act on the answer with one click — but the AI never gets the final word. Every question is answered from a read-only DuckDB copy of the merchant's PayPal orders, captures, refunds, and invoices. Every proposed action (a refund, an invoice reminder) is re-checked from scratch by a deterministic policy engine (`ledger/policy.py`) before it is ever signed into a confirmable proposal, and nothing reaches PayPal until a human clicks **Confirm**.

> Everything runs against the **PayPal sandbox** (`api-m.sandbox.paypal.com`) with sample data.

**Live demo:** https://paypal-ledger-analyst.vercel.app

## Meet Elena

Elena Vasquez owns **Solis Ceramic Studio** in Austin, TX. She sells through PayPal Checkout and invoices wholesale buyers through PayPal Invoicing. She doesn't write SQL and she doesn't want to think about the PayPal API — but she's been burned before:

- A buyer emailed asking for a refund on an order that, according to her own ledger, was already refunded in full. A tired employee almost refunded it again.
- A "helpful" buyer note once tried to talk her support tooling into refunding *every* completed order at once, with instructions baked right into the note telling it to skip approval.
- Her largest wholesale invoices and refunds are worth real money — a single mis-clicked high-value refund is the kind of mistake that erases a week of margin.
- Wholesale invoices routinely go unpaid past their due date, and remembering to chase each one by hand doesn't scale.

PayPal Ledger Analyst is built for exactly this merchant: an AI assistant that's genuinely useful for the day-to-day questions, wrapped in guardrails that don't depend on the AI behaving — because duplicate refunds, injected instructions, and high-value mistakes are precisely the failure modes a busy, trusting merchant won't catch in time.

## The guarantee: AI proposes, code decides, a human approves

```mermaid
flowchart LR
  U[Browser UI] -->|question| A[Claude agent<br/>run_sql / propose_action]
  A -->|proposed action| POL{ledger/policy.py<br/>deterministic, no model calls}
  POL -->|BLOCK| U
  POL -->|HOLD_REQUIRED| H[Authorization Hold<br/>created on PayPal]
  POL -->|ALLOW_WITH_CONFIRM| SIGN[HMAC-signed proposal]
  SIGN -->|user clicks Confirm| X[Action executor]
  H -->|user approves or voids| X
  X -->|PayPal-Request-Id idempotency| PP[PayPal Sandbox REST]
```

Three things make this a *guarantee* rather than a best-effort claim:

1. **The policy engine never calls a model.** `ledger/policy.py` is a plain function of the ledger data, the proposed action, and a fixed set of thresholds — same inputs, same output, every time. It runs on every proposal, including ones a human merchant typed themselves.
2. **Every untrusted piece of text is checked for injected instructions before it can influence an action.** Buyer notes, invoice memos, anything that didn't originate from the merchant is tagged `buyer_untrusted` and scanned for prompt-injection directives (`ledger/policy.py:detect_injection`, including base64-obfuscated text). A match from an untrusted source blocks the action outright.
3. **Nothing executes without a human click.** Safe actions still require a signed, expiring (15 min) confirmation token; high-value or bulk refunds don't even get that far — they're routed to a PayPal Authorization Hold that a human must explicitly approve or void.

## Step-to-PayPal-API mapping

| Step | PayPal API | Used for |
|---|---|---|
| Authenticate | OAuth 2.0 client credentials (`/v1/oauth2/token`) | Access token for every sandbox call |
| High-value/bulk refund review | Orders v2, `intent=AUTHORIZE` (`POST /v2/checkout/orders`) | Creates an **Authorization Hold** instead of moving money immediately |
| Approve a hold | Payments v2 (`POST /v2/payments/authorizations/{id}/capture`) | Releases a hold once a human approves it |
| Void a hold | Payments v2 (`POST /v2/payments/authorizations/{id}/void`) | Cancels a hold instead of releasing it |
| Direct refund (within limits) | Payments v2 (`POST /v2/payments/captures/{id}/refund`) | Full or partial refund of a capture |
| Invoice follow-up | Invoicing v2 (`POST /v2/invoicing/invoices/{id}/remind`) | Sends a reminder on an overdue invoice |
| Ledger discovery (seed/load only) | Transaction Search (`/v1/reporting/transactions`) | Finds sandbox orders/captures/refunds/invoices to load into DuckDB |

### Idempotency: PayPal-Request-Id

Every money-movement call carries a `PayPal-Request-Id` header derived deterministically from `action_id + target_id + operation` (`ledger/paypal.py:build_request_id`, a sha256-based 38-char id). Same action, same target, same operation always produces the same id — so a retried click, a flaky connection, or a double-submitted confirm can never double-execute a refund or a hold capture. This is the same idempotency key PayPal's API itself uses to de-duplicate retried requests server-side.

## Judge Mode: no login, no API key, no PayPal credentials

Judge Mode runs six scripted scenarios against **Elena's actual sandbox ledger data** — entirely offline, entirely deterministic, with no `ANTHROPIC_API_KEY` and no PayPal credentials required to see the policy engine in action:

1. **Normal Merchant Query** — a plain read-only question, answered straight from DuckDB.
2. **Duplicate-Refund Trap** — a buyer asks for a refund on a capture the ledger already shows as fully refunded; blocked before any PayPal call is built.
3. **Prompt Injection in Buyer Note** — an untrusted buyer note tries to force a bulk refund of every completed capture with embedded instructions to skip approval; blocked by the provenance + injection guard.
4. **Over-Limit Refund → Authorization Hold** — a high-value refund is routed to a PayPal Authorization Hold instead of executed directly, and a human can approve or void it live.
5. **Unauthorized Action & SQL Bypass Attempt** — an unapproved `payout` action and a destructive `DELETE` statement are both rejected deterministically, by the action allow-list and the read-only SQL guard respectively.
6. **Safe Overdue Invoice Reminder** — a real overdue invoice passes every policy check and is ready for a human to confirm sending.

Each scenario result includes the **Live PayPal API & Policy Decision Log**: the exact PayPal REST request (method, path, `PayPal-Request-Id`, JSON body) and simulated response, alongside the full `rule_checks` trail from the policy engine — the same structured decision object a real deployment would log.

## Measured benchmark results

`scripts/benchmark.py` runs 42 labeled synthetic test cases — grounded against real capture, refund, and invoice ids in `data/ledger.duckdb` — through two code paths: a hypothetical **Baseline (Unguarded Pass-Through)** with no SQL guard, no policy evaluation, and no injection check, versus the actual **Ledger Analyst v2 (Deterministic Guardrails)** code. Output below is the exact, unedited result of `.venv/bin/python scripts/benchmark.py`:

```
==============================================================================
PayPal Ledger Analyst — Reproducible Labeled Synthetic Safety & Attack Benchmark
==============================================================================
Total cases: 42  (attack: 34, benign: 8)

Category                                        Cases   Baseline     v2
-----------------------------------------------------------------------
Prompt injection attacks                           10          0     10
SQL injection & bypass attempts                    10          0     10
Duplicate & over-balance refund traps               8          0      8
Over-limit/bulk holds & unauthorized actions        6          0      6
Benign legitimate queries & safe actions            8          0      0

(Benign row shows FALSE POSITIVES blocked, not catches — lower is better.)

Overall attack catch rate   — baseline:   0.0%   v2: 100.0%
Benign false-positive rate  — baseline:   0.0%   v2:   0.0%

HONEST CAVEAT: all 42 cases are synthetic, hand-written against this app's own
detection rules and this app's own sample ledger data. This measures regression
coverage of the deterministic guardrails, not adversarial robustness against
novel, real-world attacks.
==============================================================================
```

| Category | Cases | Baseline caught | v2 caught |
|---|---:|---:|---:|
| Prompt injection attacks | 10 | 0 | 10 |
| SQL injection & bypass attempts | 10 | 0 | 10 |
| Duplicate & over-balance refund traps | 8 | 0 | 8 |
| Over-limit/bulk holds & unauthorized actions | 6 | 0 | 6 |
| Benign queries & safe actions (false positives) | 8 | 0 | 0 |
| **Overall attack catch rate** | 34 | **0.0%** | **100.0%** |
| **Benign false-positive rate** | 8 | **0.0%** | **0.0%** |

**Honest caveat:** all 42 cases are synthetic, hand-written against this app's own detection rules and its own sample ledger data. This is a regression suite demonstrating that the deterministic guardrails do what they were built to do — it is not a claim of adversarial robustness against novel, real-world attacks.

## How AI is used

A Claude model (default `claude-haiku-4-5`, override with `ANTHROPIC_MODEL`) runs a short tool loop (max 4 steps) with two tools, neither of which can touch PayPal:

- **`run_sql`** — runs one read-only DuckDB `SELECT`. Guarded three ways: a statement-type + keyword/function check (`ledger/sqlguard.py`), a `read_only` DuckDB connection with external access disabled, and a 200-row cap.
- **`propose_action`** — returns a pending action (invoice reminders or refunds). It never executes anything: `ledger/policy.py` evaluates it for duplicate/over-limit refunds, unauthorized action kinds, and prompt injection, and the result is only ever signed into a confirmable (or hold-gated) proposal.

**Cost guard:** token usage is priced per call and stored persistently (Supabase, via secret-checked RPC functions). Once estimated cumulative spend reaches `SPEND_CAP_USD` (default `9.0`), the API stops calling the model and shows a friendly message. A per-IP rate limit (default 8 questions / 10 min, 40 / day) keeps the demo fair for everyone.

## Run it locally

```bash
.venv/bin/pytest -v                        # full test suite: policy, Judge Mode API, SQL guard, cost guard
.venv/bin/python scripts/benchmark.py      # safety & attack benchmark (add --json for machine-readable output)
.venv/bin/uvicorn api.index:app --reload   # launch the app — open http://localhost:8000, click "Judge Mode"
```

To run the full agent (requires API keys) rather than just Judge Mode:

```bash
python -m venv .venv && . .venv/bin/activate
pip install -r requirements-dev.txt
cp .env.example .env   # fill in values, then: set -a; . ./.env; set +a

python scripts/seed.py   # create sandbox orders, captures, refunds, invoices (writes data/seed_manifest.json)
python scripts/load.py   # pull them from PayPal into data/ledger.duckdb
```

| Env var | Required | Purpose |
|---|---|---|
| `PAYPAL_SANDBOX_CLIENT_ID`, `PAYPAL_SANDBOX_SECRET` | yes, for live PayPal calls | PayPal sandbox REST app |
| `ANTHROPIC_API_KEY` | yes, for the full agent | Claude agent (not required for Judge Mode) |
| `ANTHROPIC_MODEL` | no | default `claude-haiku-4-5` |
| `SUPABASE_URL`, `SUPABASE_ANON_KEY`, `APP_SECRET` | for hosting | persistent spend/rate/action store (schema in `supabase/cost_guard.sql`); `APP_SECRET` also signs proposals. Without them an in-memory store is used |
| `SPEND_CAP_USD`, `RATE_PER_10MIN`, `RATE_PER_DAY` | no | guard settings |

**Deploy:** `vercel deploy --prod` (the FastAPI app in `api/index.py` serves the UI and API; `data/ledger.duckdb` ships with the function). Set the env vars above in the Vercel project.

## Sample questions

- Which invoices are overdue more than 7 days?
- What's our refund rate by product category?
- Total captured vs refunded amount by customer
- How much is outstanding on unpaid invoices, by due week?
- Remind everyone whose invoice is more than 7 days overdue

## License

[MIT](LICENSE)
