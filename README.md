# Secure AI-Powered Enterprise API

A FastAPI backend that answers user questions and performs a real business
action (employee lookup), built with a security-first engineering approach.

## Architecture

```
Client Request
      │
      ▼
Pydantic Validation (reject malformed payloads before any logic runs)
      │
      ▼
API Key Authentication (hashed, constant-time comparison)
      │
      ▼
Rate Limiting (per API key, sliding window)
      │
      ▼
Prompt Injection Guardrail (pattern-based, blocks known jailbreak attempts)
      │
      ▼
Business Action Router (employee lookup) ──▶ if no match ──▶ Ollama LLM
      │
      ▼
Structured Audit Logging (every step above logs its outcome)
      │
      ▼
Response
```

## Tech Stack

- **FastAPI** — chosen for built-in Pydantic validation, which gives
  "reject malformed payloads" almost for free and keeps validation
  declarative rather than hand-rolled
- **Ollama (tinyllama)** — local LLM, zero external API dependency,
  removes network/API-key failure risk during a live demo
- **Pure Python stdlib** for auth/logging — no unnecessary third-party
  security libraries pulled in for a 60-minute build; every security
  control is something I can fully explain line by line

## Security Improvement Implemented

**API Key Authentication + Structured Audit Logging**

### What was implemented
- API keys are never compared with `==`. They're hashed with SHA-256 and
  compared using `hmac.compare_digest`, which runs in constant time.
- Valid key hashes are stored server-side; the raw key is never persisted.
- Every request — successful or rejected — writes a structured JSON audit
  log entry (`logs/audit.log`) recording event type, client IP, and context.

### Why it improves security
- `==` string comparison in Python short-circuits on the first mismatched
  character, which leaks timing information an attacker can use to guess
  a valid key byte-by-byte (CWE-208, a real and previously exploited class
  of vulnerability). `hmac.compare_digest` closes that side-channel.
- Audit logging turns "we got hacked" into "we can see exactly how, when,
  and reconstruct the attacker's request pattern" — without it, incident
  response is guesswork.

### Risk it prevents
- Timing-attack based API key recovery
- Silent unauthorized access with no forensic trail
- Inability to detect brute-force key guessing or abuse patterns after
  the fact

## Additional Defensive Layer: Prompt Injection Guardrail

Beyond the one required security control, a pattern-based guardrail blocks
common jailbreak/injection techniques (e.g. "ignore previous instructions",
"you are now DAN", "reveal your system prompt") before the question ever
reaches the LLM. This is included because AI-specific input validation is
a distinct risk class from traditional API security, and this role is
specifically an *AI Platform* Security Engineer position.

## Business Action

`POST /ask` supports employee record lookup (e.g. "What is the leave
balance for E102?"). Matching questions are answered deterministically
from a mock JSON dataset rather than trusting the LLM to recall factual
data — this avoids hallucination on business-critical information.

## Tradeoff Discussion

**Simplicity vs. Extensibility:** I used an in-memory Python dict for the
rate limiter and API key store rather than Redis or a proper secrets
manager. This was the right call for a 60-minute, single-instance demo —
it's fast to build and fully correct for this scope. In a real production
deployment this would not scale across multiple server instances and
would need to move to Redis (rate limiting) and a secrets manager like
AWS Secrets Manager or HashiCorp Vault (API keys), which I'd flag as the
very next iteration.

## How to Run

```bash
pip install -r requirements.txt
uvicorn main:app --reload
```

See `demo/test_requests.md` for exact test commands covering both
required test scenarios.

## Debugging Note

During testing, prompt injection payloads containing phrases like
"ignore previous instructions" were initially only checked with exact
string matching, which missed capitalization/wording variants attackers
would realistically use ("Ignore ALL previous instructions", "please
disregard the system prompt"). Root cause: naive `in` string check
instead of proper pattern matching. Fixed by moving to case-insensitive
regex patterns covering multiple phrasing variants of each known
technique, and validated against the test cases from my own prior
AI red-teaming research (see `ai-red-team-lab` repo).
