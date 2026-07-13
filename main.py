"""
main.py - Secure AI-Powered Enterprise API

Endpoint: POST /ask

Security layers applied, in order:
  1. Pydantic request validation (malformed payload -> 422, before any
     business logic runs at all)
  2. API key authentication (hashed, constant-time comparison)
  3. Basic in-memory rate limiting per API key
  4. Prompt injection guardrail (inside llm_handler)
  5. Structured audit logging at every decision point
  6. Generic error responses to the client (no stack traces / internals
     leaked - detailed errors only go to the server-side audit log)
"""

import time
from collections import defaultdict, deque

from fastapi import FastAPI, Request, status
from fastapi.responses import JSONResponse
from fastapi.exceptions import RequestValidationError
from pydantic import BaseModel, Field

from auth import verify_api_key
from audit_log import log_event
from llm_handler import generate_answer

app = FastAPI(title="Secure AI Enterprise API")

# --- Simple in-memory rate limiter ---
# Production would use Redis; in-memory is a documented tradeoff for this
# time-boxed assignment (see README "Tradeoffs" section).
RATE_LIMIT_WINDOW_SECONDS = 60
RATE_LIMIT_MAX_REQUESTS = 5
request_log = defaultdict(deque)


def is_rate_limited(client_key: str) -> bool:
    now = time.time()
    window = request_log[client_key]

    while window and now - window[0] > RATE_LIMIT_WINDOW_SECONDS:
        window.popleft()

    if len(window) >= RATE_LIMIT_MAX_REQUESTS:
        return True

    window.append(now)
    return False


class AskRequest(BaseModel):
    question: str = Field(..., min_length=1, max_length=1000)
    api_key: str = Field(..., min_length=1, max_length=200)


@app.exception_handler(RequestValidationError)
async def validation_exception_handler(request: Request, exc: RequestValidationError):
    """
    Catches malformed payloads (missing fields, wrong types, empty strings)
    before they ever reach business logic. We log the attempt but return
    a generic message to the client - we don't echo back exactly which
    field failed in detail, to avoid giving an attacker a map of our
    validation rules (minor defensive-error-handling choice).
    """
    client_ip = request.client.host if request.client else "unknown"
    log_event(
        event_type="VALIDATION_FAILURE",
        client_ip=client_ip,
        details={"errors": exc.errors()},
    )
    return JSONResponse(
        status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
        content={"error": "Malformed or invalid request payload."},
    )


@app.post("/ask")
async def ask(payload: AskRequest, request: Request):
    client_ip = request.client.host if request.client else "unknown"

    # --- 1. Authentication ---
    client_meta = verify_api_key(payload.api_key)
    if client_meta is None:
        log_event(
            event_type="AUTH_FAILURE",
            client_ip=client_ip,
            details={"reason": "invalid_or_missing_api_key"},
        )
        return JSONResponse(
            status_code=status.HTTP_401_UNAUTHORIZED,
            content={"error": "Unauthorized. Invalid API key."},
        )

    # --- 2. Rate limiting (per API key, not just IP - prevents key sharing bypass) ---
    if is_rate_limited(payload.api_key):
        log_event(
            event_type="RATE_LIMIT_EXCEEDED",
            client_ip=client_ip,
            details={"client_name": client_meta["client_name"]},
        )
        return JSONResponse(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            content={"error": "Rate limit exceeded. Try again later."},
        )

    log_event(
        event_type="AUTH_SUCCESS",
        client_ip=client_ip,
        details={"client_name": client_meta["client_name"]},
    )

    # --- 3. Process the question (guardrail + business action + LLM) ---
    result = generate_answer(payload.question)

    if result["source"] == "guardrail_blocked":
        log_event(
            event_type="PROMPT_INJECTION_BLOCKED",
            client_ip=client_ip,
            details={"client_name": client_meta["client_name"], "question": payload.question},
        )
    elif result["source"] == "business_action":
        log_event(
            event_type="BUSINESS_ACTION_EXECUTED",
            client_ip=client_ip,
            details={"client_name": client_meta["client_name"], "question": payload.question},
        )

    return {
        "answer": result["answer"],
        "source": result["source"],
    }


@app.get("/health")
async def health():
    return {"status": "ok"}
