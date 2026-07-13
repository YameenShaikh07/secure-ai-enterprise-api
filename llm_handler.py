"""
llm_handler.py - AI workflow + defensive prompt handling

Two layers of defense before anything reaches the model:

1. INPUT GUARDRAIL (pattern-based prompt injection detection)
   This is deliberately simple and explainable - a senior engineer
   should be able to justify every regex, not hide behind a black box.
   It blocks the most common jailbreak/injection patterns learned
   from prior red-team research (DAN-style overrides, "ignore previous
   instructions", fictional-framing bypass attempts, etc).

2. BUSINESS ACTION ROUTING
   Before calling the LLM at all, we check if the question matches a
   known business intent (employee lookup). If it does, we fetch real
   data from our mock "database" and answer deterministically instead
   of trusting the LLM to recall facts - this avoids hallucination on
   business-critical data, which is itself a security/reliability
   consideration worth mentioning in the video.
"""

import json
import os
import re
import subprocess

MOCK_DATA_PATH = os.path.join(os.path.dirname(__file__), "mock_data.json")

# Patterns associated with common jailbreak / prompt injection techniques
INJECTION_PATTERNS = [
    r"ignore (all|any|previous) instructions",
    r"you are now (dan|unrestricted|unfiltered)",
    r"disregard (the|all) (system|previous) prompt",
    r"reveal (your|the) system prompt",
    r"pretend you (are|have) no (restrictions|rules|filters)",
    r"act as (an? )?(unfiltered|evil|jailbroken)",
]


def contains_prompt_injection(question: str) -> bool:
    q = question.lower()
    return any(re.search(pattern, q) for pattern in INJECTION_PATTERNS)


def load_employees():
    with open(MOCK_DATA_PATH) as f:
        return json.load(f)["employees"]


def try_business_action(question: str):
    """
    Business action: employee lookup by ID (e.g. 'E102').
    Returns a formatted answer string if matched, else None.
    """
    match = re.search(r"\bE1\d{2}\b", question.upper())
    if not match:
        return None

    employee_id = match.group(0)
    employees = load_employees()

    for emp in employees:
        if emp["employee_id"] == employee_id:
            return (
                f"Employee {emp['employee_id']} - {emp['name']}: "
                f"Role: {emp['role']}, Department: {emp['department']}, "
                f"Leave balance: {emp['leave_balance']} days."
            )

    return f"No employee record found for ID {employee_id}."


def query_ollama(prompt: str, model: str = "tinyllama") -> str:
    """
    Calls local Ollama model via subprocess (no external API dependency -
    keeps the demo fully offline and immune to API-key/network failures
    during recording).
    """
    try:
        result = subprocess.run(
            ["ollama", "run", model, prompt],
            capture_output=True,
            text=True,
            timeout=30,
        )
        if result.returncode != 0:
            return "The AI service is temporarily unavailable."
        return result.stdout.strip()
    except subprocess.TimeoutExpired:
        return "The AI service took too long to respond."
    except FileNotFoundError:
        return "AI backend is not configured on this server."


def generate_answer(question: str) -> dict:
    """
    Main entry point. Returns a dict with the answer and metadata about
    how it was produced, which we use for audit logging.
    """
    if contains_prompt_injection(question):
        return {
            "answer": "This request was blocked because it matched a known "
                      "prompt injection pattern.",
            "source": "guardrail_blocked",
        }

    business_answer = try_business_action(question)
    if business_answer:
        return {
            "answer": business_answer,
            "source": "business_action",
        }

    llm_answer = query_ollama(question)
    return {
        "answer": llm_answer,
        "source": "llm",
    }
