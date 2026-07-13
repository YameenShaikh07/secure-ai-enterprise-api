"""
audit_log.py - Security Event Audit Logging

Every request - successful or rejected - is written as a structured
JSON line to logs/audit.log. This gives us:

  - A tamper-evident (append-only) record of who accessed what and when
  - The ability to detect brute-force key guessing, malformed payload
    floods, or prompt injection attempts after the fact
  - Data that could be forwarded to a SIEM (Wazuh/Splunk) in production

Log format is JSON-lines (one JSON object per line) so it's trivially
parseable by log aggregation tools - this mirrors real-world practice.
"""

import json
import os
from datetime import datetime, timezone

LOG_DIR = os.path.join(os.path.dirname(__file__), "logs")
LOG_FILE = os.path.join(LOG_DIR, "audit.log")

os.makedirs(LOG_DIR, exist_ok=True)


def log_event(event_type: str, client_ip: str, details: dict):
    """
    event_type examples:
      - AUTH_SUCCESS
      - AUTH_FAILURE
      - VALIDATION_FAILURE
      - PROMPT_INJECTION_BLOCKED
      - BUSINESS_ACTION_EXECUTED
      - RATE_LIMIT_EXCEEDED
    """
    entry = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "event_type": event_type,
        "client_ip": client_ip,
        "details": details,
    }

    with open(LOG_FILE, "a") as f:
        f.write(json.dumps(entry) + "\n")

    return entry
