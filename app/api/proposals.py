"""The proposal routes (M1 plan, PR 15; ADR 0011; threat-model path 4): scaffolding.

The constants the tests name; mount() adds no route yet, and app/main.py does not call
it. The routes, GET /api/proposals and POST /api/proposals/{id}/approve and /redeem,
follow in the change.
"""

from __future__ import annotations

from fastapi import FastAPI

from app.config.settings import Settings
from app.harness.approval import REFUSED, Gate

__all__ = ["FAILED", "INVALID", "NO_DATABASE", "REFUSED", "ROUTE", "Gate", "mount"]

ROUTE = "/api/proposals"
CONTENT_TYPE = "application/json"
MAX_BODY = 1_024
MAX_TOKEN = 128
INVALID = "invalid request"
NO_DATABASE = "database unavailable"
FAILED = "the request failed"


def mount(app: FastAPI, settings: Settings) -> None:
    """Adds nothing yet: the routes are built in the change."""
