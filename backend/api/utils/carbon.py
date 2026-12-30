"""Carbon PAT delegation over one operator-configured, verified HTTPS connection."""

import http.client
import json
import os
import re
import ssl
from dataclasses import dataclass
from datetime import datetime
from urllib.parse import urlsplit

from django.conf import settings
from django.utils import timezone
from django.utils.dateparse import parse_datetime

GRANT = re.compile(r"cvrot_[a-zA-Z0-9_-]{43}")
PAT = re.compile(r"cvpat_[a-zA-Z0-9_-]{43}")
KEY = re.compile(r"[A-Z][A-Z0-9_]{0,63}")
UUID = r"[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}"
PATH = "/api/v1/phase-rotation"


class RotationError(Exception):
    """Only fixed, non-sensitive codes may leave the integration."""

    def __init__(self, code):
        self.code = code
        super().__init__(code)


def carbon_origin():
    origin = os.getenv("CARBON_ROTATION_ORIGIN", "").rstrip("/")
    if settings.APP_HOST == "cloud" or not re.fullmatch(
        r"https://[a-zA-Z0-9][a-zA-Z0-9.-]*(?::[0-9]{1,5})?", origin
    ):
        return ""
    try:
        if len(origin) > 255 or urlsplit(origin).port == 0:
            return ""
    except ValueError:
        return ""
    return origin


def _timestamp(value):
    result = parse_datetime(value) if isinstance(value, str) else None
    if not result or timezone.is_naive(result):
        raise RotationError("invalid_reply")
    return result


@dataclass(frozen=True)
class Generation:
    id: str
    expires_at: datetime
    active: bool
    used: bool


def _generation(value, parent):
    if value is None:
        return None
    if (
        not isinstance(value, dict)
        or not re.fullmatch(parent + "-" + UUID, value["id"])
        or not isinstance(value["active"], bool)
        or not isinstance(value["used"], bool)
    ):
        raise RotationError("invalid_reply")
    return Generation(
        value["id"], _timestamp(value["expiresAt"]), value["active"], value["used"]
    )


@dataclass(frozen=True)
class State:
    grant_id: str
    grant_expires_at: datetime
    current: Generation | None
    previous: Generation | None


def _decode(action, data):
    if action == "revoke":
        if data.get("revoked") is not True:
            raise RotationError("invalid_reply")
        return None, None
    parent = data["grantId"]
    if not re.fullmatch("pgr-" + UUID, parent):
        raise RotationError("invalid_reply")
    state = State(
        parent,
        _timestamp(data["grantExpiresAt"]),
        _generation(data["current"], parent),
        _generation(data["previous"], parent),
    )
    for row in (state.current, state.previous):
        if row and row.expires_at > state.grant_expires_at:
            raise RotationError("invalid_reply")
    token = None
    if action == "issue":
        token = data["token"]
        if not PAT.fullmatch(token) or not state.current or not state.current.active:
            raise RotationError("invalid_reply")
    return state, token


def carbon_call(origin, grant, action, **fields):
    if not origin or origin != carbon_origin() or not GRANT.fullmatch(grant):
        raise RotationError("configuration")
    target = urlsplit(origin)
    try:
        context = ssl.create_default_context(
            cafile=os.getenv("CARBON_ROTATION_CA") or None
        )
        client = http.client.HTTPSConnection(
            target.hostname, target.port or 443, context=context, timeout=5
        )
        try:
            # No redirects, proxy environment, cookies or browser-supplied URLs.
            client.request(
                "POST",
                PATH,
                json.dumps({"action": action, **fields}),
                {
                    "Authorization": "Bearer " + grant,
                    "Content-Type": "application/json",
                },
            )
            response = client.getresponse()
            if response.status in (401, 403):
                raise RotationError("denied")
            if response.status == 409:
                raise RotationError("conflict")
            if response.status not in (200, 201):
                raise RotationError("unavailable")
            raw = response.read(8193)
        finally:
            client.close()
    except (OSError, http.client.HTTPException):
        raise RotationError("unavailable") from None
    try:
        data = json.loads(raw)
        if len(raw) > 8192 or not isinstance(data, dict):
            raise RotationError("invalid_reply")
        return _decode(action, data)
    except (ValueError, TypeError, KeyError, OverflowError, RecursionError):
        raise RotationError("invalid_reply") from None
