"""Personal and service credentials over one operator-configured HTTPS connection."""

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
from django.views.decorators.debug import sensitive_variables

GRANT = re.compile(r"cvrot_[a-zA-Z0-9_-]{43}")
SERVICE_GRANT = re.compile(r"cvsvc_[a-zA-Z0-9_-]{43}")
SERVICE_KEY = re.compile(r"crbn_[a-zA-Z0-9_-]{43}")
SERVICE_ID = r"csk-[a-f0-9]{64}-[0-9]{10}"
LEVELS = ("View", "Create", "Edit", "Full")
PAT = re.compile(r"cvpat_[a-zA-Z0-9_-]{43}")
KEY = re.compile(r"[A-Z][A-Z0-9_]{0,63}")
UUID = r"[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}"
PATH = "/api/v1/phase-rotation"
ENROLL = "/api/v1/phase-connect"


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


def _decode(action, data, service=False):
    if action == "revoke":
        if data.get("revoked") is not True:
            raise RotationError("invalid_reply")
        return None, None
    parent = data["grantId"]
    if not re.fullmatch(SERVICE_ID if service else "pgr-" + UUID, parent):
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
        if (
            not (SERVICE_KEY if service else PAT).fullmatch(token)
            or not state.current
            or not state.current.active
        ):
            raise RotationError("invalid_reply")
    return state, token


def _options(data):
    limit = data["maxRateLimit"]
    rows = data["pages"]
    if (
        type(limit) is not int
        or not 1 <= limit <= 1_000_000
        or not isinstance(rows, list)
    ):
        raise RotationError("invalid_reply")
    pages = []
    seen = set()
    for row in rows:
        page, label, module, levels = (
            row["page"],
            row["label"],
            row["module"],
            row["levels"],
        )
        if (
            not all(
                isinstance(v, str) and v.isprintable() and 0 < len(v) <= 128
                for v in (page, label, module)
            )
            or page in seen
            or page.split(".")[0] in ("users", "settings", "workflows")
            or not isinstance(levels, list)
            or not levels
            or tuple(levels) != LEVELS[: len(levels)]
        ):
            raise RotationError("invalid_reply")
        pages.append({"page": page, "label": label, "module": module, "levels": levels})
        seen.add(page)
    return {"pages": pages, "maxRateLimit": limit}


@sensitive_variables()
def _request(origin, path, bearer, action, fields):
    if not origin or origin != carbon_origin() or path not in (ENROLL, PATH):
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
                path,
                json.dumps({"action": action, **fields}, separators=(",", ":")),
                {
                    "Authorization": "Bearer " + bearer,
                    "Content-Type": "application/json",
                },
            )
            response = client.getresponse()
            if path == ENROLL:
                if response.status == 401:
                    raise RotationError("reauth_required")
                if response.status == 403:
                    raise RotationError("identity")
                if response.status == 400:
                    raise RotationError("invalid")
            if response.status in (401, 403):
                raise RotationError("denied")
            if response.status == 409:
                raise RotationError("conflict")
            if response.status not in (200, 201):
                raise RotationError("unavailable")
            limit = 131072 if action == "systemOptions" else 8192
            raw = response.read(limit + 1)
        finally:
            client.close()
    except (OSError, http.client.HTTPException):
        raise RotationError("unavailable") from None
    try:
        data = json.loads(raw)
        if len(raw) > limit or not isinstance(data, dict):
            raise RotationError("invalid_reply")
        if action == "companies":
            companies = data["companies"]
            if not isinstance(companies, list):
                raise RotationError("invalid_reply")
            result = []
            seen = set()
            for row in companies:
                company_id, name = row["id"], row["name"]
                if (
                    not isinstance(company_id, str)
                    or not 0 < len(company_id) <= 128
                    or company_id in seen
                    or not isinstance(name, str)
                    or not name.strip()
                    or len(name) > 255
                    or not name.isprintable()
                ):
                    raise RotationError("invalid_reply")
                seen.add(company_id)
                result.append({"id": company_id, "name": name})
            return result
        if action == "systemOptions":
            return _options(data)
        if action in ("authorize", "authorizeSystem"):
            family = SERVICE_ID if action == "authorizeSystem" else "pgr-" + UUID
            if not re.fullmatch(family, data["grantId"]):
                raise RotationError("invalid_reply")
            return data["grantId"], _timestamp(data["grantExpiresAt"])
        return _decode(action, data, bool(SERVICE_GRANT.fullmatch(bearer)))
    except (ValueError, TypeError, KeyError, IndexError, OverflowError, RecursionError):
        raise RotationError("invalid_reply") from None


def carbon_call(origin, grant, action, **fields):
    if not (GRANT.fullmatch(grant) or SERVICE_GRANT.fullmatch(grant)) or action not in (
        "issue",
        "status",
        "retire",
        "revoke",
    ):
        raise RotationError("configuration")
    return _request(origin, PATH, grant, action, fields)


@sensitive_variables()
def enrollment_call(origin, token, action, **fields):
    if (
        action not in ("companies", "authorize", "systemOptions", "authorizeSystem")
        or not token
    ):
        raise RotationError("configuration")
    return _request(origin, ENROLL, token, action, fields)
