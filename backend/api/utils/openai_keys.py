"""OpenAI project administration over one operator-configured HTTPS endpoint."""

import http.client
import json
import os
import re
import ssl
from urllib.parse import quote, urlencode, urlsplit

from django.conf import settings
from django.views.decorators.debug import sensitive_variables

KEY = re.compile(r"[A-Z][A-Z0-9_]{0,63}")
ADMIN_KEY = re.compile(r"sk-[A-Za-z0-9_-]{16,}")
NAME_PREFIX = re.compile(r"[a-zA-Z0-9_-]{2,40}")
PROJECTS = "/organization/projects"
MAX_REPLY = 128 * 1024
MAX_PAGES = 50


class OpenAIError(Exception):
    """Never propagate provider messages or request contents."""

    CODES = (
        "access",
        "configuration",
        "conflict",
        "denied",
        "edited",
        "invalid",
        "invalid_reply",
        "not_found",
        "occupied",
        "reauth_required",
        "storage",
        "unavailable",
        "waiting",
    )

    def __init__(self, code, *, sa_id=None):
        self.code = code if code in self.CODES else "invalid_reply"
        # A malformed issue reply may still identify an account to clean up.
        self.sa_id = sa_id
        super().__init__(self.code)


def openai_origin():
    origin = os.getenv("OPENAI_ROTATION_ORIGIN", "")
    if (
        settings.APP_HOST == "cloud"
        or len(origin) > 255
        or not re.fullmatch(
            r"https://[a-zA-Z0-9][a-zA-Z0-9.-]*(?::[0-9]{1,5})?(?:/[a-zA-Z0-9._/-]*)?",
            origin,
        )
    ):
        return ""
    target = urlsplit(origin)
    try:
        if target.port == 0:
            return ""
    except ValueError:
        return ""
    if (
        any(
            not label or len(label) > 63 or label.startswith("-") or label.endswith("-")
            for label in target.hostname.split(".")
        )
        or ".." in target.path
        or "//" in target.path
        or "." in target.path.split("/")
    ):
        return ""
    return origin.rstrip("/")


@sensitive_variables()
def _request(origin, method, path, admin_key, *, params=None, body=None):
    if not origin or origin != openai_origin():
        raise OpenAIError("configuration")
    if not isinstance(admin_key, str) or not ADMIN_KEY.fullmatch(admin_key):
        raise OpenAIError("invalid")
    target = urlsplit(origin)
    url = target.path + path
    if params:
        url += "?" + urlencode(params)
    try:
        context = ssl.create_default_context(
            cafile=os.getenv("OPENAI_ROTATION_CA") or None
        )
        client = http.client.HTTPSConnection(
            target.hostname, target.port or 443, timeout=10, context=context
        )
        try:
            # No redirects, proxy environment, browser headers or cookie jar.
            client.request(
                method,
                url,
                json.dumps(body) if body is not None else None,
                {
                    "Authorization": "Bearer " + admin_key,
                    "Content-Type": "application/json",
                },
            )
            response = client.getresponse()
            status = response.status
            if status in (401, 403):
                raise OpenAIError("denied")
            if status == 404:
                raise OpenAIError("not_found")
            if status == 409:
                raise OpenAIError("conflict")
            if status == 429 or status >= 500:
                raise OpenAIError("unavailable")
            if method == "DELETE" and status in (200, 204):
                return None
            if status != 200 and not (method == "POST" and status == 201):
                raise OpenAIError("invalid_reply")
            raw = response.read(MAX_REPLY + 1)
        finally:
            client.close()
    except (OSError, http.client.HTTPException):
        raise OpenAIError("unavailable") from None
    if not isinstance(raw, bytes) or len(raw) > MAX_REPLY:
        raise OpenAIError("invalid_reply")
    try:
        data = json.loads(raw)
    except (ValueError, TypeError, RecursionError):
        raise OpenAIError("invalid_reply") from None
    if not isinstance(data, dict):
        raise OpenAIError("invalid_reply")
    return data


def valid_id(value):
    return (
        isinstance(value, str)
        and re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}", value)
        and ".." not in value
        and not ADMIN_KEY.search(value)
    )


@sensitive_variables()
def validate_admin_key(origin, admin_key):
    page = _request(origin, "GET", PROJECTS, admin_key, params={"limit": 1})
    if not isinstance(page.get("data"), list):
        raise OpenAIError("invalid_reply")
    return True


@sensitive_variables()
def list_projects(origin, admin_key):
    projects = []
    seen = set()
    params = {"limit": 100}
    for _ in range(MAX_PAGES):
        page = _request(origin, "GET", PROJECTS, admin_key, params=params)
        rows = page.get("data")
        more = page.get("has_more", False)
        if not isinstance(rows, list) or len(rows) > 100 or not isinstance(more, bool):
            raise OpenAIError("invalid_reply")
        for row in rows:
            if not isinstance(row, dict) or not valid_id(row.get("id")):
                raise OpenAIError("invalid_reply")
            project_id = row["id"]
            if project_id in seen:
                raise OpenAIError("invalid_reply")
            seen.add(project_id)
            if row.get("status") == "archived":
                continue
            name = row.get("name")
            if (
                not isinstance(name, str)
                or not name.strip()
                or len(name) > 255
                or not name.isprintable()
                or ADMIN_KEY.search(name)
            ):
                raise OpenAIError("invalid_reply")
            projects.append({"id": project_id, "name": name})
        if not more:
            return projects
        if not rows or page.get("last_id", rows[-1]["id"]) != rows[-1]["id"]:
            raise OpenAIError("invalid_reply")
        params = {"limit": 100, "after": rows[-1]["id"]}
    raise OpenAIError("invalid_reply")


def _accounts_path(project_id):
    if not valid_id(project_id):
        raise OpenAIError("invalid")
    return f"{PROJECTS}/{quote(project_id, safe='')}/service_accounts"


@sensitive_variables()
def create_service_account(origin, admin_key, project_id, name):
    data = _request(
        origin, "POST", _accounts_path(project_id), admin_key, body={"name": name}
    )
    sa_id = data.get("id")
    if not valid_id(sa_id):
        raise OpenAIError("invalid_reply")
    key = data.get("api_key")
    if (
        not isinstance(key, dict)
        or not valid_id(key.get("id"))
        or not isinstance(key.get("value"), str)
        or not ADMIN_KEY.fullmatch(key["value"])
        or key["value"] == admin_key
    ):
        raise OpenAIError("invalid_reply", sa_id=sa_id)
    return sa_id, key["id"], key["value"]


@sensitive_variables()
def delete_service_account(origin, admin_key, project_id, sa_id):
    if not valid_id(sa_id):
        raise OpenAIError("invalid")
    path = _accounts_path(project_id) + "/" + quote(sa_id, safe="")
    try:
        _request(origin, "DELETE", path, admin_key)
    except OpenAIError as exc:
        if exc.code != "not_found":
            raise
