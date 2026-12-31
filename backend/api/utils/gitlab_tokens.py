"""GitLab REST API for a single operator-configured HTTPS origin."""

import http.client
import json
import os
import re
import ssl
from datetime import UTC, date, datetime
from urllib.parse import urlencode, urlsplit

from django.conf import settings
from django.views.decorators.debug import sensitive_variables

ALLOWED_SCOPES = {
    "api",
    "read_api",
    "read_user",
    "create_runner",
    "manage_runner",
    "k8s_proxy",
    "self_rotate",
    "read_repository",
    "write_repository",
    "read_registry",
    "write_registry",
    "read_virtual_registry",
    "write_virtual_registry",
    "ai_features",
}
ALLOWED_ACCESS_LEVELS = (10, 20, 30, 40, 50)
TOKEN_KINDS = ("project", "group", "user_pat", "self_pat")
KEY = re.compile(r"[A-Z][A-Z0-9_]{0,63}")
_LABEL = r"[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?"
_ORIGIN = re.compile(
    rf"https://{_LABEL}(?:\.{_LABEL})*(?::[0-9]{{1,5}})?(?:/[a-zA-Z0-9._~-]+)*/?"
)
# Project pages include nested metadata for up to 100 projects.
_MAX_RESPONSE = 4 * 1024 * 1024


class GitLabError(Exception):
    """Only fixed error codes may cross the API, job or logging boundary."""

    def __init__(self, code):
        self.code = (
            code
            if code
            in (
                "access",
                "admin_required",
                "bound",
                "configuration",
                "conflict",
                "denied",
                "edited",
                "expired",
                "invalid",
                "invalid_reply",
                "not_found",
                "occupied",
                "reauth_required",
                "storage",
                "unavailable",
                "waiting",
            )
            else "invalid_reply"
        )
        super().__init__(self.code)


def _origin(value):
    if (
        settings.APP_HOST == "cloud"
        or len(value) > 255
        or not _ORIGIN.fullmatch(value)
        or ".." in value
        or "." in value.split("/")
    ):
        return ""
    try:
        if urlsplit(value).port == 0:
            return ""
    except ValueError:
        return ""
    return value.rstrip("/")


def gitlab_origin():
    return _origin(os.getenv("GITLAB_ROTATION_ORIGIN", ""))


def gitlab_public_origin():
    return _origin(os.getenv("GITLAB_PUBLIC_ORIGIN") or gitlab_origin())


def numeric_id(value, code="invalid"):
    if type(value) not in (str, int) or not re.fullmatch(
        r"[1-9][0-9]{0,63}", str(value)
    ):
        raise GitLabError(code)
    return str(value)


@sensitive_variables()
def validate_token(token, code="invalid"):
    if not isinstance(token, str) or not re.fullmatch(r"[!-~]{1,8192}", token):
        raise GitLabError(code)
    return token


def parse_expires_at(value):
    """GitLab dates expire at the beginning of the indicated day in UTC."""
    try:
        if isinstance(value, str) and re.fullmatch(
            r"[0-9]{4}-[0-9]{2}-[0-9]{2}(?:[T ].+)?", value
        ):
            timestamp = datetime.fromisoformat(value)
            if timestamp.tzinfo is None:
                timestamp = timestamp.replace(tzinfo=UTC)
            return timestamp.astimezone(UTC)
    except (ValueError, OverflowError):
        pass
    raise GitLabError("invalid_reply")


def _expiry_date(value):
    if isinstance(value, datetime):
        value = value.date()
    if isinstance(value, date):
        return value.isoformat()
    try:
        if isinstance(value, str) and date.fromisoformat(value).isoformat() == value:
            return value
    except ValueError:
        pass
    raise GitLabError("invalid")


@sensitive_variables()
def _request(origin, method, path, token, *, params=None, body=None):
    if not origin or origin != gitlab_origin() or not path.startswith("/api/v4/"):
        raise GitLabError("configuration")
    validate_token(token)
    target = urlsplit(origin)
    path = target.path + path
    if params:
        path += "?" + urlencode(params)
    headers = {"Private-Token": token, "Accept": "application/json"}
    payload = None
    if body is not None:
        headers["Content-Type"] = "application/json"
        payload = json.dumps(body)
    try:
        context = ssl.create_default_context(
            cafile=os.getenv("GITLAB_ROTATION_CA") or None
        )
        client = http.client.HTTPSConnection(
            target.hostname, target.port or 443, context=context, timeout=10
        )
        try:
            # No proxy environment, cookies or redirects, including redirects from GitLab.
            client.request(method, path, payload, headers)
            response = client.getresponse()
            if method == "DELETE" and response.status in (200, 204):
                return None
            if method == "DELETE" or response.status not in (200, 201):
                raise GitLabError(
                    {
                        400: "invalid",
                        401: "denied",
                        403: "denied",
                        404: "not_found",
                        409: "conflict",
                        422: "invalid",
                    }.get(response.status, "unavailable")
                )
            raw = response.read(_MAX_RESPONSE + 1)
        finally:
            client.close()
    except (OSError, http.client.HTTPException, ValueError):
        raise GitLabError("unavailable") from None

    if len(raw) > _MAX_RESPONSE:
        raise GitLabError("invalid_reply")
    try:
        data = json.loads(raw)
    except (ValueError, TypeError, RecursionError, OverflowError):
        raise GitLabError("invalid_reply") from None
    if not isinstance(data, list if params and "per_page" in params else dict):
        raise GitLabError("invalid_reply")
    return data


@sensitive_variables()
def get_current_user(origin, token):
    user = _request(origin, "GET", "/api/v4/user", token)
    numeric_id(user.get("id"), "invalid_reply")
    if not isinstance(user.get("is_admin", False), bool):
        raise GitLabError("invalid_reply")
    return user


@sensitive_variables()
def _targets(origin, token, resource, field, **filters):
    result = []
    for page in range(1, 51):
        rows = _request(
            origin,
            "GET",
            f"/api/v4/{resource}",
            token,
            params={**filters, "per_page": 100, "page": page},
        )
        if not isinstance(rows, list) or len(rows) > 100:
            raise GitLabError("invalid_reply")
        for row in rows:
            name = row.get(field) if isinstance(row, dict) else None
            if (
                not isinstance(name, str)
                or not name.strip()
                or not name.isprintable()
                or token in name
                or len(name) > 255
            ):
                raise GitLabError("invalid_reply")
            result.append(
                {"id": numeric_id(row.get("id"), "invalid_reply"), "name": name}
            )
        if len(rows) < 100:
            break
    return result


@sensitive_variables()
def list_projects(origin, token, is_admin=False):
    return _targets(
        origin,
        token,
        "projects",
        "path_with_namespace",
        min_access_level=40,
        **({} if is_admin else {"membership": "true"}),
    )


@sensitive_variables()
def list_groups(origin, token, is_admin=False):
    return _targets(
        origin,
        token,
        "groups",
        "full_path",
        min_access_level=50,
        **({} if is_admin else {"membership": "true"}),
    )


@sensitive_variables()
def list_users(origin, token):
    return _targets(
        origin, token, "users", "username", active="true", without_project_bots="true"
    )


@sensitive_variables()
def _token_reply(data, *, issued=False, expected_id=None):
    token_id = numeric_id(data.get("id"), "invalid_reply")
    if expected_id is not None and token_id != expected_id:
        raise GitLabError("invalid_reply")
    if any(not isinstance(data.get(key, False), bool) for key in ("active", "revoked")):
        raise GitLabError("invalid_reply")
    if issued:
        validate_token(data.get("token"), "invalid_reply")
        if data.get("revoked") or not data.get("active", True):
            raise GitLabError("invalid_reply")
    elif "active" not in data:
        raise GitLabError("invalid_reply")
    if issued or data.get("expires_at") is not None:
        parse_expires_at(data.get("expires_at"))
    return data


@sensitive_variables()
def _issue(origin, token, path, name, scopes, expires_at_date, access_level=None):
    body = {"name": name, "scopes": scopes, "expires_at": _expiry_date(expires_at_date)}
    if access_level is not None:
        body["access_level"] = access_level
    return _token_reply(_request(origin, "POST", path, token, body=body), issued=True)


@sensitive_variables()
def create_project_token(
    origin, token, target_id, name, scopes, access_level, expires_at_date
):
    return _issue(
        origin,
        token,
        f"/api/v4/projects/{numeric_id(target_id)}/access_tokens",
        name,
        scopes,
        expires_at_date,
        access_level,
    )


@sensitive_variables()
def create_group_token(
    origin, token, target_id, name, scopes, access_level, expires_at_date
):
    return _issue(
        origin,
        token,
        f"/api/v4/groups/{numeric_id(target_id)}/access_tokens",
        name,
        scopes,
        expires_at_date,
        access_level,
    )


@sensitive_variables()
def create_user_pat(origin, token, target_id, name, scopes, expires_at_date):
    return _issue(
        origin,
        token,
        f"/api/v4/users/{numeric_id(target_id)}/personal_access_tokens",
        name,
        scopes,
        expires_at_date,
    )


@sensitive_variables()
def get_self_pat(origin, token):
    return _token_reply(
        _request(origin, "GET", "/api/v4/personal_access_tokens/self", token)
    )


@sensitive_variables()
def rotate_self_pat(origin, token, expires_at_date):
    return _token_reply(
        _request(
            origin,
            "POST",
            "/api/v4/personal_access_tokens/self/rotate",
            token,
            body={"expires_at": _expiry_date(expires_at_date)},
        ),
        issued=True,
    )


def _token_path(token_kind, target_id, token_id):
    if token_kind == "self_pat":
        return "/api/v4/personal_access_tokens/self"
    target_id, token_id = numeric_id(target_id), numeric_id(token_id)
    if token_kind == "user_pat":
        return f"/api/v4/personal_access_tokens/{token_id}"
    if token_kind not in ("project", "group"):
        raise GitLabError("invalid")
    return f"/api/v4/{token_kind}s/{target_id}/access_tokens/{token_id}"


@sensitive_variables()
def get_token_status(origin, token, token_kind, target_id, token_id):
    path = _token_path(token_kind, target_id, token_id)
    return _token_reply(
        _request(origin, "GET", path, token), expected_id=numeric_id(token_id)
    )


@sensitive_variables()
def revoke_token(origin, token, token_kind, target_id, token_id):
    path = _token_path(token_kind, target_id, token_id)
    try:
        _request(origin, "DELETE", path, token)
    except GitLabError as exc:
        if exc.code != "not_found":
            raise
