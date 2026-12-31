"""One named root secret per request, without the public API's reference expansion."""

import hashlib
import re
from urllib.parse import parse_qsl

from django.db.models import Q
from django.utils import timezone
from nacl.exceptions import CryptoError
from rest_framework.exceptions import AuthenticationFailed, PermissionDenied

from api.models import Secret, ServerEnvironmentKey, ServiceAccountToken
from api.utils.access.permissions import (
    service_account_can_access_app,
    service_account_can_access_environment,
)
from api.utils.crypto import decrypt_asymmetric
from api.utils.secrets import compute_key_digest, get_environment_keys, split_references

_HEX = re.compile(r"[0-9a-f]{64}")
_KEY = re.compile(r"[A-Z][A-Z0-9_]{0,63}")
_PARAMS = {"app_id", "env", "path", "key", "dynamic"}
_TARGET_HEADERS = {
    "appid",
    "env",
    "envid",
    "environment",
    "environmentid",
    "secretid",
    "path",
    "key",
    "keydigest",
    "tags",
    "dynamic",
    "includedynamic",
    "lease",
    "leasettl",
    "xhttpmethod",
    "xhttpmethodoverride",
    "xmethodoverride",
}
_DENIED = "Secret access denied."


def find_secret_reader(value):
    """Even expired and revoked readers reserve their bearer value."""
    if not value or not _HEX.fullmatch(value):
        return None
    digest = hashlib.sha256(value.encode("ascii")).hexdigest()
    try:
        return ServiceAccountToken.objects.get(read_digest=digest)
    except ServiceAccountToken.DoesNotExist:
        return None


def _reader_query(request):
    # CamelCaseMiddleWare rewrites request.GET and can collapse aliases.
    # Parse the original pairs and never use the rewritten query for a read.
    try:
        pairs = parse_qsl(
            request.META.get("QUERY_STRING", ""),
            keep_blank_values=True,
            strict_parsing=True,
            errors="strict",
            max_num_fields=len(_PARAMS),
        )
    except ValueError:
        raise PermissionDenied(_DENIED) from None
    params = dict(pairs)
    if (
        params.keys() != _PARAMS
        or len(pairs) != len(params)
        or not params["app_id"]
        or not params["env"]
        or params["path"] != "/"
        or params["dynamic"] != "false"
        or not _KEY.fullmatch(params["key"])
        or any(h.lower().replace("-", "") in _TARGET_HEADERS for h in request.headers)
        or request.META.get("CONTENT_LENGTH") not in (None, "", "0")
        or "Transfer-Encoding" in request.headers
    ):
        raise PermissionDenied(_DENIED)
    return params


def authorize_secret_reader(request, token):
    """Bind the caller to the stored environment before DRF checks IP and RBAC."""
    digests = token.read_key_digests
    if (
        token.deleted_at is not None
        or (token.expires_at is not None and token.expires_at <= timezone.now())
        or token.read_environment_id is None
        or token.token
        or token.identity_key
        or token.wrapped_key_share
        or token.offline_access
        or token.device_id is not None
        or not isinstance(digests, list)
        or not 1 <= len(digests) <= 64
        or not all(isinstance(d, str) and _HEX.fullmatch(d) for d in digests)
        or len(set(digests)) != len(digests)
    ):
        raise AuthenticationFailed("Invalid token")

    params = _reader_query(request)
    env = token.read_environment
    app = env.app
    account = token.service_account
    if (
        params["app_id"] != str(app.id)
        or params["env"].casefold() != env.name.casefold()
        or env.deleted_at is not None
        or env.is_deleted
        or app.deleted_at is not None
        or app.is_deleted
        or not app.sse_enabled
        or account.deleted_at is not None
        or account.organisation_id != app.organisation_id
        or (account.role_id and account.role.organisation_id != app.organisation_id)
        or app.organisation.deleted_at is not None
        or not service_account_can_access_app(account.id, app.id)
        or not service_account_can_access_environment(account.id, env.id)
    ):
        raise PermissionDenied(_DENIED)
    return params["key"]


def read_root_secret(token, key):
    """Return the rows to audit and an explicit allowlist of response fields."""
    env = token.read_environment
    if not ServerEnvironmentKey.objects.filter(
        environment=env, deleted_at__isnull=True
    ).exists():
        raise PermissionDenied(_DENIED)
    try:
        digest = compute_key_digest(key, env.id)
        if digest not in token.read_key_digests:
            raise PermissionDenied(_DENIED)
        secret = Secret.objects.defer("comment").get(
            environment=env, path="/", key_digest=digest, deleted_at__isnull=True
        )
        # Reject materialised rotation outputs even if the owner link is missing.
        if (
            secret.folder_id is not None
            or secret.rotating_secret_id is not None
            or secret.rotating_output_id != ""
            or secret.type not in dict(Secret.SECRET_TYPE_CHOICES)
        ):
            raise PermissionDenied(_DENIED)

        # E2EE writers supply the digest themselves. Check the encrypted key
        # before opening its value, and never invoke the reference resolver.
        public, private = get_environment_keys(env.id)
        if decrypt_asymmetric(secret.key, private, public) != key:
            raise PermissionDenied(_DENIED)
        value = decrypt_asymmetric(secret.value, private, public)
        if any(split_references(value)):
            raise PermissionDenied(_DENIED)
    except Secret.DoesNotExist:
        return [], []
    except (
        Secret.MultipleObjectsReturned,
        ServerEnvironmentKey.DoesNotExist,
        ServerEnvironmentKey.MultipleObjectsReturned,
        CryptoError,
        ValueError,
        TypeError,
        RuntimeError,
    ):
        raise PermissionDenied(_DENIED) from None

    return [secret], [
        {
            "id": str(secret.id),
            "key": key,
            "value": value,
            "path": secret.path,
            "environment": str(env.id),
            "type": secret.type,
            "lifecycle": "static",
        }
    ]


def touch_secret_reader(token):
    """Fail closed if the grant was revoked or changed during this read."""
    now = timezone.now()
    updated = ServiceAccountToken.objects.filter(
        Q(expires_at__isnull=True) | Q(expires_at__gt=now),
        pk=token.pk,
        deleted_at__isnull=True,
        read_digest=token.read_digest,
        read_environment_id=token.read_environment_id,
        read_key_digests=token.read_key_digests,
        service_account_id=token.service_account_id,
    ).update(last_used_at=now)
    if updated != 1:
        raise AuthenticationFailed("Invalid token")
