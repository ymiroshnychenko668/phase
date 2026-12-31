"""Publish GitLab tokens to Phase. Scheduled jobs carry only rotation IDs."""

import hashlib
import logging
from datetime import timedelta
from urllib.parse import urlsplit

from django.core.exceptions import ObjectDoesNotExist
from django.db import DatabaseError, IntegrityError, transaction
from django.utils import timezone
from django.views.decorators.debug import sensitive_variables
from nacl.exceptions import CryptoError

from api.models import (
    Environment,
    GitLabRotation,
    ProviderCredentials,
    Secret,
    SecretEvent,
)
from api.tasks.carbon import app_permissions, destinations, eligible
from api.tasks.recurring import ensure_recurring_job
from api.utils.access.permissions import (
    user_can_create_credential,
    user_has_credential_permission,
)
from api.utils.audit_logging import log_secret_event
from api.utils.crypto import decrypt_asymmetric, encrypt_asymmetric, get_server_keypair
from api.utils.gitlab_tokens import (
    ALLOWED_ACCESS_LEVELS,
    ALLOWED_SCOPES,
    KEY,
    TOKEN_KINDS,
    GitLabError,
    create_group_token,
    create_project_token,
    create_user_pat,
    get_current_user,
    get_self_pat,
    get_token_status,
    gitlab_origin,
    gitlab_public_origin,
    list_groups,
    list_projects,
    list_users,
    numeric_id,
    parse_expires_at,
    revoke_token,
    rotate_self_pat,
    validate_token,
)
from api.utils.secrets import (
    check_for_duplicates_blind,
    compute_key_digest,
    get_environment_keys,
)
from api.utils.syncing.auth import decrypt_credential_values

__all__ = [
    "app_permissions",
    "create_rotation",
    "credential_host",
    "credentials",
    "destinations",
    "eligible",
    "init_gitlab_rotations",
    "list_targets",
    "run_rotation",
    "sweep_gitlab_rotations",
]

logger = logging.getLogger(__name__)
RETRY = timedelta(minutes=10)
POLL = timedelta(hours=6)
_STORAGE_ERRORS = (
    DatabaseError,
    ObjectDoesNotExist,
    CryptoError,
    ValueError,
    RuntimeError,
    OSError,
    TypeError,
)


@sensitive_variables()
def _seal(text):
    public, _ = get_server_keypair()
    return encrypt_asymmetric(text, public.hex())


@sensitive_variables()
def _open(encrypted):
    public, private = get_server_keypair()
    return decrypt_asymmetric(encrypted, private.hex(), public.hex())


def _digest(value):
    return hashlib.sha256(value.encode()).hexdigest()


def credentials(member):
    return ProviderCredentials.integrations.filter(
        organisation=member.organisation, provider="gitlab", deleted_at=None
    )


@sensitive_variables()
def credential_host(authentication):
    try:
        host = (
            decrypt_credential_values(authentication.credentials, ["gitlab_host"])
            .get("gitlab_host", "")
            .strip()
            .rstrip("/")
        )
        parsed = urlsplit(host)
        if (
            parsed.scheme not in ("http", "https")
            or not parsed.hostname
            or parsed.username is not None
            or parsed.query
            or parsed.fragment
        ):
            return ""
        return host
    except (AttributeError, CryptoError, ValueError, TypeError, RuntimeError):
        return ""


def _credential(member, authentication):
    if not authentication or str(authentication.organisation_id) != str(
        member.organisation_id
    ):
        raise GitLabError("access")
    if not user_has_credential_permission(member.user, "read", authentication):
        raise GitLabError("access")
    return authentication


@sensitive_variables()
def _get_token(authentication):
    if (
        not authentication
        or authentication.provider != "gitlab"
        or authentication.purpose != ProviderCredentials.INTEGRATION
        or authentication.deleted_at
        or authentication.organisation.deleted_at
    ):
        raise GitLabError("denied")
    # A credential for another GitLab instance must never be forwarded to this one.
    host = credential_host(authentication)
    if not host or host not in (gitlab_public_origin(), gitlab_origin()):
        raise GitLabError("configuration")
    try:
        token = decrypt_credential_values(
            authentication.credentials, ["gitlab_token"]
        ).get("gitlab_token")
        return validate_token(token, "storage")
    except (AttributeError, CryptoError, ValueError, TypeError, RuntimeError):
        raise GitLabError("storage") from None


@sensitive_variables()
def _save_credential(member, name, token, credential_id=None):
    if not isinstance(name, str) or not isinstance(token, str):
        raise GitLabError("invalid")
    name = name.strip()
    max_length = ProviderCredentials._meta.get_field("name").max_length
    if not 1 <= len(name) <= min(128, max_length) or not name.isprintable():
        raise GitLabError("invalid")
    token = validate_token(token.strip())
    if token in name:
        raise GitLabError("invalid")
    origin, public = gitlab_origin(), gitlab_public_origin()
    if not origin or not public:
        raise GitLabError("configuration")
    if credential_id is None and not user_can_create_credential(
        member.user, member.organisation, ProviderCredentials.INTEGRATION
    ):
        raise GitLabError("access")
    with transaction.atomic():
        if credential_id is None:
            auth = ProviderCredentials(
                organisation=member.organisation, provider="gitlab"
            )
        else:
            auth = (
                credentials(member).select_for_update().filter(pk=credential_id).first()
            )
            if not auth or not user_has_credential_permission(
                member.user, "update", auth
            ):
                raise GitLabError("access")
            # Updating a token must never migrate existing CI syncs to another instance.
            if credential_host(auth) != public:
                raise GitLabError("configuration")
        get_current_user(origin, token)
        auth.name = name
        auth.credentials = {"gitlab_host": _seal(public), "gitlab_token": _seal(token)}
        auth.save()
        return auth


@sensitive_variables()
def list_targets(member, authentication, token_kind):
    if token_kind not in ("project", "group", "user_pat"):
        raise GitLabError("invalid")
    origin = gitlab_origin()
    token = _get_token(_credential(member, authentication))
    user = get_current_user(origin, token)
    admin = bool(user.get("is_admin"))
    if token_kind == "project":
        return list_projects(origin, token, is_admin=admin)
    if token_kind == "group":
        return list_groups(origin, token, is_admin=admin)
    if not admin:
        raise GitLabError("admin_required")
    return list_users(origin, token)


def _destination(env, key, link=None):
    """Only the unchanged root secret previously published here belongs to the link."""
    digest = compute_key_digest(key, env.pk)
    entry = {"path": "/", "keyDigest": digest}
    secret = None
    if link and link.published_digest:
        secret = (
            Secret.objects.select_for_update()
            .filter(
                pk=link.secret_id,
                environment=env,
                key_digest=digest,
                deleted_at=None,
                path="/",
                folder=None,
                rotating_secret=None,
                type="secret",
            )
            .first()
        )
        if not secret or _digest(secret.value) != link.published_digest:
            raise GitLabError("edited")
        entry["id"] = secret.pk
    if check_for_duplicates_blind([entry], env):
        raise GitLabError("occupied")
    return secret, digest


@sensitive_variables()
def _publish(link, env, token):
    secret, digest = _destination(env, link.key, link)
    public, _ = get_environment_keys(env.pk)
    value = encrypt_asymmetric(token, public)
    if secret:
        secret.value = value
        secret.version += 1
        event = SecretEvent.UPDATE
    else:
        secret = Secret(
            environment=env,
            path="/",
            key=encrypt_asymmetric(link.key, public),
            key_digest=digest,
            value=value,
            version=1,
            comment=encrypt_asymmetric("Managed by the GitLab integration", public),
        )
        event = SecretEvent.CREATE
    secret.save(trigger_sync=False)
    log_secret_event(secret, event, user=link.owner, user_agent="Phase GitLab")
    link.secret = secret
    link.published_digest = _digest(value)
    link.last_issued_at = timezone.now()
    env.save()


def _remove(link, env):
    if link.secret_id:
        try:
            secret, _ = _destination(env, link.key, link)
        except GitLabError:
            secret = None
        if secret:
            secret.deleted_at = timezone.now()
            secret.save(trigger_sync=False)
            log_secret_event(
                secret, SecretEvent.DELETE, user=link.owner, user_agent="Phase GitLab"
            )
            env.save()
    link.delete()


def _completed(link, error=""):
    link.error = error
    link.checked_at = timezone.now()
    link.next_check = link.checked_at + POLL
    if link.retire_after:
        link.next_check = min(link.next_check, link.retire_after)
    link.save()


@sensitive_variables()
def _issue(link, token):
    expiry = (timezone.now() + timedelta(days=link.ttl_days)).date()
    if link.token_kind == "self_pat":
        # A lost POST response can leave this PAT revoked. GitLab may revoke
        # the whole token family if a client tries to rotate it again.
        if link.current_token_id and link.error:
            current = get_self_pat(link.origin, token)
            if (
                current.get("active") is not True
                or current.get("revoked")
                or numeric_id(current.get("id"), "invalid_reply")
                != link.current_token_id
            ):
                raise GitLabError("denied")
        issued = rotate_self_pat(link.origin, token, expiry)
    elif link.token_kind == "user_pat":
        issued = create_user_pat(
            link.origin, token, link.target_id, link.token_name, link.scopes, expiry
        )
    else:
        create = (
            create_project_token if link.token_kind == "project" else create_group_token
        )
        issued = create(
            link.origin,
            token,
            link.target_id,
            link.token_name,
            link.scopes,
            link.access_level,
            expiry,
        )
    new_id = numeric_id(issued.get("id"), "invalid_reply")
    new_token = validate_token(issued.get("token"), "invalid_reply")
    if new_token == token or new_id == link.current_token_id:
        raise GitLabError("invalid_reply")
    # GitLab returns this value just once. Commit it sealed before writing the
    # secret so a failed local publication can retry without minting again.
    link.sealed_self_token = _seal(new_token)
    link.rotating = True
    if link.token_kind != "self_pat":
        link.previous_token_id = link.current_token_id
    link.current_token_id = new_id
    link.expires_at = parse_expires_at(issued.get("expires_at"))
    link.next_check = timezone.now() + RETRY
    link.save()


def _locked(link_id, member_id):
    links = GitLabRotation.objects.select_for_update().filter(pk=link_id)
    if member_id is not None:
        links = links.filter(owner_id=member_id)
    link = links.first()
    if not link or not eligible(link.owner, link.environment):
        raise GitLabError("access")
    return link


@sensitive_variables()
def _token(link):
    if not link.origin or link.origin != gitlab_origin():
        raise GitLabError("configuration")
    if link.token_kind == "self_pat":
        return validate_token(_open(link.sealed_self_token), "storage")
    if not link.authentication_id:
        raise GitLabError("denied")
    return _get_token(_credential(link.owner, link.authentication))


@sensitive_variables()
def _retire(link, token):
    revoke_token(
        link.origin, token, link.token_kind, link.target_id, link.previous_token_id
    )
    link.previous_token_id = ""
    link.retire_after = None


@transaction.atomic
@sensitive_variables()
def _finish(link_id, member_id):
    link = _locked(link_id, member_id)
    if not link.rotating or link.revoking:
        return False
    if link.origin != gitlab_origin():
        raise GitLabError("configuration")
    env = Environment.objects.select_for_update().get(pk=link.environment_id)
    if not eligible(link.owner, env):
        raise GitLabError("access")
    _publish(link, env, _open(link.sealed_self_token))
    if link.token_kind != "self_pat":
        link.sealed_self_token = ""
    link.rotating = False
    if link.previous_token_id:
        link.retire_after = link.last_issued_at + timedelta(seconds=link.grace_seconds)
    _completed(link)
    return bool(link.previous_token_id and not link.grace_seconds)


def _publish_pending(link_id, member_id):
    if _finish(link_id, member_id):
        # Commit the replacement before invalidating its predecessor. A failed
        # DELETE leaves a due retirement, never an unpublished current token.
        with transaction.atomic():
            link = _locked(link_id, member_id)
            if link.previous_token_id and not link.rotating and not link.revoking:
                _retire(link, _token(link))
                _completed(link)


def _record_error(link_id, member_id, code):
    rows = GitLabRotation.objects.filter(pk=link_id)
    if member_id is not None:
        rows = rows.filter(owner_id=member_id)
    now = timezone.now()
    delay = RETRY if code in ("unavailable", "storage") else POLL
    try:
        rows.update(error=code, checked_at=now, next_check=now + delay)
    except DatabaseError:
        raise GitLabError("storage") from None
    raise GitLabError(code) from None


@sensitive_variables()
def create_rotation(
    member,
    env,
    *,
    authentication=None,
    self_token=None,
    key,
    token_kind,
    target_id="",
    token_name="",
    scopes=None,
    access_level=None,
    ttl_days=30,
    renew_before_days=7,
    grace_seconds=3600,
    automatic=True,
):
    if (
        not isinstance(key, str)
        or not KEY.fullmatch(key)
        or token_kind not in TOKEN_KINDS
        or type(ttl_days) is not int
        or not 1 <= ttl_days <= 365
        or type(renew_before_days) is not int
        or not 1 <= renew_before_days <= min(90, max(1, ttl_days - 1))
        or type(grace_seconds) is not int
        or not 0 <= grace_seconds <= 604800
        or not isinstance(automatic, bool)
    ):
        raise GitLabError("invalid")
    origin = gitlab_origin()
    if not origin or not eligible(member, env):
        raise GitLabError("access")

    if token_kind == "self_pat":
        token = validate_token(self_token)
        current = get_self_pat(origin, token)
        if current.get("revoked") or current.get("active") is not True:
            raise GitLabError("denied")
        token_name, scopes = current.get("name"), current.get("scopes")
        if (
            not isinstance(token_name, str)
            or not token_name.strip()
            or not token_name.isprintable()
            or token in token_name
            or len(token_name) > 128
            or not isinstance(scopes, list)
            or not scopes
            or not all(
                isinstance(scope, str) and scope.isidentifier() and token not in scope
                for scope in scopes
            )
        ):
            raise GitLabError("invalid_reply")
        target_id = numeric_id(current.get("user_id"), "invalid_reply")
        target_name = "self"
        authentication = access_level = None
        grace_seconds = 0
    else:
        target_id = numeric_id(target_id)
        if (
            not isinstance(token_name, str)
            or not isinstance(scopes, list)
            or not scopes
            or not all(
                isinstance(scope, str) and scope in ALLOWED_SCOPES for scope in scopes
            )
        ):
            raise GitLabError("invalid")
        token_name = token_name.strip() or f"phase-{key.lower()}"
        if not token_name.isprintable() or len(token_name) > 128:
            raise GitLabError("invalid")
        if token_kind == "user_pat":
            access_level = None
        elif type(access_level) is not int or access_level not in ALLOWED_ACCESS_LEVELS:
            raise GitLabError("invalid")
        targets = list_targets(member, authentication, token_kind)
        target_name = next(
            (row["name"] for row in targets if row["id"] == target_id), None
        )
        if not target_name:
            raise GitLabError("access")
        token = _get_token(authentication)
        if token in token_name:
            raise GitLabError("invalid")
    try:
        # The reservation and first issue share a transaction. A refused mint
        # releases the key. Only the new self PAT can reach persistent storage.
        with transaction.atomic():
            env = Environment.objects.select_for_update().get(pk=env.pk)
            if not eligible(member, env):
                raise GitLabError("access")
            _destination(env, key)
            link = GitLabRotation.objects.create(
                owner=member,
                environment=env,
                authentication=authentication,
                key=key,
                origin=origin,
                token_kind=token_kind,
                target_id=target_id,
                target_name=target_name,
                token_name=token_name,
                scopes=scopes,
                access_level=access_level,
                ttl_days=ttl_days,
                renew_before_days=renew_before_days,
                grace_seconds=grace_seconds,
                automatic=automatic,
                next_check=timezone.now() + RETRY,
            )
            _issue(link, token)
    except IntegrityError:
        raise GitLabError("bound") from None
    except _STORAGE_ERRORS:
        raise GitLabError("storage") from None
    try:
        _publish_pending(link.pk, member.pk)
        link.refresh_from_db()
        return link
    except GitLabError as exc:
        _record_error(link.pk, member.pk, exc.code)
    except _STORAGE_ERRORS:
        _record_error(link.pk, member.pk, "storage")


@sensitive_variables()
def _check(link, token):
    if link.token_kind == "self_pat":
        status = get_self_pat(link.origin, token)
        if numeric_id(status.get("id"), "invalid_reply") != link.current_token_id:
            raise GitLabError("invalid_reply")
    else:
        status = get_token_status(
            link.origin, token, link.token_kind, link.target_id, link.current_token_id
        )
    if status.get("expires_at"):
        link.expires_at = parse_expires_at(status["expires_at"])
    error = ""
    if status.get("revoked"):
        error = "denied"
    elif status.get("active") is False or (
        link.expires_at and link.expires_at <= timezone.now()
    ):
        error = "expired"
    _completed(link, error)


@transaction.atomic
@sensitive_variables()
def _run(link_id, member_id, action):
    # Serialize a worker tick and a click while checking the live permissions.
    link = _locked(link_id, member_id)
    if action == "rotate" and (
        link.previous_token_id or link.revoking or link.rotating
    ):
        raise GitLabError("waiting")
    if link.rotating and not link.revoking:
        return True
    token = _token(link)
    if link.revoking:
        if link.current_token_id:
            revoke_token(
                link.origin,
                token,
                link.token_kind,
                link.target_id,
                link.current_token_id,
            )
        if link.previous_token_id:
            _retire(link, token)
        _remove(link, link.environment)
        return False

    now = timezone.now()
    if link.previous_token_id and (not link.retire_after or link.retire_after <= now):
        _retire(link, token)
    if action == "rotate" or (
        action == "scheduled"
        and link.automatic
        and not link.previous_token_id
        and link.expires_at
        and link.expires_at <= now + timedelta(days=link.renew_before_days)
    ):
        _destination(link.environment, link.key, link)
        _issue(link, token)
        return True
    _check(link, token)
    return False


def run_rotation(link_id, *, member_id=None, action="scheduled", automatic=None):
    if action not in ("scheduled", "rotate", "check", "revoke", "schedule", "forget"):
        raise GitLabError("invalid")
    if action == "schedule" and not isinstance(automatic, bool):
        raise GitLabError("invalid")
    try:
        if action in ("forget", "schedule", "revoke"):
            with transaction.atomic():
                link = _locked(link_id, member_id)
                if action == "forget":
                    if link.error != "denied":
                        raise GitLabError("conflict")
                    _remove(link, link.environment)
                    return
                if action == "schedule":
                    link.automatic = automatic
                    link.save(update_fields=["automatic"])
                    return
                # Persist revocation intent even if GitLab is unavailable.
                link.revoking = True
                link.next_check = timezone.now()
                link.save(update_fields=["revoking", "next_check"])
        if _run(link_id, member_id, action):
            _publish_pending(link_id, member_id)
    except GitLabError as exc:
        # A refused click must not delay a due retirement or a pending revoke.
        if exc.code == "waiting" or (action == "forget" and exc.code == "conflict"):
            raise
        _record_error(link_id, member_id, exc.code)
    except _STORAGE_ERRORS:
        _record_error(link_id, member_id, "storage")


def sweep_gitlab_rotations():
    if not gitlab_origin():
        return
    due = GitLabRotation.objects.filter(next_check__lte=timezone.now()).order_by(
        "next_check"
    )
    for link_id in list(due.values_list("pk", flat=True)[:50]):
        try:
            run_rotation(link_id)
        except GitLabError as exc:
            logger.warning("GitLab rotation %s stopped (%s)", link_id, exc.code)


def init_gitlab_rotations():
    if gitlab_origin():
        ensure_recurring_job(
            "gitlab-token-rotations",
            sweep_gitlab_rotations,
            300,
            queue_name="maintenance",
        )
