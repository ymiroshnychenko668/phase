"""Rotate project service accounts. Jobs carry no credentials."""

import hashlib
import logging
import time
from datetime import timedelta

from api.models import (
    Environment,
    OpenAIRotation,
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
from api.utils.crypto import (
    decrypt_asymmetric,
    encrypt_asymmetric,
    get_server_keypair,
    validate_encrypted_string,
)
from api.utils.openai_keys import (
    ADMIN_KEY,
    KEY,
    NAME_PREFIX,
    OpenAIError,
    create_service_account,
    delete_service_account,
    list_projects,
    openai_origin,
    valid_id,
    validate_admin_key,
)
from api.utils.secrets import (
    check_for_duplicates_blind,
    compute_key_digest,
    get_environment_keys,
)
from django.core.exceptions import MultipleObjectsReturned, ObjectDoesNotExist
from django.db import DatabaseError, IntegrityError, transaction
from django.utils import timezone
from django.views.decorators.debug import sensitive_variables
from nacl.exceptions import CryptoError
from redis.exceptions import RedisError

logger = logging.getLogger(__name__)
POLL = timedelta(hours=6)
RETRY = timedelta(minutes=10)
STORAGE_ERRORS = (
    DatabaseError,
    ObjectDoesNotExist,
    MultipleObjectsReturned,
    CryptoError,
    RedisError,
    ValueError,
    TypeError,
    RuntimeError,
    OSError,
)


def credentials_for(member):
    return ProviderCredentials.integrations.filter(
        organisation=member.organisation, provider="openai", deleted_at=None
    )


def allowed_environments(member):
    environments = (
        destinations(member)
        .select_related("app")
        .prefetch_related("app__members")
        .order_by("app__name", "index")
    )
    apps = {env.app_id: env.app for env in environments}
    allowed = {key for key, app in apps.items() if app_permissions(member, app)}
    return [env for env in environments if env.app_id in allowed]


@sensitive_variables()
def _decrypt_admin_key(credentials):
    if not isinstance(credentials, dict) or set(credentials) != {"admin_api_key"}:
        raise OpenAIError("invalid")
    encrypted = credentials["admin_api_key"]
    if (
        not isinstance(encrypted, str)
        or not encrypted
        or not validate_encrypted_string(encrypted)
    ):
        raise OpenAIError("invalid")
    try:
        public, private = get_server_keypair()
        key = decrypt_asymmetric(encrypted, private.hex(), public.hex())
    except (CryptoError, ValueError, TypeError, RuntimeError):
        raise OpenAIError("invalid") from None
    if not isinstance(key, str) or not ADMIN_KEY.fullmatch(key):
        raise OpenAIError("invalid")
    return key


@sensitive_variables()
def _get_admin_key(authentication):
    if (
        not authentication
        or authentication.deleted_at
        or authentication.provider != "openai"
        or authentication.purpose != ProviderCredentials.INTEGRATION
    ):
        raise OpenAIError("configuration")
    try:
        return _decrypt_admin_key(authentication.credentials)
    except OpenAIError:
        raise OpenAIError("denied") from None


@sensitive_variables()
def _save_credential(member, name, admin_key, credential_id=None):
    name = name.strip() if isinstance(name, str) else ""
    # Respect the installed schema on releases with a shorter name column.
    limit = min(128, ProviderCredentials._meta.get_field("name").max_length)
    if (
        not name
        or len(name) > limit
        or not name.isprintable()
        or ADMIN_KEY.search(name)
        or not isinstance(admin_key, str)
        or not ADMIN_KEY.fullmatch(admin_key)
    ):
        raise OpenAIError("invalid")
    origin = openai_origin()
    if not origin:
        raise OpenAIError("configuration")
    with transaction.atomic():
        if credential_id is not None:
            credential = (
                credentials_for(member)
                .select_for_update()
                .filter(pk=credential_id)
                .first()
            )
            if not credential or not user_has_credential_permission(
                member.user, "update", credential
            ):
                raise OpenAIError("access")
        else:
            if not user_can_create_credential(
                member.user, member.organisation, ProviderCredentials.INTEGRATION
            ):
                raise OpenAIError("access")
            credential = ProviderCredentials(
                organisation=member.organisation, provider="openai"
            )
        validate_admin_key(origin, admin_key)
        public, _ = get_server_keypair()
        credential.name = name
        credential.credentials = {
            "admin_api_key": encrypt_asymmetric(admin_key, public.hex())
        }
        credential.save()
        return credential


def _digest(value):
    return hashlib.sha256(value.encode()).hexdigest()


def _destination(env, key, link=None):
    digest = compute_key_digest(key, env.pk)
    entry = {"path": "/", "keyDigest": digest}
    secret = None
    if link and (link.current_sa_id or link.secret_id or link.published_digest):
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
            raise OpenAIError("edited")
        entry["id"] = secret.pk
    if check_for_duplicates_blind([entry], env):
        raise OpenAIError("occupied")
    return secret, digest


@sensitive_variables()
def _publish(link, env, api_key_value):
    secret, digest = _destination(env, link.key, link)
    public, _ = get_environment_keys(env.pk)
    value = encrypt_asymmetric(api_key_value, public)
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
            comment=encrypt_asymmetric("Managed by the OpenAI integration", public),
        )
        event = SecretEvent.CREATE
    secret.save(trigger_sync=False)
    log_secret_event(secret, event, user=link.owner, user_agent="Phase OpenAI")
    link.secret = secret
    link.published_digest = _digest(value)
    link.last_issued_at = timezone.now()
    env.save()


def _remove(link, env):
    if link.secret_id:
        try:
            secret, _ = _destination(env, link.key, link)
        except OpenAIError:
            # A manual edit transfers ownership of the local value to the user.
            secret = None
        if secret:
            secret.deleted_at = timezone.now()
            secret.save(trigger_sync=False)
            log_secret_event(
                secret, SecretEvent.DELETE, user=link.owner, user_agent="Phase OpenAI"
            )
            env.save()
    link.delete()


@sensitive_variables()
def _project_name(origin, admin_key, project_id):
    for project in list_projects(origin, admin_key):
        if project["id"] == project_id:
            return project["name"]
    raise OpenAIError("not_found")


@sensitive_variables()
def create_rotation(
    member,
    env,
    authentication,
    key,
    project_id,
    name_prefix,
    rotation_days,
    grace_seconds,
    automatic,
):
    if (
        not isinstance(key, str)
        or not KEY.fullmatch(key)
        or not valid_id(project_id)
        or not isinstance(name_prefix, str)
        or not NAME_PREFIX.fullmatch(name_prefix)
        or ADMIN_KEY.search(name_prefix)
        or type(rotation_days) is not int
        or not 1 <= rotation_days <= 365
        or type(grace_seconds) is not int
        or not 0 <= grace_seconds <= 604800
        or not isinstance(automatic, bool)
    ):
        raise OpenAIError("invalid")
    origin = openai_origin()
    if not origin or not eligible(member, env) or not authentication:
        raise OpenAIError("access")
    authentication = credentials_for(member).filter(pk=authentication.pk).first()
    if not authentication or not user_has_credential_permission(
        member.user, "read", authentication
    ):
        raise OpenAIError("access")
    project_name = _project_name(origin, _get_admin_key(authentication), project_id)
    try:
        with transaction.atomic():
            env = Environment.objects.select_for_update().get(pk=env.pk)
            if not eligible(member, env):
                raise OpenAIError("access")
            _destination(env, key)
            link = OpenAIRotation.objects.create(
                owner=member,
                environment=env,
                authentication=authentication,
                key=key,
                origin=origin,
                project_id=project_id,
                project_name=project_name,
                name_prefix=name_prefix,
                rotation_days=rotation_days,
                grace_seconds=grace_seconds,
                automatic=automatic,
                rotating=True,
                next_check=timezone.now() + RETRY,
            )
    except IntegrityError:
        raise OpenAIError("occupied") from None
    try:
        run_rotation(link.pk, member_id=member.pk, action="initial")
    except OpenAIError:
        # An access change between reservation and issuance can abort preflight.
        OpenAIRotation.objects.filter(
            pk=link.pk, current_sa_id="", previous_sa_id="", secret_id=None
        ).delete()
        raise
    link.refresh_from_db()
    return link


@sensitive_variables()
def _retire(link, admin_key):
    delete_service_account(link.origin, admin_key, link.project_id, link.previous_sa_id)
    link.previous_sa_id = ""
    link.retire_after = None
    link.save(update_fields=["previous_sa_id", "retire_after"])


def _checked(link):
    link.checked_at = timezone.now()
    link.next_check = link.checked_at + POLL
    if link.previous_sa_id and link.retire_after:
        link.next_check = min(link.next_check, link.retire_after)
    elif link.automatic and link.next_rotation_at:
        link.next_check = min(link.next_check, link.next_rotation_at)
    link.error = ""
    link.rotating = False
    link.save()


@sensitive_variables()
def _issue(link, env, admin_key, revision):
    """Publish under a savepoint. Compensate a failed write with a DELETE."""
    name = f"{link.name_prefix}-{str(link.pk)[:8]}-{int(time.time())}"
    sa_id = None
    try:
        sa_id, key_id, api_key = create_service_account(
            link.origin, admin_key, link.project_id, name
        )
        if sa_id == link.current_sa_id:
            raise OpenAIError("conflict")
        with transaction.atomic():
            link.owner.refresh_from_db()
            if not eligible(link.owner, env):
                raise OpenAIError("access")
            if (
                not credentials_for(link.owner)
                .filter(pk=link.authentication_id, revision=revision)
                .exists()
            ):
                raise OpenAIError("configuration")
            _publish(link, env, api_key)
            link.previous_sa_id = link.current_sa_id
            link.current_sa_id = sa_id
            link.current_key_id = key_id
            link.next_rotation_at = link.last_issued_at + timedelta(
                days=link.rotation_days
            )
            if link.previous_sa_id:
                link.retire_after = link.last_issued_at + timedelta(
                    seconds=link.grace_seconds
                )
            _checked(link)
    except (OpenAIError, *STORAGE_ERRORS) as exc:
        link.refresh_from_db()
        if isinstance(exc, OpenAIError) and exc.sa_id:
            sa_id = exc.sa_id
        if sa_id and sa_id != link.current_sa_id:
            try:
                delete_service_account(link.origin, admin_key, link.project_id, sa_id)
            except OpenAIError:
                # Keep the unpublished account reachable for a cleanup retry.
                link.previous_sa_id = sa_id
                link.retire_after = timezone.now()
                link.revoking = not link.current_sa_id
                link.save(update_fields=["previous_sa_id", "retire_after", "revoking"])
                raise
        raise


@sensitive_variables()
def _advance(link, action):
    authentication = (
        credentials_for(link.owner).filter(pk=link.authentication_id).first()
    )
    admin_key = _get_admin_key(authentication)
    if link.revoking:
        for sa_id in (link.current_sa_id, link.previous_sa_id):
            if sa_id:
                delete_service_account(link.origin, admin_key, link.project_id, sa_id)
        with transaction.atomic():
            env = Environment.objects.select_for_update().get(pk=link.environment_id)
            _remove(link, env)
        return

    now = timezone.now()
    if link.previous_sa_id and (not link.retire_after or link.retire_after <= now):
        _retire(link, admin_key)
    if action in ("initial", "rotate") or (
        action == "scheduled"
        and not link.previous_sa_id
        and (
            (link.rotating and not link.current_sa_id)
            or (
                link.automatic
                and (not link.next_rotation_at or link.next_rotation_at <= now)
            )
        )
    ):
        env = Environment.objects.select_for_update().get(pk=link.environment_id)
        _destination(env, link.key, link)
        _issue(link, env, admin_key, authentication.revision)
        return bool(link.previous_sa_id and not link.grace_seconds)
    if action != "retire":
        link.project_name = _project_name(link.origin, admin_key, link.project_id)
    _destination(link.environment, link.key, link)
    _checked(link)


def _record_error(link, code):
    now = timezone.now()
    link.error = code
    link.rotating = False
    link.checked_at = now
    link.next_check = now + (RETRY if code in ("unavailable", "storage") else POLL)
    link.save(update_fields=["error", "rotating", "checked_at", "next_check"])


def _owned(link_id, member_id):
    query = OpenAIRotation.objects.select_for_update().filter(pk=link_id)
    if member_id is not None:
        query = query.filter(owner_id=member_id)
    return query


@transaction.atomic
def _mark_revoking(link_id, member_id):
    # A crash between DELETEs must not turn a later worker tick into a renewal.
    link = _owned(link_id, member_id).first()
    if not link or not eligible(link.owner, link.environment):
        raise OpenAIError("access")
    link.revoking = True
    link.next_check = timezone.now()
    link.save(update_fields=["revoking", "next_check"])


@transaction.atomic
def _run(link_id, member_id, action, automatic):
    # Serialize the worker with manual actions and recheck the owner's access.
    link = _owned(link_id, member_id).first()
    if not link:
        raise OpenAIError("access")
    if not eligible(link.owner, link.environment):
        if member_id is None:
            _record_error(link, "access")
        return "access", False
    if action == "rotate" and (link.previous_sa_id or link.revoking):
        raise OpenAIError("waiting")
    if action == "initial" and (link.current_sa_id or not link.rotating):
        raise OpenAIError("conflict")
    if action == "schedule":
        if not isinstance(automatic, bool):
            raise OpenAIError("invalid")
        link.automatic = automatic
        link.next_check = timezone.now()
        link.save(update_fields=["automatic", "next_check"])
        return None, False
    if action == "forget":
        if link.error != "denied":
            raise OpenAIError("conflict")
        env = Environment.objects.select_for_update().get(pk=link.environment_id)
        _remove(link, env)
        return None, False
    try:
        retire_now = _advance(link, action)
    except OpenAIError as exc:
        code = exc.code
    except STORAGE_ERRORS:
        code = "storage"
    else:
        return None, retire_now
    if not link.current_sa_id and not link.previous_sa_id:
        link.delete()
    else:
        _record_error(link, code)
    return code, False


def run_rotation(link_id, *, member_id=None, action="scheduled", automatic=None):
    if action not in (
        "initial",
        "scheduled",
        "rotate",
        "check",
        "schedule",
        "revoke",
        "forget",
    ):
        raise OpenAIError("invalid")
    try:
        if action == "revoke":
            _mark_revoking(link_id, member_id)
        code, retire_now = _run(link_id, member_id, action, automatic)
        if retire_now:
            # Commit the published replacement before deleting the old account.
            code, _ = _run(link_id, member_id, "retire", None)
    except STORAGE_ERRORS:
        # A failed database transaction must roll back before recording a retry.
        try:
            with transaction.atomic():
                link = _owned(link_id, member_id).first()
                if link:
                    _record_error(link, "storage")
        except STORAGE_ERRORS:
            pass
        code = "storage"
    if code:
        raise OpenAIError(code)


def sweep_openai_rotations():
    if not openai_origin():
        return
    due = OpenAIRotation.objects.filter(next_check__lte=timezone.now()).order_by(
        "next_check"
    )
    for link_id in list(due.values_list("pk", flat=True)[:50]):
        try:
            run_rotation(link_id)
        except OpenAIError as exc:
            logger.warning("OpenAI rotation %s stopped (%s)", link_id, exc.code)


def init_openai_rotations():
    if openai_origin():
        ensure_recurring_job(
            "openai-key-rotations",
            sweep_openai_rotations,
            300,
            queue_name="maintenance",
        )
