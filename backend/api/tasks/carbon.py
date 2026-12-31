"""Rotate personal and service credentials. Jobs carry only a binding ID."""

import hashlib
import logging
import os
import secrets
from datetime import timedelta

from api.models import (
    CarbonIdentity,
    CarbonRotation,
    Environment,
    OrganisationMember,
    Secret,
    SecretEvent,
)
from api.tasks.recurring import ensure_recurring_job
from api.utils.access.permissions import (
    role_has_permission,
    user_has_permission,
    user_is_admin,
)
from api.utils.access.roles import OWNER_ROLE_KEY, PAT_ROLE_KEY, role_has_managed_key
from api.utils.audit_logging import log_secret_event
from api.utils.carbon import (
    GRANT,
    KEY,
    SERVICE_GRANT,
    RotationError,
    carbon_call,
    carbon_origin,
    enrollment_call,
)
from api.utils.crypto import decrypt_asymmetric, encrypt_asymmetric, get_server_keypair
from api.utils.secrets import (
    check_for_duplicates_blind,
    compute_key_digest,
    get_environment_keys,
)
from django.core.exceptions import ObjectDoesNotExist
from django.db import DatabaseError, IntegrityError, transaction
from django.utils import timezone
from django.views.decorators.debug import sensitive_variables
from nacl.exceptions import CryptoError

logger = logging.getLogger(__name__)
RENEW_BEFORE = timedelta(days=7)
RETRY = timedelta(minutes=10)
POLL = timedelta(hours=6)


def _digest(text):
    return hashlib.sha256(text.encode()).hexdigest()


def _seal(text):
    public, _ = get_server_keypair()
    return encrypt_asymmetric(text, public.hex())


def _open(encrypted):
    public, private = get_server_keypair()
    return decrypt_asymmetric(encrypted, private.hex(), public.hex())


def _nonce():
    return _seal(secrets.token_urlsafe(32))


def app_permissions(member, app):
    # Direct membership uses the organisation role. Team-only membership
    # must honour each team's override, just as the normal secret API does.
    direct = member in app.members.all()
    return all(
        role_has_permission(member.role, action, resource, True)
        if direct
        else user_has_permission(
            member.user, action, resource, member.organisation, True, app=app
        )
        for resource in ("Secrets", "Integrations")
        for action in ("create", "read", "update", "delete")
    )


def destinations(member):
    """Check the user's own environment key even for an organisation owner."""
    return Environment.objects.filter(
        app__organisation_id=member.organisation_id,
        app__sse_enabled=True,
        app__is_deleted=False,
        is_deleted=False,
        environmentkey__user=member,
        environmentkey__deleted_at=None,
        serverenvironmentkey__isnull=False,
        serverenvironmentkey__deleted_at=None,
    ).distinct()


def eligible(member, env):
    return (
        member.user.active
        and not member.deleted_at
        and not member.organisation.deleted_at
        and user_is_admin(member.user_id, member.organisation_id)
        and destinations(member).filter(pk=env.pk).exists()
        and app_permissions(member, env.app)
    )


def private_eligible(member, scope):
    """Recheck the current membership on reads, writes and in the worker."""
    if (
        os.getenv("ENABLE_GATEWAY_SSO") != "true"
        or scope not in (CarbonRotation.PERSONAL, CarbonRotation.SYSTEM)
        or not member.user.active
        or member.deleted_at
        or member.organisation.deleted_at
        or member.organisation.require_sso
        or not member.role_id
        or member.role.organisation_id != member.organisation_id
    ):
        return False
    if role_has_managed_key(member.role, OWNER_ROLE_KEY):
        return str(member.user_id) == os.getenv("GATEWAY_LOCAL_USER_ID")
    return (
        scope == CarbonRotation.PERSONAL
        and role_has_managed_key(member.role, PAT_ROLE_KEY)
        and CarbonIdentity.objects.filter(member=member).exists()
    )


def private_manager(link, *, lock=False):
    # Service integrations belong to the organisation across ownership transfers.
    # Only the currently bound Owner can administer them.
    members = OrganisationMember.objects.filter(deleted_at=None)
    if lock:
        members = members.select_for_update()
    if link.scope == CarbonRotation.SYSTEM:
        members = members.filter(
            organisation_id=link.service_org_id,
            user_id=os.getenv("GATEWAY_LOCAL_USER_ID"),
            role__managed_key=OWNER_ROLE_KEY,
            role__is_default=True,
        )
    else:
        members = members.filter(pk=link.owner_id)
    try:
        member = members.get()
    except (
        OrganisationMember.DoesNotExist,
        OrganisationMember.MultipleObjectsReturned,
    ):
        raise RotationError("access") from None
    if not private_eligible(member, link.scope):
        raise RotationError("access")
    return member


def _allowed(link, member_id=None):
    if link.scope == CarbonRotation.ENVIRONMENT:
        return (not member_id or str(member_id) == str(link.owner_id)) and eligible(
            link.owner, link.environment
        )
    manager = private_manager(link)
    return not member_id or str(member_id) == str(manager.pk)


def _destination(env, key, link=None):
    """Never adopt a pre-existing key or replace a version edited outside this binding."""
    digest = compute_key_digest(key, env.pk)
    entry = {"path": "/", "keyDigest": digest}
    secret = None
    if link and link.current_id:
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
            raise RotationError("edited")
        entry["id"] = secret.pk
    if check_for_duplicates_blind([entry], env):
        raise RotationError("occupied")
    return secret, digest


def connect(member, env, key, grant, automatic):
    if not KEY.fullmatch(key) or not GRANT.fullmatch(grant):
        raise RotationError("invalid")
    origin = carbon_origin()
    if not origin or not eligible(member, env):
        raise RotationError("access")
    # A grant already issuing elsewhere must never be adopted or revoked by a second setup.
    state, _ = carbon_call(origin, grant, "status")
    if state.current or state.previous:
        raise RotationError("bound")
    return _reserve(member, env, key, automatic, origin, grant, state=state)


def _reserve(
    member,
    env,
    key,
    automatic,
    origin,
    grant,
    *,
    state=None,
    company=None,
    scope=CarbonRotation.ENVIRONMENT,
    policy=None,
):
    try:
        with transaction.atomic():
            if scope == CarbonRotation.ENVIRONMENT:
                env = Environment.objects.select_for_update().get(pk=env.pk)
                if not eligible(member, env):
                    raise RotationError("access")
                _destination(env, key)
            else:
                member = OrganisationMember.objects.select_for_update().get(
                    pk=member.pk
                )
                if env is not None or not private_eligible(member, scope):
                    raise RotationError("access")
            return CarbonRotation.objects.create(
                owner=None if scope == CarbonRotation.SYSTEM else member,
                service_org_id=member.organisation_id
                if scope == CarbonRotation.SYSTEM
                else None,
                scope=scope,
                policy=policy or {},
                environment=env,
                origin=origin,
                key=key,
                automatic=automatic,
                company=company,
                grant_id=state.grant_id if state else "",
                grant_expires_at=state.grant_expires_at if state else None,
                next_check=timezone.now() + RETRY,
                grant_digest=_digest(grant),
                sealed_grant=_seal(grant),
                sealed_nonce=_nonce(),
            )
    except IntegrityError:
        raise RotationError("bound") from None


@sensitive_variables()
def authorize(
    member,
    env,
    key,
    automatic,
    company_id,
    days,
    token,
    *,
    scope=CarbonRotation.ENVIRONMENT,
    policy=None,
    companies=None,
):
    valid_name = (
        KEY.fullmatch(key)
        if scope == CarbonRotation.ENVIRONMENT
        else key
        and key == key.strip()
        and key.isprintable()
        and len(key.encode("utf-16-le")) <= 96
    )
    if (
        not valid_name
        or type(days) is not int
        or not 1 <= days <= 365
        or not 0 < len(company_id) <= 128
    ):
        raise RotationError("invalid")
    origin = carbon_origin()
    allowed = (
        eligible(member, env)
        if scope == CarbonRotation.ENVIRONMENT
        else private_eligible(member, scope)
    )
    if not origin or not allowed:
        raise RotationError("access")
    service = scope == CarbonRotation.SYSTEM
    if service != bool(policy):
        raise RotationError("invalid")
    # Names come only from Carbon. It checks the membership again at the write.
    if companies is None:
        companies = enrollment_call(origin, token, "companies")
    company = next((c["name"] for c in companies if c["id"] == company_id), None)
    if not company:
        raise RotationError("identity")
    # Commit the encrypted credential before Carbon receives its hash. If the reply
    # gets lost the worker can finish without saving or refreshing the SSO token.
    grant = ("cvsvc_" if service else "cvrot_") + secrets.token_urlsafe(32)
    link = _reserve(
        member,
        env,
        key,
        automatic,
        origin,
        grant,
        company=company,
        scope=scope,
        policy=policy,
    )
    try:
        with transaction.atomic():
            link = CarbonRotation.objects.select_for_update().get(pk=link.pk)
            if not _allowed(link):
                raise RotationError("access")
            fields = (
                {
                    "nonce": _open(link.sealed_nonce),
                    "rateLimit": policy["rateLimit"],
                    "grants": policy["grants"],
                }
                if service
                else {"preview": grant[-5:]}
            )
            link.grant_id, link.grant_expires_at = enrollment_call(
                origin,
                token,
                "authorizeSystem" if service else "authorize",
                companyId=company_id,
                expiresInDays=days,
                name=f"Phase · {key[:48]} · {str(link.pk)[-12:]}",
                grantHash=link.grant_digest,
                **fields,
            )
            link.save(update_fields=["grant_id", "grant_expires_at"])
    except RotationError as exc:
        pending = CarbonRotation.objects.filter(pk=link.pk, grant_id="")
        if exc.code in ("invalid", "reauth_required", "identity", "conflict", "access"):
            pending.delete()
        else:
            pending.update(error=exc.code)
        raise
    return link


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
            comment=encrypt_asymmetric("Managed by the Carbon integration", public),
        )
        event = SecretEvent.CREATE
    secret.save(trigger_sync=False)
    log_secret_event(secret, event, user=link.owner, user_agent="Phase Carbon")
    link.secret = secret
    link.published_digest = _digest(value)
    link.last_issued_at = timezone.now()
    link.sealed_nonce = ""
    env.save()


def _remove(link, env):
    # Revocation still works after a local edit. Leave any user-owned value alone.
    if link.secret_id:
        try:
            secret, _ = _destination(env, link.key, link)
        except RotationError:
            secret = None
        if secret:
            secret.deleted_at = timezone.now()
            secret.save(trigger_sync=False)
            log_secret_event(
                secret, SecretEvent.DELETE, user=link.owner, user_agent="Phase Carbon"
            )
            env.save()
    link.delete()


def _prepare(link_id, member_id, action, automatic, scope):
    """Commit intent before the external write, including during scheduled renewals."""
    with transaction.atomic():
        query = CarbonRotation.objects.select_for_update().filter(pk=link_id)
        if member_id:
            query = query.filter(scope=scope)
            if scope != CarbonRotation.SYSTEM:
                query = query.filter(owner_id=member_id)
        link = query.first()
        if not link or not _allowed(link, member_id):
            raise RotationError("access")
        if action == "forget":
            if link.error != "denied":
                raise RotationError("conflict")
            _remove(link, link.environment)
            return False
        if action == "revoke":
            link.revoking = True
        elif action == "schedule":
            link.automatic = automatic
        elif action == "rotate" or (
            action == "scheduled"
            and link.automatic
            and link.expires_at
            and link.expires_at <= timezone.now() + RENEW_BEFORE
            and link.grant_expires_at > link.expires_at
            and not link.previous_id
        ):
            if link.previous_id or link.revoking:
                raise RotationError("waiting")
            if not link.sealed_nonce:
                link.sealed_nonce = _nonce()
        link.next_check = timezone.now()
        link.save(update_fields=["automatic", "revoking", "sealed_nonce", "next_check"])
        return True


@transaction.atomic
def _run(link_id):
    # Serialize a click and a scheduler tick. Network calls have short timeouts.
    link = CarbonRotation.objects.select_for_update().filter(pk=link_id).first()
    if not link:
        return
    env = link.environment
    if not _allowed(link):
        raise RotationError("access")
    grant = _open(link.sealed_grant)
    kind = SERVICE_GRANT if link.scope == CarbonRotation.SYSTEM else GRANT
    if not kind.fullmatch(grant) or _digest(grant) != link.grant_digest:
        raise RotationError("storage")
    if link.revoking:
        carbon_call(link.origin, grant, "revoke")
        _remove(link, env)
        return
    if env is not None:
        _destination(env, link.key, link)
    if link.sealed_nonce:
        state, token = carbon_call(
            link.origin,
            grant,
            "issue",
            expected=link.current_id or None,
            nonce=_open(link.sealed_nonce),
        )
        if (state.previous.id if state.previous else "") != link.current_id:
            raise RotationError("conflict")
    else:
        state, token = carbon_call(link.origin, grant, "status")
        if not state.current or state.current.id != link.current_id:
            raise RotationError("conflict")
    if not link.grant_id and not link.current_id and link.sealed_nonce and link.company:
        # Only the first issue under the precommitted credential can finish enrollment.
        link.grant_id = state.grant_id
    if state.grant_id != link.grant_id:
        raise RotationError("conflict")
    if token:
        if env is not None:
            env = Environment.objects.select_for_update().get(pk=env.pk)
            if not eligible(link.owner, env):
                raise RotationError("access")
            _publish(link, env, token)
        else:
            private_manager(link, lock=True)
            link.sealed_value = _seal(token)
            link.last_issued_at = timezone.now()
            link.sealed_nonce = ""
    elif (
        state.previous
        and state.current.active
        and (state.current.used or not state.previous.active)
    ):
        state, _ = carbon_call(
            link.origin,
            grant,
            "retire",
            current=state.current.id,
            previous=state.previous.id,
        )
        if (
            state.grant_id != link.grant_id
            or not state.current
            or state.current.id != link.current_id
            or state.previous
        ):
            raise RotationError("conflict")
    link.current_id = state.current.id
    # If an outage outlasted both generations, an expired predecessor must
    # not prevent recovery under a still-valid grant.
    link.previous_id = (
        state.previous.id if state.previous and state.previous.active else ""
    )
    link.grant_expires_at = state.grant_expires_at
    link.expires_at = state.current.expires_at
    link.checked_at = timezone.now()
    link.next_check = link.checked_at + (
        RETRY if link.previous_id or not state.current.active else POLL
    )
    link.error = "" if state.current.active else "expired"
    link.save()


def run_rotation(
    link_id,
    *,
    member_id=None,
    action="scheduled",
    automatic=None,
    scope=CarbonRotation.ENVIRONMENT,
):
    if not _prepare(link_id, member_id, action, automatic, scope):
        return
    try:
        _run(link_id)
    except RotationError as exc:
        code = exc.code
    except (
        DatabaseError,
        ObjectDoesNotExist,
        CryptoError,
        ValueError,
        RuntimeError,
        OSError,
    ):
        # Provider and crypto exceptions can include the response or request body.
        code = "storage"
    else:
        return
    CarbonRotation.objects.filter(pk=link_id).update(
        error=code,
        checked_at=timezone.now(),
        next_check=timezone.now()
        + (RETRY if code in ("unavailable", "storage") else POLL),
    )
    raise RotationError(code)


def sweep_carbon_rotations():
    if not carbon_origin():
        return
    due = CarbonRotation.objects.filter(next_check__lte=timezone.now()).order_by(
        "next_check"
    )
    for link_id in list(due.values_list("pk", flat=True)[:50]):
        try:
            run_rotation(link_id)
        except RotationError as exc:
            if exc.code == "access":
                CarbonRotation.objects.filter(pk=link_id).update(
                    error="access", next_check=timezone.now() + POLL
                )
            logger.warning("Carbon rotation %s stopped (%s)", link_id, exc.code)


def init_carbon_rotations():
    if carbon_origin():
        ensure_recurring_job(
            "carbon-pat-rotations",
            sweep_carbon_rotations,
            300,
            queue_name="maintenance",
        )
