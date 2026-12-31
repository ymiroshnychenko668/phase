"""Personal and owner-only Carbon tokens. The machine API has no session or selector."""

import hashlib
import json
import logging
import os
import re
import secrets
import time

import jwt
from api.models import (
    CarbonIdentity,
    CarbonRotation,
    CustomUser,
    Organisation,
    OrganisationMember,
    Role,
)
from api.tasks.carbon import (
    _open,
    authorize,
    private_eligible,
    private_manager,
    run_rotation,
)
from api.utils.access.middleware import IsIPAllowed
from api.utils.access.roles import OWNER_ROLE_KEY, PAT_ROLE_KEY
from api.utils.carbon import (
    GRANT,
    LEVELS,
    PAT,
    SERVICE_GRANT,
    SERVICE_KEY,
    RotationError,
    carbon_call,
    carbon_origin,
    enrollment_call,
)
from api.utils.mfa import user_has_mfa
from api.utils.reauth import AUTH_FRESHNESS_MAX_AGE, session_is_fresh
from api.views.carbon import _direct, _enrollment_token, _member
from api.views.gateway import verified_personal_claims
from backend.quotas import can_add_account
from django.core.exceptions import ObjectDoesNotExist, PermissionDenied
from django.db import DatabaseError, IntegrityError, transaction
from django.http import JsonResponse
from django.utils import timezone
from django.views.decorators.cache import never_cache
from django.views.decorators.csrf import csrf_protect
from django.views.decorators.debug import sensitive_variables
from django.views.decorators.http import require_GET, require_POST
from nacl.exceptions import CryptoError

logger = logging.getLogger(__name__)
PERSONAL = CarbonRotation.PERSONAL
SYSTEM = CarbonRotation.SYSTEM
READER = re.compile(r"Bearer (phc_[a-zA-Z0-9_-]{43})")


def _digest(text):
    return hashlib.sha256(text.encode()).hexdigest()


def _owner():
    return OrganisationMember.objects.select_related(
        "organisation", "user", "role"
    ).get(
        user_id=os.environ["GATEWAY_LOCAL_USER_ID"],
        user__active=True,
        deleted_at=None,
        organisation__deleted_at=None,
        role__managed_key=OWNER_ROLE_KEY,
        role__is_default=True,
    )


@transaction.atomic
def _personal_member(request, owner, claims):
    # Serialize first visits. Never adopt an existing account or re-enrol a removed one.
    org = Organisation.objects.select_for_update().get(
        pk=owner.organisation_id, deleted_at=None, require_sso=False
    )
    digest = _digest(claims["iss"] + "\0" + claims["sub"])
    email = claims["email"].strip()
    binding = (
        CarbonIdentity.objects.select_related("member__user", "member__role")
        .filter(subject_digest=digest)
        .first()
    )
    if binding:
        member = binding.member
        if (
            member.organisation_id != org.pk
            or member.user.email.casefold() != email.casefold()
            or member.user.has_usable_password()
            or user_has_mfa(member.user)
        ):
            raise PermissionDenied
    else:
        if (
            len(email) > 100
            or CustomUser.objects.filter(email__iexact=email).exists()
            or not can_add_account(org)
        ):
            raise PermissionDenied
        role = Role.objects.get(
            organisation=org, is_default=True, managed_key=PAT_ROLE_KEY
        )
        user = CustomUser.objects.create_user(
            username="carbon-" + secrets.token_hex(16), email=email
        )
        member = OrganisationMember.objects.create(
            organisation=org, user=user, role=role
        )
        CarbonIdentity.objects.create(member=member, subject_digest=digest)
    request.auth = {"org_member": member}
    if not private_eligible(member, PERSONAL) or not IsIPAllowed().has_permission(
        request, None
    ):
        raise PermissionDenied
    return member


@sensitive_variables()
def _employee(request):
    try:
        scheme, token = request.headers.get("Authorization", "").split(" ", 1)
        if scheme != "Bearer" or not token or len(token) > 8192:
            raise ValueError
        claims = verified_personal_claims(token)
        if not 0 <= time.time() - claims["auth_time"] <= AUTH_FRESHNESS_MAX_AGE:
            raise ValueError
    except (jwt.PyJWTError, ValueError, KeyError, TypeError, OSError):
        raise RotationError("reauth_required") from None

    owner = _owner()
    if claims["sub"] == os.environ["GATEWAY_OIDC_SUBJECT"]:
        # Do not let a portal visit bypass the owner's Phase login or local MFA.
        if not request.user.is_authenticated or not session_is_fresh(request):
            raise RotationError("owner_login")
        member = _member(request, owner.organisation_id)
        token = _enrollment_token(request)
        if member.pk != owner.pk or not private_eligible(member, PERSONAL):
            raise PermissionDenied
        return member, token, None
    if request.user.is_authenticated:
        raise PermissionDenied

    # Carbon rechecks the signed subject, verified email and live membership.
    companies = enrollment_call(carbon_origin(), token, "companies")
    if not companies:
        raise RotationError("identity")
    return _personal_member(request, owner, claims), token, companies


def _links(member, scope):
    query = CarbonRotation.objects.filter(scope=scope)
    if scope == SYSTEM:
        return query.filter(service_org_id=member.organisation_id)
    return query.filter(owner=member)


def _overview(member, scope):
    links = _links(member, scope).prefetch_related("readers").order_by("key")
    return {
        "account": member.user.email,
        "connections": [
            {
                "id": link.pk,
                "key": link.key,
                "company": link.company,
                "policy": link.policy,
                "waiting": bool(link.previous_id),
                "issuing": bool(link.sealed_nonce),
                "revoking": link.revoking,
                "expiresAt": link.expires_at,
                "grantExpiresAt": link.grant_expires_at,
                "lastIssuedAt": link.last_issued_at,
                "error": link.error,
                "readers": [
                    {
                        "id": reader.pk,
                        "name": reader.name,
                        "lastUsedAt": reader.last_used_at,
                    }
                    for reader in link.readers.all()
                ],
            }
            for link in links
        ],
    }


def _policy(data):
    grants, limit = data["grants"], data["rateLimit"]
    if (
        type(limit) is not int
        or not 1 <= limit <= 1_000_000
        or not isinstance(grants, list)
        or not 1 <= len(grants) <= 32
    ):
        raise RotationError("invalid")
    pages = set()
    for item in grants:
        if (
            not isinstance(item, dict)
            or set(item) != {"page", "level"}
            or not isinstance(item["page"], str)
            or not 0 < len(item["page"]) <= 96
            or item["page"] in pages
            or item["level"] not in LEVELS
        ):
            raise RotationError("invalid")
        pages.add(item["page"])
    return {"grants": grants, "rateLimit": limit}


@sensitive_variables()
def _current(link):
    now = timezone.now()
    if (
        link.revoking
        or not link.sealed_value
        or not link.expires_at
        or link.expires_at <= now
        or not link.grant_expires_at
        or link.grant_expires_at <= now
    ):
        raise PermissionDenied
    # Detect external revocation or employee removal before disclosing a value.
    grant = _open(link.sealed_grant)
    service = link.scope == SYSTEM
    if (
        not (SERVICE_GRANT if service else GRANT).fullmatch(grant)
        or _digest(grant) != link.grant_digest
    ):
        raise PermissionDenied
    state, _ = carbon_call(link.origin, grant, "status")
    if (
        state.grant_id != link.grant_id
        or not state.current
        or not state.current.active
        or state.current.id != link.current_id
    ):
        raise PermissionDenied
    token = _open(link.sealed_value)
    if not (SERVICE_KEY if service else PAT).fullmatch(token):
        raise PermissionDenied
    return {"token": token, "expiresAt": link.expires_at}


@transaction.atomic
@sensitive_variables()
def _clients(member, scope, action, data):
    link = _links(member, scope).select_for_update().get(pk=data["id"])
    if str(private_manager(link, lock=True).pk) != str(member.pk):
        raise PermissionDenied
    if action == "reveal":
        return _current(link)
    if action == "removeReader":
        if not isinstance(data["reader"], str):
            raise RotationError("invalid")
        link.readers.get(pk=data["reader"]).delete()
        return {}
    name = data["name"]
    if (
        not isinstance(name, str)
        or not name.strip()
        or not name.isprintable()
        or len(name) > 64
    ):
        raise RotationError("invalid")
    if (
        link.revoking
        or not link.sealed_value
        or not link.expires_at
        or link.expires_at <= timezone.now()
        or not link.grant_expires_at
        or link.grant_expires_at <= timezone.now()
    ):
        raise PermissionDenied
    credential = "phc_" + secrets.token_urlsafe(32)
    try:
        link.readers.create(name=name.strip(), digest=_digest(credential))
    except IntegrityError:
        raise RotationError("bound") from None
    return {"credential": credential}


def _manage(request, scope, data):
    if scope == SYSTEM:
        org_id = data.pop("org", None)
        if not isinstance(org_id, str) or not request.user.is_authenticated:
            raise PermissionDenied
        member = _member(request, org_id)
        if not private_eligible(member, SYSTEM):
            raise PermissionDenied
        if not session_is_fresh(request):
            raise RotationError("reauth_required")
        token = _enrollment_token(request)
        companies = None
    elif scope == PERSONAL:
        member, token, companies = _employee(request)
    else:
        raise PermissionDenied

    action = data.pop("action", None)
    if action == "list" and not data:
        return _overview(member, scope)
    if action == "companies" and not data:
        if companies is None:
            companies = enrollment_call(carbon_origin(), token, "companies")
        return {"companies": companies}
    if action == "options" and scope == SYSTEM and set(data) == {"company"}:
        if not isinstance(data["company"], str) or not 0 < len(data["company"]) <= 128:
            raise RotationError("invalid")
        return enrollment_call(
            carbon_origin(), token, "systemOptions", companyId=data["company"]
        )

    result = {}
    if action == "issue":
        fields = {"company", "key", "days"}
        if scope == SYSTEM:
            fields.update(("rateLimit", "grants"))
        if (
            set(data) != fields
            or not isinstance(data["company"], str)
            or not isinstance(data["key"], str)
        ):
            raise RotationError("invalid")
        policy = _policy(data) if scope == SYSTEM else None
        link = authorize(
            member,
            None,
            data["key"],
            True,
            data["company"],
            data["days"],
            token,
            scope=scope,
            policy=policy,
            companies=companies,
        )
        link_id = link.pk
        run_rotation(link_id, member_id=member.pk, action="authorize", scope=scope)
    else:
        if not isinstance(data.get("id"), str):
            raise RotationError("invalid")
        link_id = data["id"]
        if action in ("rotate", "check", "revoke", "forget") and set(data) == {"id"}:
            run_rotation(link_id, member_id=member.pk, action=action, scope=scope)
        elif (
            (action == "addReader" and set(data) == {"id", "name"})
            or (action == "removeReader" and set(data) == {"id", "reader"})
            or (action == "reveal" and set(data) == {"id"})
        ):
            result = _clients(member, scope, action, data)
        else:
            raise RotationError("invalid")
    logger.info(
        "Carbon %s %s member=%s connection=%s", scope, action, member.pk, link_id
    )
    return {**_overview(member, scope), **result}


@never_cache
@require_POST
@csrf_protect
@sensitive_variables()
def private_tokens(request, scope):
    if not carbon_origin() or not _direct() or not os.getenv("CARBON_OIDC_GROUP"):
        return JsonResponse({"code": "disabled"}, status=404)
    if request.content_type != "application/json" or len(request.body) > 4096:
        return JsonResponse({"code": "invalid"}, status=400)
    try:
        data = json.loads(request.body)
        if not isinstance(data, dict):
            raise RotationError("invalid")
        return JsonResponse(_manage(request, scope, data))
    except RotationError as exc:
        status = {
            "invalid": 400,
            "reauth_required": 401,
            "owner_login": 401,
            "identity": 403,
            "access": 403,
            "denied": 403,
            "unavailable": 503,
            "invalid_reply": 502,
            "storage": 503,
        }.get(exc.code, 409)
        return JsonResponse({"code": exc.code}, status=status)
    except (
        PermissionDenied,
        ObjectDoesNotExist,
        OrganisationMember.MultipleObjectsReturned,
    ):
        return JsonResponse({"code": "access"}, status=403)
    except (DatabaseError, CryptoError, OSError, RuntimeError, KeyError):
        return JsonResponse({"code": "storage"}, status=503)
    except (ValueError, RecursionError):
        return JsonResponse({"code": "invalid"}, status=400)


@never_cache
@require_GET
@sensitive_variables()
def read_token(request):
    """One opaque client credential selects exactly one value. No IDs, cookies or redirects."""
    denied = JsonResponse(
        {"code": "unauthorized"}, status=401, headers={"WWW-Authenticate": "Bearer"}
    )
    match = READER.fullmatch(request.headers.get("Authorization", ""))
    if (
        not match
        or not carbon_origin()
        or not _direct()
        or not os.getenv("CARBON_OIDC_GROUP")
        or request.headers.get("Cookie")
        or "Origin" in request.headers
        or request.GET
    ):
        return denied
    try:
        with transaction.atomic():
            # The same lock order as add/remove/revoke. A reader deleted while
            # waiting for rotation must not receive a fresh value.
            digest = _digest(match[1])
            link = CarbonRotation.objects.select_for_update(of=("self",)).get(
                readers__digest=digest, scope__in=(PERSONAL, SYSTEM)
            )
            reader = link.readers.get(digest=digest)
            request.auth = {"org_member": private_manager(link)}
            if not IsIPAllowed().has_permission(request, None):
                return denied
            result = _current(link)
            reader.last_used_at = timezone.now()
            reader.save(update_fields=["last_used_at"])
            return JsonResponse(result)
    except (PermissionDenied, ObjectDoesNotExist):
        return denied
    except RotationError as exc:
        if exc.code in ("access", "denied"):
            return denied
    except (CryptoError, DatabaseError, ValueError, OSError, RuntimeError):
        pass
    return JsonResponse({"code": "unavailable"}, status=503)
