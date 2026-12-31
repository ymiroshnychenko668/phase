"""Session-only management of a member's own Carbon connections."""

import json
import os
import time

import jwt
from api.models import CarbonRotation, Environment, OrganisationMember
from api.tasks.carbon import (
    app_permissions,
    authorize,
    connect,
    destinations,
    run_rotation,
)
from api.utils.access.middleware import IsIPAllowed
from api.utils.access.permissions import user_is_admin
from api.utils.access.roles import OWNER_ROLE_KEY, role_has_managed_key
from api.utils.carbon import RotationError, carbon_origin, enrollment_call
from api.utils.reauth import AUTH_FRESHNESS_MAX_AGE, REAUTH_ERROR, session_is_fresh
from api.views.gateway import verified_gateway_claims
from django.core.exceptions import ObjectDoesNotExist, PermissionDenied
from django.db import DatabaseError
from django.http import JsonResponse
from django.views.decorators.cache import never_cache
from django.views.decorators.csrf import csrf_protect
from django.views.decorators.debug import sensitive_variables
from django.views.decorators.http import require_POST
from nacl.exceptions import CryptoError


def _member(request, org_id):
    member = OrganisationMember.objects.select_related(
        "organisation", "user", "role"
    ).get(
        organisation_id=org_id,
        organisation__deleted_at=None,
        user=request.user,
        user__active=True,
        deleted_at=None,
    )
    if not user_is_admin(member.user_id, org_id):
        raise PermissionDenied
    bound = request.session.get("auth_method") == "sso" and request.session.get(
        "auth_sso_org_id"
    ) == str(org_id)
    if not bound and (
        member.organisation.require_sso
        or OrganisationMember.objects.filter(
            pk=member.pk, scimuser__active=True
        ).exists()
    ):
        raise PermissionDenied
    request.auth = {"org_member": member}
    if not IsIPAllowed().has_permission(request, None):
        raise PermissionDenied
    return member


def _direct():
    # An SSO deployment must never fall back to accepting a pasted credential.
    return os.getenv("ENABLE_GATEWAY_SSO") == "true"


@sensitive_variables()
def _enrollment_token(request):
    if (
        not _direct()
        or request.session.get("auth_method") != "sso"
        or str(request.user.pk) != os.getenv("GATEWAY_LOCAL_USER_ID")
    ):
        raise RotationError("access")
    audience = os.getenv("CARBON_OIDC_AUDIENCE")
    if not audience or audience == os.getenv("GATEWAY_OIDC_CLIENT"):
        raise RotationError("configuration")
    try:
        scheme, token = request.headers.get("Authorization", "").split(" ", 1)
        if scheme != "Bearer" or not token:
            raise ValueError
        claims = verified_gateway_claims(token, access_audience=audience)
    except (jwt.PyJWTError, KeyError, ValueError, TypeError, OSError):
        raise RotationError("reauth_required") from None
    if claims["email"].casefold() != request.user.email.casefold():
        raise RotationError("access")
    auth_time = claims.get("auth_time")
    if (
        type(auth_time) is not int
        or not 0 <= time.time() - auth_time <= AUTH_FRESHNESS_MAX_AGE
    ):
        raise RotationError("reauth_required")
    return token


def _overview(member):
    environments = (
        destinations(member)
        .select_related("app")
        .prefetch_related("app__members")
        .order_by("app__name", "index")
    )
    permitted = {env.app_id: env.app for env in environments}
    allowed = {key for key, app in permitted.items() if app_permissions(member, app)}
    choices = [
        {"id": env.pk, "app": env.app.name, "environment": env.name}
        for env in environments
        if env.app_id in allowed
    ]
    links = CarbonRotation.objects.filter(
        owner=member, environment_id__in=[e["id"] for e in choices]
    ).order_by("key")
    return JsonResponse(
        {
            "direct": _direct(),
            "system": bool(
                _direct()
                and os.getenv("CARBON_OIDC_GROUP")
                and role_has_managed_key(member.role, OWNER_ROLE_KEY)
                and str(member.user_id) == os.getenv("GATEWAY_LOCAL_USER_ID")
            ),
            "environments": choices,
            "connections": [
                {
                    "id": link.pk,
                    "key": link.key,
                    "company": link.company,
                    "environment": link.environment_id,
                    "automatic": link.automatic,
                    "waiting": bool(link.previous_id),
                    "issuing": bool(link.sealed_nonce),
                    "revoking": link.revoking,
                    "expiresAt": link.expires_at,
                    "grantExpiresAt": link.grant_expires_at,
                    "lastIssuedAt": link.last_issued_at,
                    "checkedAt": link.checked_at,
                    "error": link.error,
                }
                for link in links
            ],
        }
    )


@never_cache
@require_POST
@csrf_protect
@sensitive_variables()
def carbon_rotations(request, enrollment=False):
    if not carbon_origin():
        return JsonResponse({"code": "disabled"}, status=404)
    if not request.user.is_authenticated or (
        not enrollment and request.headers.get("Authorization")
    ):
        return JsonResponse({"code": "access"}, status=403)
    if request.content_type != "application/json" or len(request.body) > 4096:
        return JsonResponse({"code": "invalid"}, status=400)
    try:
        data = json.loads(request.body)
        if not isinstance(data, dict) or not isinstance(data.get("org"), str):
            raise RotationError("invalid")
        action = data.get("action")
        member = _member(request, data["org"])
        if enrollment != (action in ("companies", "authorize")):
            raise RotationError("invalid")
        if action == "list":
            return _overview(member)
        if not session_is_fresh(request):
            return JsonResponse(REAUTH_ERROR, status=401)
        if enrollment:
            token = _enrollment_token(request)
            if action == "companies":
                if set(data) != {"org", "action"}:
                    raise RotationError("invalid")
                return JsonResponse(
                    {"companies": enrollment_call(carbon_origin(), token, "companies")}
                )
        if action in ("authorize", "connect", "schedule") and not isinstance(
            data.get("automatic"), bool
        ):
            raise RotationError("invalid")
        if action in ("authorize", "connect"):
            if not enrollment and _direct():
                raise RotationError("access")
            strings = {"environment", "key", "company" if enrollment else "grant"}
            allowed = strings | {"org", "action", "automatic"}
            if enrollment:
                allowed.add("days")
            if set(data) != allowed or not all(
                isinstance(data[k], str) for k in strings
            ):
                raise RotationError("invalid")
            env = Environment.objects.get(
                pk=data["environment"], app__organisation=member.organisation
            )
            if enrollment:
                link = authorize(
                    member,
                    env,
                    data["key"],
                    data["automatic"],
                    data["company"],
                    data["days"],
                    token,
                )
            else:
                link = connect(
                    member, env, data["key"], data["grant"], data["automatic"]
                )
            link_id = link.pk
        elif action in (
            "check",
            "rotate",
            "schedule",
            "revoke",
            "forget",
        ) and isinstance(data.get("id"), str):
            link_id = data["id"]
        else:
            raise RotationError("invalid")
        run_rotation(
            link_id, member_id=member.pk, action=action, automatic=data.get("automatic")
        )
        return _overview(member)
    except (ObjectDoesNotExist, PermissionDenied):
        return JsonResponse({"code": "access"}, status=403)
    except (DatabaseError, CryptoError):
        return JsonResponse({"code": "storage"}, status=503)
    except (ValueError, RecursionError):
        return JsonResponse({"code": "invalid"}, status=400)
    except RotationError as exc:
        status = {
            "invalid": 400,
            "reauth_required": 401,
            "identity": 403,
            "access": 403,
            "denied": 403,
            "unavailable": 503,
            "invalid_reply": 502,
            "storage": 503,
        }.get(exc.code, 409)
        return JsonResponse({"code": exc.code}, status=status)
