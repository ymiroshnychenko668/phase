"""Session-only management of organisation GitLab credentials and owned rotations."""

import json

from django.core.exceptions import (
    ObjectDoesNotExist,
    PermissionDenied,
    RequestDataTooBig,
)
from django.db import DatabaseError
from django.http import JsonResponse
from django.views.decorators.cache import never_cache
from django.views.decorators.csrf import csrf_protect
from django.views.decorators.debug import sensitive_variables
from django.views.decorators.http import require_POST
from nacl.exceptions import CryptoError

from api.models import Environment, GitLabRotation
from api.tasks.gitlab_tokens import (
    _save_credential,
    app_permissions,
    create_rotation,
    credential_host,
    credentials,
    destinations,
    list_targets,
    run_rotation,
)
from api.utils.gitlab_tokens import GitLabError, gitlab_origin, gitlab_public_origin
from api.utils.reauth import REAUTH_ERROR, session_is_fresh
from api.views.carbon import _member

_FIELDS = {
    "list": {},
    "save_credential": {"name": str, "token": str},
    "targets": {"credential": str, "tokenKind": str},
    "create": {
        "environment": str,
        "key": str,
        "tokenKind": str,
        "ttlDays": int,
        "renewBeforeDays": int,
        "automatic": bool,
    },
    "rotate": {"id": str},
    "check": {"id": str},
    "schedule": {"id": str, "automatic": bool},
    "revoke": {"id": str},
    "forget": {"id": str},
}
_MANAGED = {
    "credential": str,
    "targetId": str,
    "tokenName": str,
    "scopes": list,
    "accessLevel": (int, type(None)),
    "graceSeconds": int,
}


def _overview(member):
    environments = (
        destinations(member)
        .select_related("app")
        .prefetch_related("app__members")
        .order_by("app__name", "index")
    )
    apps = {env.app_id: env.app for env in environments}
    allowed = {key for key, app in apps.items() if app_permissions(member, app)}
    choices = [
        {"id": env.pk, "app": env.app.name, "environment": env.name}
        for env in environments
        if env.app_id in allowed
    ]
    available = [
        {"id": auth.pk, "name": auth.name, "host": credential_host(auth)}
        for auth in credentials(member).order_by("name")
    ]
    names = {row["id"]: row["name"] for row in available}
    links = GitLabRotation.objects.filter(
        owner=member, environment_id__in=[env["id"] for env in choices]
    ).order_by("key")
    return JsonResponse(
        {
            "publicOrigin": gitlab_public_origin(),
            "environments": choices,
            "credentials": available,
            "connections": [
                {
                    "id": link.pk,
                    "environment": link.environment_id,
                    "credentialId": link.authentication_id
                    if link.authentication_id in names
                    else None,
                    "credentialName": names.get(link.authentication_id, ""),
                    "key": link.key,
                    "tokenKind": link.token_kind,
                    "targetId": link.target_id,
                    "targetName": link.target_name,
                    "tokenName": link.token_name,
                    "scopes": link.scopes,
                    "accessLevel": link.access_level,
                    "ttlDays": link.ttl_days,
                    "renewBeforeDays": link.renew_before_days,
                    "graceSeconds": link.grace_seconds,
                    "currentTokenId": link.current_token_id,
                    "waiting": bool(link.previous_token_id),
                    "automatic": link.automatic,
                    "revoking": link.revoking,
                    "expiresAt": link.expires_at,
                    "retireAfter": link.retire_after,
                    "lastIssuedAt": link.last_issued_at,
                    "checkedAt": link.checked_at,
                    "error": link.error,
                }
                for link in links
            ],
        }
    )


@sensitive_variables()
def _validate(data):
    action = data.get("action")
    if not isinstance(action, str) or action not in _FIELDS:
        raise GitLabError("invalid")
    fields = {"org": str, "action": str, **_FIELDS[action]}
    if action == "create":
        fields.update(
            {"selfToken": str} if data.get("tokenKind") == "self_pat" else _MANAGED
        )
    if action == "save_credential" and "credentialId" in data:
        fields["credentialId"] = str
    if set(data) != set(fields):
        raise GitLabError("invalid")
    for key, kind in fields.items():
        value = data[key]
        if not isinstance(value, kind) or (
            isinstance(value, bool) and kind is not bool
        ):
            raise GitLabError("invalid")
        if isinstance(value, str) and (
            "\x00" in value or (key != "tokenName" and not value)
        ):
            raise GitLabError("invalid")


@never_cache
@require_POST
@csrf_protect
@sensitive_variables()
def gitlab_rotations(request):
    if not gitlab_origin():
        return JsonResponse({"code": "disabled"}, status=404)
    if not request.user.is_authenticated or "Authorization" in request.headers:
        return JsonResponse({"code": "access"}, status=403)
    try:
        if (
            request.content_type != "application/json"
            or int(request.META.get("CONTENT_LENGTH") or 0) > 8192
            or len(request.body) > 8192
        ):
            raise GitLabError("invalid")
        data = json.loads(request.body)
        if (
            not isinstance(data, dict)
            or not isinstance(data.get("org"), str)
            or "\x00" in data["org"]
        ):
            raise GitLabError("invalid")
        member = _member(request, data["org"])
        action = data.get("action")
        if action != "list" and not session_is_fresh(request):
            return JsonResponse(REAUTH_ERROR, status=401)
        _validate(data)
        if action == "list":
            return _overview(member)
        if action == "save_credential":
            _save_credential(
                member, data["name"], data["token"], data.get("credentialId")
            )
        elif action in ("targets", "create"):
            auth = (
                credentials(member).get(pk=data["credential"])
                if "credential" in data
                else None
            )
            if action == "targets":
                return JsonResponse(
                    {"targets": list_targets(member, auth, data["tokenKind"])}
                )
            env = Environment.objects.get(
                pk=data["environment"], app__organisation=member.organisation
            )
            create_rotation(
                member,
                env,
                authentication=auth,
                self_token=data.get("selfToken"),
                key=data["key"],
                token_kind=data["tokenKind"],
                target_id=data.get("targetId", ""),
                token_name=data.get("tokenName", ""),
                scopes=data.get("scopes"),
                access_level=data.get("accessLevel"),
                ttl_days=data["ttlDays"],
                renew_before_days=data["renewBeforeDays"],
                grace_seconds=data.get("graceSeconds", 0),
                automatic=data["automatic"],
            )
        else:
            run_rotation(
                data["id"],
                member_id=member.pk,
                action=action,
                automatic=data.get("automatic"),
            )
        return _overview(member)
    except (ObjectDoesNotExist, PermissionDenied):
        return JsonResponse({"code": "access"}, status=403)
    except (ValueError, RecursionError, RequestDataTooBig):
        return JsonResponse({"code": "invalid"}, status=400)
    except (DatabaseError, CryptoError, RuntimeError, OSError):
        return JsonResponse({"code": "storage"}, status=503)
    except GitLabError as exc:
        status = {
            "invalid": 400,
            "reauth_required": 401,
            "access": 403,
            "denied": 403,
            "admin_required": 403,
            "not_found": 404,
            "unavailable": 503,
            "invalid_reply": 502,
            "storage": 503,
        }.get(exc.code, 409)
        return JsonResponse({"code": exc.code}, status=status)
