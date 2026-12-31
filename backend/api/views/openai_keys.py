"""Session-only management of OpenAI credentials and the member's own rotations."""

import json

from api.models import Environment, OpenAIRotation
from api.tasks.openai_keys import (
    STORAGE_ERRORS,
    _decrypt_admin_key,
    _get_admin_key,
    _save_credential,
    allowed_environments,
    create_rotation,
    credentials_for,
    run_rotation,
)
from api.utils.openai_keys import (
    OpenAIError,
    list_projects,
    openai_origin,
    validate_admin_key,
)
from api.utils.reauth import REAUTH_ERROR, session_is_fresh
from api.views.carbon import _member
from django.core.exceptions import (
    ObjectDoesNotExist,
    PermissionDenied,
    RequestDataTooBig,
)
from django.http import JsonResponse
from django.views.decorators.cache import never_cache
from django.views.decorators.csrf import csrf_protect
from django.views.decorators.debug import sensitive_variables
from django.views.decorators.http import require_POST

FIELDS = {
    "list": {},
    "validate": {"credentials": str},
    "save_credential": {"name": str, "adminKey": str},
    "projects": {"credential": str},
    "create": {
        "credential": str,
        "environment": str,
        "key": str,
        "projectId": str,
        "namePrefix": str,
        "rotationDays": int,
        "graceSeconds": int,
        "automatic": bool,
    },
    "rotate": {"id": str},
    "check": {"id": str},
    "schedule": {"id": str, "automatic": bool},
    "revoke": {"id": str},
    "forget": {"id": str},
}


def _overview(member):
    choices = [
        {"id": env.pk, "app": env.app.name, "environment": env.name}
        for env in allowed_environments(member)
    ]
    credentials = list(credentials_for(member).order_by("name").values("id", "name"))
    names = {row["id"]: row["name"] for row in credentials}
    links = OpenAIRotation.objects.filter(
        owner=member, environment_id__in=[env["id"] for env in choices]
    ).order_by("key")
    return JsonResponse(
        {
            "environments": choices,
            "credentials": credentials,
            "connections": [
                {
                    "id": link.pk,
                    "environment": link.environment_id,
                    "credentialId": link.authentication_id
                    if link.authentication_id in names
                    else "",
                    "credentialName": names.get(link.authentication_id, ""),
                    "key": link.key,
                    "projectId": link.project_id,
                    "projectName": link.project_name,
                    "namePrefix": link.name_prefix,
                    "currentSaId": link.current_sa_id,
                    "currentKeyId": link.current_key_id,
                    "waiting": bool(link.previous_sa_id),
                    "automatic": link.automatic,
                    "revoking": link.revoking,
                    "rotationDays": link.rotation_days,
                    "graceSeconds": link.grace_seconds,
                    "nextRotationAt": link.next_rotation_at,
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
def _json(body):
    try:
        return json.loads(body)
    except (ValueError, RecursionError):
        raise OpenAIError("invalid") from None


@sensitive_variables()
def _payload(body):
    data = _json(body)
    if not isinstance(data, dict) or not isinstance(data.get("action"), str):
        raise OpenAIError("invalid")
    action = data["action"]
    if action not in FIELDS:
        raise OpenAIError("invalid")
    fields = {"org": str, "action": str, **FIELDS[action]}
    if action == "save_credential" and "credentialId" in data:
        fields["credentialId"] = str
    if set(data) != set(fields) or any(
        type(data[key]) is not kind
        or (kind is str and (not data[key] or "\x00" in data[key]))
        for key, kind in fields.items()
    ):
        raise OpenAIError("invalid")
    return data


@never_cache
@require_POST
@csrf_protect
@sensitive_variables()
def openai_rotations(request):
    origin = openai_origin()
    if not origin:
        return JsonResponse({"code": "disabled"}, status=404)
    if not request.user.is_authenticated or "Authorization" in request.headers:
        return JsonResponse({"code": "access"}, status=403)
    try:
        if request.content_type != "application/json" or len(request.body) > 8192:
            raise OpenAIError("invalid")
        data = _payload(request.body)
        action = data["action"]
        # Carbon enforces the same active admin, SSO/SCIM binding and IP policy.
        member = _member(request, data["org"])
        if action == "list":
            return _overview(member)
        if not session_is_fresh(request):
            return JsonResponse(REAUTH_ERROR, status=401)
        if action == "validate":
            key = _decrypt_admin_key(_json(data["credentials"]))
            try:
                validate_admin_key(origin, key)
            except OpenAIError as exc:
                if exc.code == "denied":
                    return JsonResponse({"valid": False, "code": "denied"})
                raise
            return JsonResponse({"valid": True})
        if action == "save_credential":
            _save_credential(
                member, data["name"], data["adminKey"], data.get("credentialId")
            )
        elif action in ("projects", "create"):
            credential = credentials_for(member).get(pk=data["credential"])
            if action == "projects":
                projects = list_projects(origin, _get_admin_key(credential))
                return JsonResponse({"projects": projects})
            env = Environment.objects.get(
                pk=data["environment"], app__organisation=member.organisation
            )
            create_rotation(
                member,
                env,
                credential,
                data["key"],
                data["projectId"],
                data["namePrefix"],
                data["rotationDays"],
                data["graceSeconds"],
                data["automatic"],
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
    except RequestDataTooBig:
        return JsonResponse({"code": "invalid"}, status=400)
    except STORAGE_ERRORS:
        return JsonResponse({"code": "storage"}, status=503)
    except OpenAIError as exc:
        status = {
            "invalid": 400,
            "reauth_required": 401,
            "access": 403,
            "denied": 403,
            "not_found": 404,
            "unavailable": 503,
            "invalid_reply": 502,
            "storage": 503,
        }.get(exc.code, 409)
        return JsonResponse({"code": exc.code}, status=status)
