"""Exercise OpenAI rotation with real Phase encryption and a synthetic HTTPS peer."""

import hashlib
import http.client
import json
import secrets
import time
from datetime import timedelta
from types import SimpleNamespace
from unittest.mock import patch
from uuid import uuid4

import pytest
from api.models import (
    App,
    CustomUser,
    Environment,
    EnvironmentKey,
    OpenAIRotation,
    Organisation,
    OrganisationMember,
    ProviderCredentials,
    Role,
    Secret,
    SecretEvent,
    ServerEnvironmentKey,
)
from api.tasks.openai_keys import (
    POLL,
    RETRY,
    _get_admin_key,
    init_openai_rotations,
    sweep_openai_rotations,
)
from api.utils.access.middleware import IsIPAllowed
from api.utils.crypto import decrypt_asymmetric, encrypt_asymmetric, get_server_keypair
from api.utils.openai_keys import (
    MAX_REPLY,
    OpenAIError,
    create_service_account,
    delete_service_account,
    list_projects,
    openai_origin,
    validate_admin_key,
)
from api.utils.secrets import get_environment_keys
from django.test import Client
from django.utils import timezone

ORIGIN = "https://example.test:9443/openai/v1"
ENDPOINT = "/auth/openai/"
PROJECTS = "/openai/v1/organization/projects"
PROJECT = {"id": "proj_123", "name": "Development"}
ACCOUNTS = PROJECTS + "/" + PROJECT["id"] + "/service_accounts"


def _key():
    return "sk-" + secrets.token_urlsafe(32)


def _value(secret):
    public, private = get_environment_keys(secret.environment_id)
    return decrypt_asymmetric(secret.value, private, public)


@pytest.fixture
def peer(monkeypatch):
    monkeypatch.setenv("OPENAI_ROTATION_ORIGIN", ORIGIN + "/")
    monkeypatch.delenv("OPENAI_ROTATION_CA", raising=False)
    state = SimpleNamespace(
        admin=_key(),
        calls=[],
        issued={},
        deleted=[],
        projects=[PROJECT],
        status={},
    )

    def send(connection, method, path, payload, headers):
        assert connection.host == "example.test" and connection.port == 9443
        assert connection.timeout == 10
        assert headers == {
            "Authorization": "Bearer " + state.admin,
            "Content-Type": "application/json",
        }
        state.calls.append((method, path))
        connection.status = state.status.get(method, 200)
        if connection.status >= 400:
            reply = {"error": state.admin}
        elif method == "GET":
            assert path in (PROJECTS + "?limit=1", PROJECTS + "?limit=100")
            assert payload is None
            reply = {"data": state.projects, "has_more": False}
        elif method == "POST":
            assert path == ACCOUNTS
            body = json.loads(payload)
            assert set(body) == {"name"}
            link = OpenAIRotation.objects.get()
            assert body["name"].startswith(f"{link.name_prefix}-{str(link.pk)[:8]}-")
            assert body["name"].split("-")[-1].isdigit()
            assert len(body["name"]) <= 64
            sa_id = "svc_acct_" + str(len(state.issued) + 1)
            state.issued[sa_id] = _key()
            reply = {
                "id": sa_id,
                "api_key": {"id": "key_" + sa_id, "value": state.issued[sa_id]},
            }
        else:
            assert method == "DELETE" and path.startswith(ACCOUNTS + "/")
            assert payload is None
            sa_id = path.split("/")[-1]
            state.deleted.append(sa_id)
            reply = {"id": sa_id, "deleted": True}
        connection.reply = json.dumps(reply).encode()

    def response(connection):
        return SimpleNamespace(
            status=connection.status, read=lambda size: connection.reply[:size]
        )

    monkeypatch.setattr(http.client.HTTPSConnection, "request", send)
    monkeypatch.setattr(http.client.HTTPSConnection, "getresponse", response)
    return state


@pytest.fixture
def setup(db, client, peer):
    user = CustomUser.objects.create(username="owner", email="owner@example.test")
    org = Organisation.objects.create(name="Shop")
    role = Role.objects.create(
        name="Owner", organisation=org, is_default=True, managed_key="owner"
    )
    member = OrganisationMember.objects.create(organisation=org, user=user, role=role)
    app = App.objects.create(name="Assistant", organisation=org, sse_enabled=True)
    member.apps.add(app)
    env = Environment.objects.create(app=app, name="Private")
    EnvironmentKey.objects.create(environment=env, user=member)
    public = get_server_keypair()[0].hex()
    ServerEnvironmentKey.objects.create(
        environment=env,
        wrapped_seed=encrypt_asymmetric(secrets.token_hex(32), public),
        wrapped_salt=encrypt_asymmetric(secrets.token_hex(32), public),
    )
    credentials = {"admin_api_key": encrypt_asymmetric(peer.admin, public)}
    credential = ProviderCredentials.objects.create(
        organisation=org, name="Admin", provider="openai", credentials=credentials
    )
    client.force_login(user)
    session = client.session
    session["auth_time"] = int(time.time())
    session.save()

    def post(action, **fields):
        defaults = {
            "validate": {"credentials": json.dumps(credentials)},
            "save_credential": {"name": "New", "adminKey": peer.admin},
            "projects": {"credential": str(credential.pk)},
            "create": {
                "environment": str(env.pk),
                "credential": str(credential.pk),
                "key": "OPENAI_API_KEY",
                "projectId": PROJECT["id"],
                "namePrefix": "phase-sa",
                "rotationDays": 30,
                "graceSeconds": 3600,
                "automatic": True,
            },
        }
        response = client.post(
            ENDPOINT,
            {
                "action": action,
                "org": str(org.pk),
                **defaults.get(action, {}),
                **fields,
            },
            content_type="application/json",
        )
        for hidden in [peer.admin, credentials["admin_api_key"], *peer.issued.values()]:
            assert hidden.encode() not in response.content
        return response

    def create(**fields):
        response = post("create", **fields)
        assert response.status_code == 200, response.content
        return OpenAIRotation.objects.get()

    return SimpleNamespace(**locals())


@pytest.mark.parametrize(
    "origin",
    [
        "",
        "http://example.test",
        "https://user@example.test",
        "https://example.test:0/v1",
        "https://example.test:65536",
        "https://example.test/v1?x=y",
        "https://example.test/v1#frag",
        "https://example.test/v1//other",
        "https://example.test/../other",
        "https://example.test/%2e%2e",
        "https://example.test/space here",
        "https://example..test/",
        "https://example.test/" + "a" * 256,
    ],
)
def test_bad_origin_fails_closed(peer, monkeypatch, origin):
    monkeypatch.setenv("OPENAI_ROTATION_ORIGIN", origin)
    assert not openai_origin()
    with pytest.raises(OpenAIError, match="configuration"):
        validate_admin_key(ORIGIN, peer.admin)
    assert not peer.calls


def test_origin_path_ca_and_worker_bootstrap(peer, monkeypatch, settings):
    assert openai_origin() == ORIGIN
    monkeypatch.setenv("OPENAI_ROTATION_CA", "/trusted/ca.pem")
    with patch("api.utils.openai_keys.ssl.create_default_context") as context:
        assert validate_admin_key(ORIGIN, peer.admin)
        context.assert_called_once_with(cafile="/trusted/ca.pem")
    assert peer.calls == [("GET", PROJECTS + "?limit=1")]
    with patch("api.tasks.openai_keys.ensure_recurring_job") as schedule:
        settings.APP_HOST = "cloud"
        assert not openai_origin()
        init_openai_rotations()
        sweep_openai_rotations()
        settings.APP_HOST = "self"
        monkeypatch.delenv("OPENAI_ROTATION_ORIGIN")
        init_openai_rotations()
        sweep_openai_rotations()
        schedule.assert_not_called()
        monkeypatch.setenv("OPENAI_ROTATION_ORIGIN", ORIGIN)
        init_openai_rotations()
        schedule.assert_called_once_with(
            "openai-key-rotations",
            sweep_openai_rotations,
            300,
            queue_name="maintenance",
        )


@pytest.mark.parametrize(
    "status,code",
    [
        (401, "denied"),
        (403, "denied"),
        (404, "not_found"),
        (409, "conflict"),
        (429, "unavailable"),
        (503, "unavailable"),
        (307, "invalid_reply"),
    ],
)
def test_status_mapping_and_no_redirects(peer, status, code):
    peer.status["GET"] = status
    with pytest.raises(OpenAIError) as error:
        validate_admin_key(ORIGIN, peer.admin)
    assert str(error.value) == code
    assert len(peer.calls) == 1


@pytest.mark.parametrize("failure", [TimeoutError, http.client.HTTPException])
def test_transport_error_does_not_expose_request(peer, failure):
    with patch.object(
        http.client.HTTPSConnection, "getresponse", side_effect=failure(peer.admin)
    ):
        with pytest.raises(OpenAIError) as error:
            validate_admin_key(ORIGIN, peer.admin)
        assert str(error.value) == "unavailable"


@pytest.mark.parametrize("project_id", ["..", "abc/def", "abc..def", "x%2Fy", "x?a"])
def test_unsafe_path_segments_never_sent(peer, project_id):
    with pytest.raises(OpenAIError, match="invalid"):
        create_service_account(ORIGIN, peer.admin, project_id, "name")
    with pytest.raises(OpenAIError, match="invalid"):
        delete_service_account(ORIGIN, peer.admin, PROJECT["id"], project_id)
    assert not peer.calls


def test_projects_pagination_and_archived_exclusion(setup):
    ctx = setup
    archived = {"id": "proj_archived", "status": "archived"}
    second = {"id": "proj_2", "name": "Second"}
    pages = [
        {
            "data": [{**PROJECT, "private": ctx.peer.admin}, archived],
            "has_more": True,
            "last_id": archived["id"],
        },
        {"data": [second], "has_more": False},
    ]

    def request(connection, method, path, body, headers):
        assert method == "GET"
        ctx.peer.calls.append(path)
        connection.reply = json.dumps(pages.pop(0)).encode()
        connection.status = 200

    with patch.object(http.client.HTTPSConnection, "request", request):
        assert ctx.post("projects").json() == {"projects": [PROJECT, second]}
    assert ctx.peer.calls == [
        PROJECTS + "?limit=100",
        PROJECTS + "?limit=100&after=proj_archived",
    ]


@pytest.mark.parametrize(
    "reply",
    [
        b"not json",
        b"[]",
        b"{}",
        b'{"data":[{"id":"bad/id","name":"X"}]}',
        b'{"data":[],"has_more":true}',
        b'{"data":[]}' + b" " * MAX_REPLY,
    ],
)
def test_malformed_and_oversized_project_pages_are_rejected(peer, reply):
    with (
        patch.object(
            http.client.HTTPSConnection,
            "getresponse",
            return_value=SimpleNamespace(status=200, read=lambda size: reply[:size]),
        ),
        pytest.raises(OpenAIError, match="invalid_reply"),
    ):
        list_projects(ORIGIN, peer.admin)


def test_validate_encrypted_credential_and_provider_errors(setup):
    ctx = setup
    assert ctx.post("validate").json() == {"valid": True}
    ctx.peer.status["GET"] = 401
    denied = ctx.post("validate")
    assert denied.status_code == 200 and denied.json() == {
        "valid": False,
        "code": "denied",
    }
    ctx.peer.status["GET"] = 503
    unavailable = ctx.post("validate")
    assert unavailable.status_code == 503 and unavailable.json() == {
        "code": "unavailable"
    }
    for bad in (
        "bad",
        "[]",
        "{}",
        json.dumps({"admin_api_key": ctx.peer.admin}),
        json.dumps({"admin_api_key": encrypt_asymmetric("bad", ctx.public)}),
        json.dumps({**ctx.credentials, "url": ORIGIN}),
        json.dumps(
            {"admin_api_key": encrypt_asymmetric(_key(), secrets.token_hex(32))}
        ),
    ):
        result = ctx.post("validate", credentials=bad)
        assert result.status_code == 400 and result.json() == {"code": "invalid"}
    assert len(ctx.peer.calls) == 3


def test_save_replace_and_scope_credentials(setup):
    ctx = setup
    response = ctx.post("save_credential", name="  New  ")
    assert response.status_code == 200
    saved = ProviderCredentials.objects.get(name="New")
    assert saved.provider == "openai"
    assert _get_admin_key(saved) == ctx.peer.admin
    assert ctx.peer.admin not in str(saved.credentials)
    assert saved.credentials["admin_api_key"] not in response.content.decode()
    revision = saved.revision
    ctx.peer.admin = _key()
    assert (
        ctx.post("save_credential", credentialId=saved.pk, name="Updated").status_code
        == 200
    )
    saved.refresh_from_db()
    assert saved.revision != revision and saved.name == "Updated"
    assert _get_admin_key(saved) == ctx.peer.admin
    for fields in ({"name": " "}, {"name": "n" * 129}, {"adminKey": "bad"}):
        assert ctx.post("save_credential", **fields).status_code == 400
    ctx.peer.status["GET"] = 403
    assert ctx.post("save_credential", credentialId=saved.pk).status_code == 403
    saved.refresh_from_db()
    assert saved.name == "Updated"
    assert len(ctx.peer.calls) == 3
    other = Organisation.objects.create(name="Other")
    for override in (
        {"organisation": other},
        {"deleted_at": timezone.now()},
        {"provider": "other"},
        {"purpose": ProviderCredentials.CONNECTION},
    ):
        hidden = ProviderCredentials.objects.create(
            **{
                "organisation": ctx.org,
                "name": "Hidden",
                "provider": "openai",
                "credentials": ctx.credentials,
                **override,
            }
        )
        assert ctx.post("projects", credential=str(hidden.pk)).status_code == 403
        assert ctx.post("create", credential=str(hidden.pk)).status_code == 403
        assert (
            ctx.post("save_credential", credentialId=str(hidden.pk)).status_code == 403
        )
    assert {c["name"] for c in ctx.post("list").json()["credentials"]} == {
        "Admin",
        "Updated",
    }
    assert len(ctx.peer.calls) == 3


def test_credential_name_limit(setup):
    name = "x" * 64
    saved = setup.post("save_credential", name=name)
    assert saved.status_code == 200
    assert name in {row["name"] for row in saved.json()["credentials"]}
    refused = setup.post("save_credential", name=name + "x")
    assert refused.status_code == 400 and refused.json() == {"code": "invalid"}
    assert len(setup.peer.calls) == 1


def test_publish_rotate_wait_check_and_revoke(setup):
    ctx = setup
    assert ctx.post("list").json() == {
        "environments": [
            {"id": str(ctx.env.pk), "app": "Assistant", "environment": "Private"}
        ],
        "credentials": [{"id": str(ctx.credential.pk), "name": "Admin"}],
        "connections": [],
    }
    ctx.peer.status["POST"] = 201
    link = ctx.create()
    first = link.current_sa_id
    assert link.origin == ORIGIN and link.project_name == PROJECT["name"]
    assert link.current_key_id == "key_" + first
    assert not link.rotating and not link.error
    assert link.next_rotation_at == link.last_issued_at + timedelta(days=30)
    assert link.next_check == link.checked_at + POLL
    assert _value(link.secret) == ctx.peer.issued[first]
    assert ctx.peer.issued[first] not in link.secret.value
    assert (
        link.published_digest == hashlib.sha256(link.secret.value.encode()).hexdigest()
    )
    response = ctx.post("list")
    assert "no-store" in response.headers["Cache-Control"]
    assert link.secret.value not in response.content.decode()
    assert link.published_digest not in response.content.decode()
    summary = response.json()["connections"][0]
    assert set(summary) == {
        "id",
        "environment",
        "credentialId",
        "credentialName",
        "key",
        "projectId",
        "projectName",
        "namePrefix",
        "currentSaId",
        "currentKeyId",
        "waiting",
        "automatic",
        "revoking",
        "rotationDays",
        "graceSeconds",
        "nextRotationAt",
        "retireAfter",
        "lastIssuedAt",
        "checkedAt",
        "error",
    }
    assert summary["credentialId"] == str(ctx.credential.pk)
    assert summary["credentialName"] == "Admin" and not summary["waiting"]
    assert ctx.post("rotate", id=link.pk).status_code == 200
    link.refresh_from_db()
    second = link.current_sa_id
    assert link.secret.version == 2 and second != first
    assert (
        link.previous_sa_id == first and _value(link.secret) == ctx.peer.issued[second]
    )
    assert link.retire_after == link.last_issued_at + timedelta(hours=1)
    assert link.next_check == link.retire_after
    assert ctx.post("check", id=link.pk).json()["connections"][0]["waiting"]
    assert ctx.post("rotate", id=link.pk).json() == {"code": "waiting"}
    assert len(ctx.peer.issued) == 2 and not ctx.peer.deleted
    OpenAIRotation.objects.update(retire_after=timezone.now() - timedelta(seconds=1))
    ctx.peer.status["DELETE"] = 204
    assert not ctx.post("check", id=link.pk).json()["connections"][0]["waiting"]
    link.refresh_from_db()
    assert not link.previous_sa_id and not link.retire_after
    assert ctx.peer.deleted == [first]
    assert ctx.post("revoke", id=link.pk).status_code == 200
    assert ctx.peer.deleted == [first, second]
    assert not OpenAIRotation.objects.exists()
    assert not Secret.objects.filter(deleted_at=None).exists()
    assert list(
        SecretEvent.objects.filter(user=ctx.member, user_agent="Phase OpenAI")
        .order_by("timestamp")
        .values_list("event_type", flat=True)
    ) == ["C", "U", "D"]


def test_zero_grace_retires_immediately_and_retry_preserves_new_value(setup):
    ctx = setup
    link = ctx.create(graceSeconds=0)
    first = link.current_sa_id
    assert ctx.post("rotate", id=link.pk).status_code == 200
    link.refresh_from_db()
    assert ctx.peer.deleted == [first]
    assert not link.previous_sa_id and not link.retire_after
    second = link.current_sa_id
    ctx.peer.status["DELETE"] = 503
    assert ctx.post("rotate", id=link.pk).status_code == 503
    link.refresh_from_db()
    assert link.previous_sa_id == second
    assert _value(link.secret) == ctx.peer.issued[link.current_sa_id]
    assert link.secret.version == 3 and link.error == "unavailable"
    assert link.next_check == link.checked_at + RETRY
    ctx.peer.status["DELETE"] = 404
    assert ctx.post("check", id=link.pk).status_code == 200
    link.refresh_from_db()
    assert not link.error and not link.previous_sa_id and not link.retire_after
    assert len(ctx.peer.issued) == 3


def test_schedule_retires_before_renewing_and_rechecks_eligibility(setup):
    ctx = setup
    link = ctx.create(automatic=False, rotationDays=1, graceSeconds=604800)
    past = timezone.now() - timedelta(seconds=1)
    OpenAIRotation.objects.update(next_rotation_at=past, next_check=past)
    sweep_openai_rotations()
    assert len(ctx.peer.issued) == 1
    assert ctx.post("schedule", id=link.pk, automatic=True).status_code == 200
    sweep_openai_rotations()
    link.refresh_from_db()
    assert link.previous_sa_id and len(ctx.peer.issued) == 2
    assert link.next_check == link.checked_at + POLL
    OpenAIRotation.objects.update(next_check=past, next_rotation_at=past)
    sweep_openai_rotations()
    assert len(ctx.peer.issued) == 2 and not ctx.peer.deleted
    OpenAIRotation.objects.update(next_check=past, retire_after=past)
    sweep_openai_rotations()
    assert ctx.peer.deleted == [link.previous_sa_id] and len(ctx.peer.issued) == 3
    link.refresh_from_db()
    assert _value(link.secret) == ctx.peer.issued[link.current_sa_id]
    EnvironmentKey.objects.update(deleted_at=timezone.now())
    OpenAIRotation.objects.update(
        next_check=past, next_rotation_at=past, retire_after=past
    )
    sweep_openai_rotations()
    link.refresh_from_db()
    assert link.error == "access" and link.next_check == link.checked_at + POLL
    assert len(ctx.peer.issued) == 3 and len(ctx.peer.deleted) == 1
    assert not ctx.post("list").json()["connections"]
    assert ctx.post("rotate", id=link.pk).status_code == 403


def test_edited_secret_is_preserved_and_never_adopted(setup):
    ctx = setup
    link = ctx.create()
    edited = encrypt_asymmetric("user-owned", get_environment_keys(ctx.env.pk)[0])
    Secret.objects.filter(pk=link.secret_id).update(value=edited)
    assert ctx.post("rotate", id=link.pk).json() == {"code": "edited"}
    assert len(ctx.peer.issued) == 1
    ctx.peer.status["DELETE"] = 404
    assert ctx.post("revoke", id=link.pk).status_code == 200
    assert _value(Secret.objects.get(deleted_at=None)) == "user-owned"
    assert not OpenAIRotation.objects.exists()
    assert ctx.post("create").json() == {"code": "occupied"}
    assert len(ctx.peer.issued) == 1


def test_revoke_retries_both_generations_without_new_issue(setup):
    ctx = setup
    link = ctx.create()
    assert ctx.post("rotate", id=link.pk).status_code == 200
    ctx.peer.status["DELETE"] = 429
    assert ctx.post("revoke", id=link.pk).status_code == 503
    link.refresh_from_db()
    assert link.revoking and link.error == "unavailable"
    assert ctx.post("rotate", id=link.pk).json() == {"code": "waiting"}
    ctx.peer.status.clear()
    OpenAIRotation.objects.update(next_check=timezone.now(), next_rotation_at=None)
    sweep_openai_rotations()
    assert set(ctx.peer.deleted) == set(ctx.peer.issued)
    assert len(ctx.peer.issued) == 2 and not OpenAIRotation.objects.exists()


def test_pin_origin_and_allow_local_forget_only_after_denial(setup, monkeypatch):
    ctx = setup
    link = ctx.create()
    assert ctx.post("forget", id=link.pk).status_code == 409
    calls = len(ctx.peer.calls)
    monkeypatch.setenv("OPENAI_ROTATION_ORIGIN", "https://other.example.test/v1")
    assert ctx.post("check", id=link.pk).json() == {"code": "configuration"}
    assert ctx.post("forget", id=link.pk).status_code == 409
    assert len(ctx.peer.calls) == calls
    monkeypatch.setenv("OPENAI_ROTATION_ORIGIN", ORIGIN)
    ctx.peer.status["GET"] = 403
    assert ctx.post("check", id=link.pk).json() == {"code": "denied"}
    assert ctx.post("forget", id=link.pk).status_code == 200
    assert not OpenAIRotation.objects.exists() and not ctx.peer.deleted
    assert not Secret.objects.filter(deleted_at=None).exists()


def test_unknown_project_or_failed_first_issue_frees_reservation(setup):
    ctx = setup
    assert ctx.post("create", projectId="proj_other").status_code == 404
    ctx.peer.status["POST"] = 409
    assert ctx.post("create").json() == {"code": "conflict"}
    assert not OpenAIRotation.objects.exists() and not Secret.objects.exists()
    assert not ctx.peer.issued
    ctx.peer.status.clear()
    ctx.create()
    assert len(ctx.peer.issued) == 1


def test_compensate_failed_publication_and_retry_cleanup(setup):
    ctx = setup
    with patch(
        "api.tasks.openai_keys.log_secret_event",
        side_effect=RuntimeError(ctx.peer.admin),
    ):
        assert ctx.post("create").json() == {"code": "storage"}
    assert ctx.peer.deleted == list(ctx.peer.issued)
    assert not OpenAIRotation.objects.exists() and not Secret.objects.exists()
    link = ctx.create()
    old = _value(link.secret)
    ctx.peer.status["DELETE"] = 503
    with patch(
        "api.tasks.openai_keys.log_secret_event",
        side_effect=RuntimeError(ctx.peer.admin),
    ):
        assert ctx.post("rotate", id=link.pk).status_code == 503
    link.refresh_from_db()
    assert link.previous_sa_id and link.previous_sa_id != link.current_sa_id
    assert not link.revoking and _value(link.secret) == old
    assert link.secret.version == 1
    ctx.peer.status.clear()
    OpenAIRotation.objects.update(next_check=timezone.now())
    sweep_openai_rotations()
    assert ctx.peer.deleted[-1] == link.previous_sa_id
    link.refresh_from_db()
    assert not link.previous_sa_id and not link.error
    assert _value(link.secret) == old


def test_failed_initial_cleanup_is_tracked_until_deleted(setup):
    ctx = setup
    ctx.peer.status["DELETE"] = 503
    with patch("api.tasks.openai_keys._publish", side_effect=RuntimeError):
        assert ctx.post("create").status_code == 503
    link = OpenAIRotation.objects.get()
    assert link.revoking and link.previous_sa_id and not link.secret_id
    assert not Secret.objects.exists()
    ctx.peer.status.clear()
    OpenAIRotation.objects.update(next_check=timezone.now())
    sweep_openai_rotations()
    assert ctx.peer.deleted == list(ctx.peer.issued)
    assert not OpenAIRotation.objects.exists()


def test_partial_issue_reply_cannot_publish_admin_key(setup):
    ctx = setup
    link = ctx.create()
    old = _value(link.secret)
    reply = {"id": "svc_bad", "api_key": {"id": "key_bad", "value": ctx.peer.admin}}
    with patch.object(
        http.client.HTTPSConnection,
        "getresponse",
        return_value=SimpleNamespace(
            status=200, read=lambda size: json.dumps(reply).encode()
        ),
    ):
        response = ctx.post("rotate", id=link.pk)
    assert response.status_code == 502 and response.json() == {"code": "invalid_reply"}
    assert ctx.peer.deleted == ["svc_bad"]
    link.refresh_from_db()
    assert _value(link.secret) == old


def test_session_csrf_ip_sso_and_app_guards(setup, monkeypatch):
    ctx = setup
    payload = {"org": str(ctx.org.pk), "action": "list"}
    assert (
        Client().post(ENDPOINT, payload, content_type="application/json").status_code
        == 403
    )
    csrf = Client(enforce_csrf_checks=True)
    csrf.force_login(ctx.user)
    assert (
        csrf.post(ENDPOINT, payload, content_type="application/json").status_code == 403
    )
    assert ctx.client.get(ENDPOINT).status_code == 405
    for header in ("", "Bearer invalid"):
        assert (
            ctx.client.post(
                ENDPOINT,
                payload,
                content_type="application/json",
                HTTP_AUTHORIZATION=header,
            ).status_code
            == 403
        )
    with patch.object(IsIPAllowed, "has_permission", return_value=False):
        assert ctx.post("list").status_code == 403
        assert ctx.post("create").status_code == 403
    assert ctx.post("list", org=str(uuid4())).status_code == 403
    App.objects.update(sse_enabled=False)
    assert ctx.post("create").status_code == 403
    assert not ctx.post("list").json()["environments"]
    App.objects.update(sse_enabled=True)
    session = ctx.client.session
    session["auth_time"] = 0
    session.save()
    assert ctx.post("list").status_code == 200
    for action in ("validate", "projects", "save_credential", "create"):
        response = ctx.post(action)
        assert (
            response.status_code == 401 and response.json()["code"] == "reauth_required"
        )
    assert ctx.post("rotate", id=str(uuid4())).status_code == 401
    Organisation.objects.update(require_sso=True)
    assert ctx.post("list").status_code == 403
    session["auth_method"] = "sso"
    session["auth_sso_org_id"] = str(ctx.org.pk)
    session.save()
    assert ctx.post("list").status_code == 200
    OrganisationMember.objects.update(role=None)
    assert ctx.post("list").status_code == 403
    monkeypatch.delenv("OPENAI_ROTATION_ORIGIN")
    assert ctx.post("list").json() == {"code": "disabled"}
    assert not ctx.peer.calls


def test_only_the_owner_can_manage_a_connection(setup):
    ctx = setup
    link = ctx.create()
    user = CustomUser.objects.create(username="other", email="other@example.test")
    role = Role.objects.create(
        name="Admin", organisation=ctx.org, is_default=True, managed_key="admin"
    )
    colleague = OrganisationMember.objects.create(
        organisation=ctx.org, user=user, role=role
    )
    colleague.apps.add(ctx.app)
    EnvironmentKey.objects.create(environment=ctx.env, user=colleague)
    ctx.client.force_login(user)
    session = ctx.client.session
    session["auth_time"] = int(time.time())
    session.save()
    assert ctx.post("list").json()["connections"] == []
    for action in ("rotate", "check", "revoke", "forget"):
        assert ctx.post(action, id=link.pk).status_code == 403
    assert ctx.post("schedule", id=link.pk, automatic=False).status_code == 403
    link.refresh_from_db()
    assert link.automatic and not link.error and not link.revoking
    assert len(ctx.peer.issued) == 1 and not ctx.peer.deleted


def test_strict_payloads_reject_unknown_fields_and_bad_settings(setup):
    ctx = setup
    for body in ("{", "[]", "x" * 8193):
        assert (
            ctx.client.post(ENDPOINT, body, content_type="application/json").status_code
            == 400
        )
    assert ctx.client.post(ENDPOINT, {}, content_type="text/plain").status_code == 400
    for action, fields in (
        ("list", {"extra": "value"}),
        ("unknown", {}),
        ("projects", {"origin": ORIGIN}),
        ("save_credential", {"credentialId": None}),
        ("validate", {"credentials": {}}),
        ("rotate", {"id": str(uuid4()), "automatic": True}),
        ("check", {"id": 1}),
        ("schedule", {"id": str(uuid4()), "automatic": "true"}),
        ("create", {"key": "../X"}),
        ("create", {"key": "lower"}),
        ("create", {"projectId": "../bad"}),
        ("create", {"namePrefix": "x"}),
        ("create", {"namePrefix": "x" * 41}),
        ("create", {"rotationDays": 0}),
        ("create", {"rotationDays": 366}),
        ("create", {"rotationDays": True}),
        ("create", {"graceSeconds": -1}),
        ("create", {"graceSeconds": 604801}),
        ("create", {"graceSeconds": False}),
        ("create", {"automatic": 1}),
    ):
        result = ctx.post(action, **fields)
        assert result.status_code == 400 and result.json() == {"code": "invalid"}
    assert not ctx.peer.calls and not OpenAIRotation.objects.exists()


def test_discovery_stops_at_fifty_pages(peer):
    pages = [
        {"data": [{"id": f"proj_{index}", "name": "Test"}], "has_more": True}
        for index in range(50)
    ]
    with patch("api.utils.openai_keys._request", side_effect=pages) as request:
        with pytest.raises(OpenAIError, match="invalid_reply"):
            list_projects(ORIGIN, peer.admin)
        assert request.call_count == 50


def test_sweep_is_bounded_and_passes_only_due_ids(setup):
    ctx = setup
    now = timezone.now()
    rows = [
        OpenAIRotation(
            owner=ctx.member,
            environment=ctx.env,
            authentication=ctx.credential,
            key=f"KEY_{i}",
            origin=ORIGIN,
            project_id=PROJECT["id"],
            next_check=now + timedelta(minutes=i - 51),
        )
        for i in range(53)
    ]
    OpenAIRotation.objects.bulk_create(rows)
    with patch("api.tasks.openai_keys.run_rotation") as run:
        sweep_openai_rotations()
        assert [call.args for call in run.call_args_list] == [
            (str(row.pk),) for row in rows[:50]
        ]
        assert all(not call.kwargs for call in run.call_args_list)
    assert not ctx.peer.calls


def test_reservation_released_if_access_changes_before_issue(setup):
    ctx = setup
    reserve = OpenAIRotation.objects.create

    def reserve_then_lock(**fields):
        link = reserve(**fields)
        EnvironmentKey.objects.update(deleted_at=timezone.now())
        return link

    with patch.object(OpenAIRotation.objects, "create", side_effect=reserve_then_lock):
        assert ctx.post("create").status_code == 403
    assert not OpenAIRotation.objects.exists() and not ctx.peer.issued


@pytest.mark.parametrize("changed", ["user", "credential"])
def test_access_or_credential_change_during_issue_prevents_publication(setup, changed):
    ctx = setup
    issue = create_service_account

    def issue_then_change(*args):
        result = issue(*args)
        if changed == "user":
            CustomUser.objects.update(active=False)
        else:
            ProviderCredentials.objects.update(revision=uuid4())
        return result

    with patch("api.tasks.openai_keys.create_service_account", issue_then_change):
        assert ctx.post("create").status_code == (403 if changed == "user" else 409)
    assert len(ctx.peer.issued) == 1 and ctx.peer.deleted == list(ctx.peer.issued)
    assert not Secret.objects.exists() and not OpenAIRotation.objects.exists()


def test_damaged_or_removed_credential_stops_maintenance_locally(setup):
    ctx = setup
    link = ctx.create()
    calls = len(ctx.peer.calls)
    for fields, code in (
        ({"credentials": {}}, "denied"),
        ({"deleted_at": timezone.now()}, "configuration"),
    ):
        ProviderCredentials.objects.update(**fields)
        OpenAIRotation.objects.update(next_check=timezone.now(), next_rotation_at=None)
        sweep_openai_rotations()
        link.refresh_from_db()
        assert link.error == code
        assert link.next_check == link.checked_at + timedelta(hours=6)
    assert not ctx.post("list").json()["credentials"]
    assert len(ctx.peer.calls) == calls
    assert _value(link.secret) == ctx.peer.issued[link.current_sa_id]


def test_failed_local_revocation_retries_after_remote_delete(setup):
    ctx = setup
    link = ctx.create()
    with patch("api.tasks.openai_keys.log_secret_event", side_effect=RuntimeError):
        assert ctx.post("revoke", id=link.pk).json() == {"code": "storage"}
    link.refresh_from_db()
    assert link.revoking and link.secret.deleted_at is None
    assert link.next_check == link.checked_at + timedelta(minutes=10)
    assert ctx.peer.deleted == [link.current_sa_id]
    ctx.peer.status["DELETE"] = 404
    OpenAIRotation.objects.update(next_check=timezone.now(), next_rotation_at=None)
    sweep_openai_rotations()
    assert not OpenAIRotation.objects.exists()
    assert not Secret.objects.filter(deleted_at=None).exists()
    assert len(ctx.peer.issued) == 1
