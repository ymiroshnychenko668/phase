"""Exercise GitLab rotations with synthetic values and the ordinary Phase secret store."""

import http.client
import json
import secrets
import time
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit
from uuid import uuid4

import pytest
from django.test import Client
from django.utils import timezone

from api.models import (
    App,
    CustomUser,
    Environment,
    EnvironmentKey,
    GitLabRotation,
    Organisation,
    OrganisationMember,
    ProviderCredentials,
    Role,
    Secret,
    SecretEvent,
    ServerEnvironmentKey,
)
from api.tasks import gitlab_tokens as jobs
from api.utils import gitlab_tokens as api
from api.utils.crypto import decrypt_asymmetric, encrypt_asymmetric, get_server_keypair
from api.utils.reauth import REAUTH_ERROR
from api.utils.secrets import get_environment_keys
from api.utils.syncing.auth import get_credentials
from api.utils.syncing.gitlab.main import get_gitlab_credentials, validate_auth

ORIGIN = "https://gateway.example.test:8443/gitlab"
PUBLIC = "https://gitlab.example.test"
ENDPOINT = "/auth/gitlab/"
SELF = "/api/v4/personal_access_tokens/self"
PROJECT = "/api/v4/projects/17/access_tokens"
GROUP = "/api/v4/groups/23/access_tokens"
USER = "/api/v4/users/42/personal_access_tokens"


@pytest.fixture(autouse=True)
def origins(settings, monkeypatch):
    settings.APP_HOST = "self"
    monkeypatch.setenv("GITLAB_ROTATION_ORIGIN", ORIGIN)
    monkeypatch.setenv("GITLAB_PUBLIC_ORIGIN", PUBLIC)
    monkeypatch.delenv("GITLAB_ROTATION_CA", raising=False)


def test_origins_are_opt_in_and_disabled_in_cloud(monkeypatch, settings):
    assert api.gitlab_origin() == ORIGIN
    assert api.gitlab_public_origin() == PUBLIC
    monkeypatch.setenv("GITLAB_ROTATION_ORIGIN", ORIGIN + "/v1/")
    monkeypatch.delenv("GITLAB_PUBLIC_ORIGIN")
    assert api.gitlab_public_origin() == ORIGIN + "/v1"
    settings.APP_HOST = "cloud"
    assert not api.gitlab_origin() and not api.gitlab_public_origin()


@pytest.mark.parametrize(
    "value",
    [
        "",
        "http://example.test",
        "https://name@example.test",
        "https://example.test:0",
        "https://example.test:65536",
        "https://example.test?query",
        "https://example.test#fragment",
        PUBLIC + "/gitlab/../other",
        PUBLIC + "/%2e%2e/",
        PUBLIC + "/gitlab//",
        PUBLIC + "/./gitlab",
        PUBLIC + "/" + "x" * 256,
        "https://a..test",
    ],
)
def test_invalid_configuration_is_never_contacted(monkeypatch, value):
    monkeypatch.setenv("GITLAB_ROTATION_ORIGIN", value)
    monkeypatch.setenv("GITLAB_PUBLIC_ORIGIN", value)
    assert not api.gitlab_origin() and not api.gitlab_public_origin()
    with (
        patch("http.client.HTTPSConnection") as connection,
        pytest.raises(api.GitLabError, match="configuration"),
    ):
        api.get_current_user(ORIGIN, secrets.token_urlsafe())
    connection.assert_not_called()


@pytest.mark.parametrize(
    "value", ["2030-03-01", "2030-03-01T00:00:00Z", "2030-03-01T02:00:00+02:00"]
)
def test_gitlab_expiry_is_utc(value):
    assert api.parse_expires_at(value) == datetime(2030, 3, 1, tzinfo=UTC)


@pytest.mark.parametrize(
    "status,code",
    [
        (301, "unavailable"),
        (401, "denied"),
        (403, "denied"),
        (404, "not_found"),
        (409, "conflict"),
        (429, "unavailable"),
        (500, "unavailable"),
        (503, "unavailable"),
        (200, "invalid_reply"),
    ],
)
def test_only_fixed_errors_leave_the_client(status, code, monkeypatch):
    token = secrets.token_urlsafe()
    ca = "/certs/example.pem"
    monkeypatch.setenv("GITLAB_ROTATION_CA", ca)
    with (
        patch("ssl.create_default_context") as context,
        patch("http.client.HTTPSConnection") as connection,
    ):
        client = connection.return_value
        reply = client.getresponse.return_value
        reply.status = status
        reply.read.return_value = token.encode()
        with pytest.raises(api.GitLabError) as caught:
            api.get_current_user(ORIGIN, token)
        assert str(caught.value) == caught.value.code == code
        context.assert_called_once_with(cafile=ca)
        connection.assert_called_once_with(
            "gateway.example.test", 8443, context=context.return_value, timeout=10
        )
        client.request.assert_called_once_with(
            "GET",
            "/gitlab/api/v4/user",
            None,
            {"Private-Token": token, "Accept": "application/json"},
        )
        client.close.assert_called_once()
        if status != 200:
            reply.read.assert_not_called()
        else:
            reply.read.assert_called_once_with(api._MAX_RESPONSE + 1)


@pytest.mark.parametrize("problem", [TimeoutError, http.client.HTTPException])
def test_connection_errors_are_redacted(problem):
    token = secrets.token_urlsafe()
    with (
        patch("http.client.HTTPSConnection.request", side_effect=problem(token)),
        pytest.raises(api.GitLabError) as caught,
    ):
        api.get_current_user(ORIGIN, token)
    assert str(caught.value) == "unavailable"
    assert token not in str(caught.value)


@pytest.mark.parametrize("value", ["../1", "1/rotate", 0, True, "１２", "1?x", None])
def test_resource_paths_only_accept_numeric_identifiers(value):
    with patch.object(api, "_request") as send:
        with pytest.raises(api.GitLabError, match="invalid"):
            api.get_token_status(ORIGIN, "synthetic", "project", value, "1")
        with pytest.raises(api.GitLabError, match="invalid"):
            api.revoke_token(ORIGIN, "synthetic", "user_pat", "1", value)
        send.assert_not_called()


def test_discovery_is_paginated_and_bounded():
    page = [{"id": n + 1, "path_with_namespace": f"group/p{n}"} for n in range(100)]
    with patch.object(api, "_request", return_value=page) as send:
        assert len(api.list_projects(ORIGIN, "synthetic")) == 5000
    assert [call.kwargs["params"]["page"] for call in send.call_args_list] == list(
        range(1, 51)
    )


@pytest.fixture
def setup(db, monkeypatch, client):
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
    client.force_login(user)
    session = client.session
    session["auth_time"] = int(time.time())
    session.save()
    management, bootstrap = secrets.token_urlsafe(), secrets.token_urlsafe()
    state = SimpleNamespace(
        admin=False,
        issued={},
        calls=[],
        deleted=[],
        fail={},
        management=management,
        personal=bootstrap,
        personal_id=9,
        active=True,
        revoked=False,
    )
    targets = {
        "/api/v4/projects": {"id": 17, "path_with_namespace": "team/app"},
        "/api/v4/groups": {"id": 23, "full_path": "team"},
        "/api/v4/users": {"id": 42, "username": "tester"},
    }

    def send(connection, method, path, payload, headers):
        assert connection.host == "gateway.example.test" and connection.port == 8443
        assert path.startswith("/gitlab/api/v4/") and "Cookie" not in headers
        url = urlsplit(path.removeprefix("/gitlab"))
        path = url.path
        body = json.loads(payload) if payload else None
        state.calls.append((method, path, parse_qs(url.query), body))
        if (method, path) in state.fail:
            connection.status = state.fail[method, path]
            connection.body = state.management.encode()
            return
        personal = path in (SELF, SELF + "/rotate")
        assert headers["Private-Token"] == (
            state.personal if personal else state.management
        )
        connection.status = 200
        if method == "GET" and path == "/api/v4/user":
            reply = {"id": 81, "is_admin": state.admin, "extra": management}
        elif method == "GET" and path in targets:
            reply = [{**targets[path], "extra": management}]
        elif method == "GET" and path == SELF:
            reply = {
                "id": state.personal_id,
                "user_id": 42,
                "name": "Personal",
                "scopes": ["api", "self_rotate"],
                "active": state.active,
                "revoked": state.revoked,
                "expires_at": (timezone.now() + timedelta(days=30)).date().isoformat(),
            }
        elif method == "POST":
            assert path in (PROJECT, GROUP, USER, SELF + "/rotate")
            assert GitLabRotation.objects.exists()
            token_id = 100 + len(state.issued)
            issued = secrets.token_urlsafe()
            state.issued[str(token_id)] = issued
            if personal:
                state.personal = issued
                state.personal_id = token_id
                assert set(body) == {"expires_at"}
            reply = {
                "id": token_id,
                "token": issued,
                "active": True,
                "expires_at": body["expires_at"],
            }
            connection.status = 201
        elif method == "DELETE":
            state.deleted.append(path)
            connection.status = 204
            reply = None
        else:
            assert method == "GET" and path.rsplit("/", 1)[1] in state.issued
            reply = {
                "id": int(path.rsplit("/", 1)[1]),
                "active": state.active,
                "revoked": state.revoked,
            }
        connection.body = json.dumps(reply).encode()

    def response(connection):
        return SimpleNamespace(
            status=connection.status, read=lambda n: connection.body[:n]
        )

    monkeypatch.setattr("http.client.HTTPSConnection.request", send)
    monkeypatch.setattr("http.client.HTTPSConnection.getresponse", response)

    def post(action, **fields):
        result = client.post(
            ENDPOINT,
            {"org": str(org.pk), "action": action, **fields},
            content_type="application/json",
        )
        for hidden in [management, bootstrap, state.management, *state.issued.values()]:
            assert hidden not in result.content.decode()
        return result

    def save():
        response = post("save_credential", name=" GitLab ", token=management)
        assert response.status_code == 200, response.content
        return response.json()["credentials"][0]["id"]

    def create(kind="project", **fields):
        options = {
            "key": "GITLAB_TOKEN",
            "environment": str(env.pk),
            "tokenKind": kind,
            "ttlDays": 30,
            "renewBeforeDays": 7,
            "automatic": True,
        }
        if kind == "self_pat":
            options["selfToken"] = bootstrap
        else:
            if "credential" not in fields:
                options["credential"] = save()
            options.update(
                targetId={"project": "17", "group": "23", "user_pat": "42"}[kind],
                tokenName="",
                scopes=["read_api"],
                accessLevel=None if kind == "user_pat" else 30,
                graceSeconds=3600,
            )
        return post("create", **{**options, **fields})

    return SimpleNamespace(**locals())


def _value(secret):
    public, private = get_environment_keys(secret.environment_id)
    return decrypt_asymmetric(secret.value, private, public)


def test_credentials_are_reusable_by_sync_and_updated_in_place(setup):
    ctx = setup
    credential_id = ctx.save()
    credential = ProviderCredentials.integrations.get()
    overview = ctx.post("list")
    assert overview.json() == {
        "publicOrigin": PUBLIC,
        "environments": [
            {"id": str(ctx.env.pk), "app": "Assistant", "environment": "Private"}
        ],
        "credentials": [{"id": credential_id, "name": "GitLab", "host": PUBLIC}],
        "connections": [],
    }
    assert "no-store" in overview.headers["Cache-Control"]
    assert credential.provider == "gitlab"
    assert set(credential.credentials) == {"gitlab_host", "gitlab_token"}
    for hidden in (ctx.management, PUBLIC):
        assert hidden not in str(credential.credentials)
    assert get_credentials(credential_id) == {
        "gitlab_host": PUBLIC,
        "gitlab_token": ctx.management,
    }
    assert get_gitlab_credentials(credential_id) == (PUBLIC, ctx.management)
    ctx.state.management = secrets.token_urlsafe()
    response = ctx.post(
        "save_credential",
        credentialId=credential_id,
        name="Updated",
        token=ctx.state.management,
    )
    assert response.status_code == 200 and ProviderCredentials.objects.count() == 1
    assert get_gitlab_credentials(credential_id) == (PUBLIC, ctx.state.management)
    assert response.json()["credentials"][0]["name"] == "Updated"


def test_credential_name_limit(setup):
    name = "x" * 64
    saved = setup.post("save_credential", name=name, token=setup.management)
    assert saved.status_code == 200 and saved.json()["credentials"][0]["name"] == name
    refused = setup.post("save_credential", name=name + "x", token=setup.management)
    assert refused.status_code == 400 and refused.json() == {"code": "invalid"}
    assert len(setup.state.calls) == 1


def test_ci_validation_uses_the_saved_credential_and_configured_route(
    setup, monkeypatch
):
    credential = setup.save()
    monkeypatch.setenv("GITLAB_ROTATION_CA", "/certs/example.pem")
    with patch("api.utils.safe_requests.request") as send:
        send.return_value.status_code = 200
        assert validate_auth(credential)
    send.assert_called_once_with(
        "GET",
        ORIGIN + "/api/v4/user",
        headers={"Private-Token": setup.management},
        verify="/certs/example.pem",
        allow_redirects=False,
        timeout=30,
    )


@pytest.mark.parametrize(
    "kind,level,name", [("project", "40", "team/app"), ("group", "50", "team")]
)
def test_targets_are_filtered_by_membership_and_access_level(setup, kind, level, name):
    ctx = setup
    credential = ctx.save()
    for admin in (False, True):
        ctx.state.admin = admin
        result = ctx.post("targets", credential=credential, tokenKind=kind)
        assert result.json() == {
            "targets": [{"id": "17" if kind == "project" else "23", "name": name}]
        }
        assert ctx.state.calls[-1][2] == {
            "min_access_level": [level],
            "per_page": ["100"],
            "page": ["1"],
            **({} if admin else {"membership": ["true"]}),
        }


def test_user_pat_requires_a_gitlab_admin(setup):
    ctx = setup
    credential = ctx.save()
    response = ctx.post("targets", credential=credential, tokenKind="user_pat")
    assert response.status_code == 403 and response.json()["code"] == "admin_required"
    assert ctx.create("user_pat", credential=credential).status_code == 403
    assert not any(path == "/api/v4/users" for _, path, _, _ in ctx.state.calls)
    ctx.state.admin = True
    assert ctx.post("targets", credential=credential, tokenKind="user_pat").json() == {
        "targets": [{"id": "42", "name": "tester"}]
    }
    assert ctx.state.calls[-1][2] == {
        "active": ["true"],
        "without_project_bots": ["true"],
        "per_page": ["100"],
        "page": ["1"],
    }


@pytest.mark.parametrize(
    "kind,path,target",
    [
        ("project", PROJECT, "team/app"),
        ("group", GROUP, "team"),
        ("user_pat", USER, "tester"),
    ],
)
def test_managed_create_rotate_retire_check_revoke(setup, kind, path, target):
    ctx = setup
    ctx.state.admin = kind == "user_pat"
    response = ctx.create(kind)
    assert response.status_code == 200, response.content
    link = GitLabRotation.objects.get()
    summary = response.json()["connections"][0]
    assert set(summary) == {
        "id",
        "environment",
        "credentialId",
        "credentialName",
        "key",
        "tokenKind",
        "targetId",
        "targetName",
        "tokenName",
        "scopes",
        "accessLevel",
        "ttlDays",
        "renewBeforeDays",
        "graceSeconds",
        "currentTokenId",
        "waiting",
        "automatic",
        "revoking",
        "expiresAt",
        "retireAfter",
        "lastIssuedAt",
        "checkedAt",
        "error",
    }
    assert summary["targetName"] == target and summary["tokenKind"] == kind
    assert summary["accessLevel"] == (None if kind == "user_pat" else 30)
    assert (
        summary["credentialName"] == "GitLab"
        and summary["credentialId"] == link.authentication_id
    )
    assert summary["tokenName"] == "phase-gitlab_token"
    assert summary["scopes"] == ["read_api"] and summary["currentTokenId"] == "100"
    expected = {
        "name": "phase-gitlab_token",
        "scopes": ["read_api"],
        "expires_at": link.expires_at.date().isoformat(),
    }
    if kind != "user_pat":
        expected["access_level"] = 30
    assert ctx.state.calls[-1] == ("POST", path, {}, expected)
    assert link.expires_at.date() == (timezone.now() + timedelta(days=30)).date()
    assert not link.sealed_self_token and not link.rotating
    assert _value(link.secret) == ctx.state.issued["100"]
    assert ctx.state.issued["100"] not in link.secret.value
    assert link.published_digest not in response.content.decode()
    assert ctx.post("rotate", id=link.pk).status_code == 200
    link.refresh_from_db()
    assert link.previous_token_id == "100" and link.current_token_id == "101"
    assert link.retire_after == link.last_issued_at + timedelta(hours=1)
    assert link.next_check == link.retire_after
    assert link.secret.version == 2 and _value(link.secret) == ctx.state.issued["101"]
    assert ctx.post("check", id=link.pk).json()["connections"][0]["waiting"]
    assert ctx.post("rotate", id=link.pk).json() == {"code": "waiting"}
    assert not ctx.state.deleted and len(ctx.state.issued) == 2
    GitLabRotation.objects.update(retire_after=timezone.now() - timedelta(minutes=1))
    assert not ctx.post("check", id=link.pk).json()["connections"][0]["waiting"]
    status_path = "/api/v4/personal_access_tokens" if kind == "user_pat" else path
    assert ctx.state.deleted == [status_path + "/100"]
    assert ctx.state.calls[-1][1] == status_path + "/101"
    assert ctx.post("revoke", id=link.pk).status_code == 200
    assert ctx.state.deleted == [status_path + "/100", status_path + "/101"]
    assert (
        not GitLabRotation.objects.exists()
        and not Secret.objects.filter(deleted_at=None).exists()
    )
    assert list(
        SecretEvent.objects.order_by("timestamp").values_list("event_type", flat=True)
    ) == ["C", "U", "D"]


def test_self_pat_rotates_the_bootstrap_immediately_and_each_successor_in_place(setup):
    ctx = setup
    response = ctx.create("self_pat")
    assert response.status_code == 200, response.content
    summary = response.json()["connections"][0]
    assert summary["credentialId"] is None and summary["credentialName"] == ""
    assert summary["accessLevel"] is None and summary["graceSeconds"] == 0
    assert [(method, path) for method, path, _, _ in ctx.state.calls] == [
        ("GET", SELF),
        ("POST", SELF + "/rotate"),
    ]
    assert not ProviderCredentials.objects.exists()
    link = GitLabRotation.objects.get()
    assert not link.authentication and not link.grace_seconds
    assert (
        link.target_id == "42"
        and link.target_name == "self"
        and link.token_name == "Personal"
    )
    assert link.scopes == ["api", "self_rotate"] and link.current_token_id == "100"
    assert ctx.bootstrap not in str(vars(link))
    first = ctx.state.issued["100"]
    assert first != ctx.bootstrap and first == _value(link.secret) == jobs._open(
        link.sealed_self_token
    )
    assert (
        first not in link.sealed_self_token
        and link.sealed_self_token not in response.content.decode()
    )
    assert ctx.post("rotate", id=link.pk).status_code == 200
    link.refresh_from_db()
    assert (
        link.current_token_id == "101"
        and not link.previous_token_id
        and not link.retire_after
    )
    assert (
        _value(link.secret)
        == jobs._open(link.sealed_self_token)
        == ctx.state.issued["101"]
    )
    assert ctx.post("check", id=link.pk).status_code == 200
    assert ctx.state.calls[-1][1] == SELF
    assert ctx.post("revoke", id=link.pk).status_code == 200
    assert ctx.state.deleted == [SELF] and not GitLabRotation.objects.exists()


@pytest.mark.parametrize("active,revoked", [(False, False), (True, True)])
def test_inactive_or_revoked_bootstrap_is_never_rotated(setup, active, revoked):
    ctx = setup
    ctx.state.active, ctx.state.revoked = active, revoked
    assert ctx.create("self_pat").json() == {"code": "denied"}
    assert not ctx.state.issued and not GitLabRotation.objects.exists()


def test_zero_grace_publishes_before_retiring_and_retries_a_failed_delete(setup):
    ctx = setup
    assert ctx.create(graceSeconds=0).status_code == 200
    link = GitLabRotation.objects.get()
    assert ctx.post("rotate", id=link.pk).status_code == 200
    assert ctx.state.deleted == [PROJECT + "/100"]
    link.refresh_from_db()
    assert not link.previous_token_id and link.retire_after is None
    ctx.state.fail["DELETE", PROJECT + "/101"] = 503
    assert ctx.post("rotate", id=link.pk).status_code == 503
    link.refresh_from_db()
    assert link.previous_token_id == "101" and link.current_token_id == "102"
    assert (
        link.error == "unavailable" and link.next_check == link.checked_at + jobs.RETRY
    )
    assert _value(link.secret) == ctx.state.issued["102"]
    ctx.state.fail.clear()
    assert ctx.post("check", id=link.pk).status_code == 200
    assert ctx.state.deleted[-1] == PROJECT + "/101" and len(ctx.state.issued) == 3


def test_revocation_tolerates_404_and_never_removes_manual_edits(setup):
    ctx = setup
    assert ctx.create().status_code == 200
    link = GitLabRotation.objects.get()
    assert ctx.post("rotate", id=link.pk).status_code == 200
    value = encrypt_asymmetric("user-owned", get_environment_keys(ctx.env.pk)[0])
    Secret.objects.filter(pk=link.secret_id).update(value=value)
    ctx.state.fail["DELETE", PROJECT + "/101"] = 404
    assert ctx.post("revoke", id=link.pk).status_code == 200
    assert [path for method, path, _, _ in ctx.state.calls if method == "DELETE"] == [
        PROJECT + "/101",
        PROJECT + "/100",
    ]
    assert not GitLabRotation.objects.exists()
    assert _value(Secret.objects.get(deleted_at=None)) == "user-owned"
    assert ctx.create(credential=link.authentication_id).json() == {"code": "occupied"}
    assert len(ctx.state.issued) == 2


def test_manual_edits_block_issue_before_contacting_gitlab(setup):
    ctx = setup
    assert ctx.create("self_pat").status_code == 200
    link = GitLabRotation.objects.get()
    value = encrypt_asymmetric("user-owned", get_environment_keys(ctx.env.pk)[0])
    Secret.objects.filter(pk=link.secret_id).update(value=value)
    assert ctx.post("rotate", id=link.pk).json() == {"code": "edited"}
    assert len(ctx.state.issued) == 1 and _value(Secret.objects.get()) == "user-owned"


@pytest.mark.parametrize("kind", ["project", "self_pat"])
def test_failed_publication_is_retried_without_a_second_issue(setup, kind):
    ctx = setup
    with patch.object(
        jobs, "log_secret_event", side_effect=RuntimeError(ctx.management)
    ):
        assert ctx.create(kind).json() == {"code": "storage"}
    link = GitLabRotation.objects.get()
    assert link.rotating and link.error == "storage" and len(ctx.state.issued) == 1
    assert (
        link.next_check == link.checked_at + jobs.RETRY and not Secret.objects.exists()
    )
    assert ctx.bootstrap not in link.sealed_self_token
    GitLabRotation.objects.update(next_check=timezone.now() - timedelta(minutes=1))
    jobs.sweep_gitlab_rotations()
    link.refresh_from_db()
    assert not link.rotating and not link.error and len(ctx.state.issued) == 1
    assert bool(link.sealed_self_token) == (kind == "self_pat")
    assert _value(link.secret) == ctx.state.issued["100"]


@pytest.mark.parametrize(
    "kind,path", [("project", PROJECT), ("self_pat", SELF + "/rotate")]
)
def test_refused_initial_mint_releases_reservation(setup, kind, path):
    ctx = setup
    ctx.state.fail["POST", path] = 403
    assert ctx.create(kind).json() == {"code": "denied"}
    assert not GitLabRotation.objects.exists() and not Secret.objects.exists()


def test_scheduled_retirement_renewal_and_permissions(setup):
    ctx = setup
    assert ctx.create().status_code == 200
    link = GitLabRotation.objects.get()
    past = timezone.now() - timedelta(minutes=5)
    soon = timezone.now() + timedelta(days=2)
    GitLabRotation.objects.update(expires_at=soon, next_check=past)
    jobs.sweep_gitlab_rotations()
    assert len(ctx.state.issued) == 2
    GitLabRotation.objects.update(expires_at=soon, next_check=past, retire_after=past)
    jobs.sweep_gitlab_rotations()
    link.refresh_from_db()
    assert ctx.state.deleted == [PROJECT + "/100"] and link.previous_token_id == "101"
    assert len(ctx.state.issued) == 3
    assert ctx.post("schedule", id=link.pk, automatic=False).status_code == 200
    GitLabRotation.objects.update(expires_at=soon, next_check=past, retire_after=past)
    jobs.sweep_gitlab_rotations()
    link.refresh_from_db()
    assert not link.previous_token_id and len(ctx.state.issued) == 3
    assert ctx.state.deleted[-1] == PROJECT + "/101"
    EnvironmentKey.objects.update(deleted_at=timezone.now())
    GitLabRotation.objects.update(automatic=True, expires_at=soon, next_check=past)
    jobs.sweep_gitlab_rotations()
    assert len(ctx.state.issued) == 3 and not ctx.post("list").json()["connections"]
    assert GitLabRotation.objects.get().error == "access"


def test_forget_requires_denial_and_revoke_intent_survives_an_outage(
    setup, monkeypatch
):
    ctx = setup
    assert ctx.create().status_code == 200
    link = GitLabRotation.objects.get()
    assert ctx.post("forget", id=link.pk).status_code == 409
    ctx.state.fail["DELETE", PROJECT + "/100"] = 503
    assert ctx.post("revoke", id=link.pk).status_code == 503
    assert GitLabRotation.objects.get().revoking
    assert ctx.post("rotate", id=link.pk).json() == {"code": "waiting"}
    assert ctx.post("forget", id=link.pk).status_code == 409
    monkeypatch.setenv("GITLAB_ROTATION_ORIGIN", "https://different.example.test")
    assert ctx.post("check", id=link.pk).json() == {"code": "configuration"}
    monkeypatch.setenv("GITLAB_ROTATION_ORIGIN", ORIGIN)
    ctx.state.fail["DELETE", PROJECT + "/100"] = 401
    assert ctx.post("check", id=link.pk).json() == {"code": "denied"}
    assert ctx.post("forget", id=link.pk).status_code == 200
    assert (
        not GitLabRotation.objects.exists()
        and not Secret.objects.filter(deleted_at=None).exists()
    )


def test_session_csrf_reauthentication_and_request_limits(setup, settings):
    ctx = setup
    payload = {"action": "list", "org": str(ctx.org.pk)}
    assert (
        Client().post(ENDPOINT, payload, content_type="application/json").status_code
        == 403
    )
    csrf = Client(enforce_csrf_checks=True)
    csrf.force_login(ctx.user)
    assert (
        csrf.post(ENDPOINT, payload, content_type="application/json").status_code == 403
    )
    assert (
        ctx.client.post(
            ENDPOINT,
            payload,
            content_type="application/json",
            HTTP_AUTHORIZATION="Bearer synthetic",
        ).status_code
        == 403
    )
    assert ctx.client.get(ENDPOINT).status_code == 405
    assert ctx.client.post(ENDPOINT, payload).status_code == 400
    for body in ("{", "[]", " " * 8193, json.dumps({**payload, "extra": "x"})):
        assert (
            ctx.client.post(ENDPOINT, body, content_type="application/json").status_code
            == 400
        )
    session = ctx.client.session
    session["auth_time"] = 0
    session.save()
    assert ctx.post("list").status_code == 200
    for action in (
        "targets",
        "save_credential",
        "create",
        "rotate",
        "schedule",
        "check",
        "revoke",
        "forget",
    ):
        result = ctx.post(action)
        assert result.status_code == 401 and result.json() == REAUTH_ERROR
    assert not ctx.state.calls
    settings.APP_HOST = "cloud"
    assert ctx.post("list").status_code == 404


def test_environment_organisation_and_role_are_checked_before_gitlab(setup):
    ctx = setup
    assert ctx.create("self_pat", org=str(uuid4())).status_code == 403
    App.objects.update(sse_enabled=False)
    assert ctx.create("self_pat").status_code == 403
    assert not ctx.post("list").json()["environments"]
    App.objects.update(sse_enabled=True)
    Organisation.objects.update(require_sso=True)
    assert ctx.post("list").status_code == 403
    Organisation.objects.update(require_sso=False)
    with patch("api.views.carbon.IsIPAllowed.has_permission", return_value=False):
        assert ctx.create("self_pat").status_code == 403
    OrganisationMember.objects.update(role=None)
    assert ctx.post("list").status_code == 403
    assert not ctx.state.calls


def test_another_administrator_cannot_manage_a_rotation(setup):
    ctx = setup
    assert ctx.create("self_pat").status_code == 200
    link = GitLabRotation.objects.get()
    colleague = CustomUser.objects.create(username="other", email="other@example.test")
    member = OrganisationMember.objects.create(
        organisation=ctx.org, user=colleague, role=ctx.role
    )
    member.apps.add(ctx.app)
    EnvironmentKey.objects.create(environment=ctx.env, user=member)
    ctx.client.force_login(colleague)
    session = ctx.client.session
    session["auth_time"] = int(time.time())
    session.save()
    assert ctx.post("list").json()["connections"] == []
    for action in ("rotate", "check", "revoke", "forget"):
        assert ctx.post(action, id=link.pk).status_code == 403
    assert ctx.post("schedule", id=link.pk, automatic=False).status_code == 403
    link.refresh_from_db()
    assert not link.error and link.automatic and len(ctx.state.calls) == 2


@pytest.mark.parametrize("change", ["organisation", "purpose", "provider", "deleted"])
def test_foreign_deleted_or_non_integration_credentials_are_inaccessible(setup, change):
    ctx = setup
    credential = ctx.save()
    edits = {
        "organisation": {"organisation": Organisation.objects.create(name="Other")},
        "purpose": {"purpose": "connection"},
        "provider": {"provider": "github"},
        "deleted": {"deleted_at": timezone.now()},
    }
    ProviderCredentials.objects.update(**edits[change])
    assert not ctx.post("list").json()["credentials"]
    assert (
        ctx.post("targets", credential=credential, tokenKind="group").status_code == 403
    )
    assert (
        ctx.post(
            "save_credential",
            name="Updated",
            credentialId=credential,
            token=ctx.management,
        ).status_code
        == 403
    )
    assert len(ctx.state.calls) == 1


def test_foreign_instance_credentials_are_never_forwarded_or_retargeted(setup):
    ctx = setup
    credential = ctx.save()
    auth = ProviderCredentials.integrations.get()
    auth.credentials["gitlab_host"] = jobs._seal("https://other.example.test")
    auth.save()
    assert ctx.post("targets", credential=credential, tokenKind="project").json() == {
        "code": "configuration"
    }
    assert (
        ctx.post(
            "save_credential",
            name="Updated",
            credentialId=credential,
            token=ctx.management,
        ).status_code
        == 409
    )
    auth.credentials["gitlab_host"] = "malformed"
    auth.save()
    assert ctx.post("list").json()["credentials"][0]["host"] == ""
    assert len(ctx.state.calls) == 1


def test_strict_create_and_action_payloads(setup):
    ctx = setup
    credential = ctx.save()
    for invalid in [
        {"key": "INVALID/PATH"},
        {"key": "a"},
        {"key": "X" * 65},
        {"tokenKind": "other"},
        {"ttlDays": True},
        {"ttlDays": 0},
        {"ttlDays": 366},
        {"renewBeforeDays": 0},
        {"renewBeforeDays": 30},
        {"ttlDays": 365, "renewBeforeDays": 91},
        {"graceSeconds": -1},
        {"graceSeconds": 604801},
        {"automatic": 1},
        {"accessLevel": 25},
        {"accessLevel": True},
        {"targetId": "1/../2"},
        {"scopes": []},
        {"scopes": ["unknown"]},
        {"scopes": [{}]},
        {"scopes": "api"},
        {"tokenName": "x" * 129},
        {"selfToken": ctx.bootstrap},
        {"host": PUBLIC},
    ]:
        assert ctx.create(credential=credential, **invalid).status_code == 400
    assert ctx.create("self_pat", selfToken="with space").status_code == 400
    assert ctx.create("self_pat", credential=credential).status_code == 400
    assert ctx.post("schedule", id="1", automatic="no").status_code == 400
    assert ctx.post("check", id="1", token=ctx.management).status_code == 400
    assert (
        ctx.post("save_credential", name=" ", token=ctx.management).status_code == 400
    )
    assert (
        ctx.post(
            "save_credential", name=ctx.management, token=ctx.management
        ).status_code
        == 400
    )
    assert len(ctx.state.calls) == 1
    assert ctx.create(credential=credential, targetId="99").status_code == 403
    assert not ctx.state.issued


def test_check_maps_inactive_tokens_and_denial_without_leaking_provider_errors(
    setup, caplog
):
    ctx = setup
    assert ctx.create().status_code == 200
    link = GitLabRotation.objects.get()
    ctx.state.active = False
    assert ctx.post("check", id=link.pk).json()["connections"][0]["error"] == "expired"
    ctx.state.active = True
    assert not ctx.post("check", id=link.pk).json()["connections"][0]["error"]
    ctx.state.fail["GET", PROJECT + "/100"] = 403
    GitLabRotation.objects.update(next_check=timezone.now() - timedelta(minutes=1))
    jobs.sweep_gitlab_rotations()
    link.refresh_from_db()
    assert link.error == "denied" and link.next_check == link.checked_at + jobs.POLL
    for hidden in (ctx.management, ctx.bootstrap, ctx.state.issued["100"]):
        assert hidden not in caplog.text


def test_scheduler_is_opt_in_and_never_queues_credentials(monkeypatch, settings):
    monkeypatch.delenv("GITLAB_ROTATION_ORIGIN")
    with patch.object(jobs, "ensure_recurring_job") as schedule:
        jobs.init_gitlab_rotations()
        jobs.sweep_gitlab_rotations()
        monkeypatch.setenv("GITLAB_ROTATION_ORIGIN", ORIGIN)
        settings.APP_HOST = "cloud"
        jobs.init_gitlab_rotations()
        jobs.sweep_gitlab_rotations()
        schedule.assert_not_called()
        settings.APP_HOST = "self"
        jobs.init_gitlab_rotations()
        schedule.assert_called_once_with(
            "gitlab-token-rotations",
            jobs.sweep_gitlab_rotations,
            300,
            queue_name="maintenance",
        )


@pytest.mark.parametrize(
    "payload",
    [
        [],
        {"id": "other", "is_admin": True},
        {"id": 1, "is_admin": "false"},
        {"id": -1},
    ],
)
def test_invalid_user_replies_are_rejected(payload):
    with patch("http.client.HTTPSConnection") as connection:
        reply = connection.return_value.getresponse.return_value
        reply.status = 200
        reply.read.return_value = json.dumps(payload).encode()
        with pytest.raises(api.GitLabError, match="invalid_reply"):
            api.get_current_user(ORIGIN, secrets.token_urlsafe())


def test_oversized_user_reply_is_rejected_even_when_json_is_valid():
    with patch("http.client.HTTPSConnection") as connection:
        reply = connection.return_value.getresponse.return_value
        reply.status = 200
        reply.read.return_value = b'{"id":1}'.ljust(api._MAX_RESPONSE + 1)
        with pytest.raises(api.GitLabError, match="invalid_reply"):
            api.get_current_user(ORIGIN, secrets.token_urlsafe())


@pytest.mark.parametrize(
    "changes",
    [
        {"id": "../invalid"},
        {"expires_at": "2030-02-30"},
        {"active": "true"},
        {"token": None},
        {"token": "unsafe\nheader"},
    ],
)
def test_incomplete_issue_replies_do_not_replace_an_existing_secret(setup, changes):
    ctx = setup
    assert ctx.create().status_code == 200
    link = GitLabRotation.objects.get()
    reply = {
        "id": 101,
        "token": secrets.token_urlsafe(),
        "active": True,
        "expires_at": "2030-01-01",
        "raw": ctx.management,
        **changes,
    }
    with patch(
        "http.client.HTTPSConnection.getresponse",
        return_value=SimpleNamespace(
            status=201, read=lambda _: json.dumps(reply).encode()
        ),
    ):
        result = ctx.post("rotate", id=link.pk)
    assert result.status_code == 502 and result.json() == {"code": "invalid_reply"}
    link.refresh_from_db()
    assert link.current_token_id == "100" and link.secret.version == 1
    assert _value(link.secret) == ctx.state.issued["100"]


def test_a_lost_self_rotation_reply_never_replays_a_revoked_pat(setup):
    ctx = setup
    assert ctx.create("self_pat").status_code == 200
    link = GitLabRotation.objects.get()
    with patch("http.client.HTTPSConnection.getresponse", side_effect=TimeoutError):
        assert ctx.post("rotate", id=link.pk).json() == {"code": "unavailable"}
    assert len(ctx.state.issued) == 2
    ctx.state.fail["GET", SELF] = 401
    assert ctx.post("rotate", id=link.pk).json() == {"code": "denied"}
    assert ctx.state.calls[-1][:2] == ("GET", SELF)
    assert len(ctx.state.issued) == 2


def test_upstream_conflict_recorded_and_deleted_secrets_never_recreated(setup):
    ctx = setup
    assert ctx.create().status_code == 200
    link = GitLabRotation.objects.get()
    ctx.state.fail["POST", PROJECT] = 409
    assert ctx.post("rotate", id=link.pk).status_code == 409
    link.refresh_from_db()
    assert link.error == "conflict" and link.next_check == link.checked_at + jobs.POLL
    ctx.state.fail.clear()
    Secret.objects.filter(pk=link.secret_id).delete()
    assert ctx.post("rotate", id=link.pk).json() == {"code": "edited"}
    assert len(ctx.state.issued) == 1 and not Secret.objects.exists()


def test_sweep_limits_work_to_the_oldest_fifty_due_rows(setup):
    now = timezone.now()
    GitLabRotation.objects.bulk_create(
        [
            GitLabRotation(
                owner=setup.member,
                environment=setup.env,
                key=f"TOKEN_{n}",
                token_kind="project",
                origin=ORIGIN,
                next_check=now - timedelta(minutes=n),
            )
            for n in range(-1, 54)
        ]
    )
    expected = list(
        GitLabRotation.objects.order_by("next_check").values_list("pk", flat=True)[:50]
    )
    with patch.object(jobs, "run_rotation") as run:
        jobs.sweep_gitlab_rotations()
    assert [call.args[0] for call in run.call_args_list] == expected
