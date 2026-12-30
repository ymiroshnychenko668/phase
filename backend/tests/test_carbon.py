"""Exercise the ordinary Phase secret store with synthetic Carbon credentials."""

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
    CarbonRotation,
    CustomUser,
    Environment,
    EnvironmentKey,
    Organisation,
    OrganisationMember,
    Role,
    Secret,
    SecretEvent,
    ServerEnvironmentKey,
)
from api.tasks.carbon import sweep_carbon_rotations
from api.utils.carbon import RotationError, carbon_call, carbon_origin
from api.utils.crypto import decrypt_asymmetric, encrypt_asymmetric, get_server_keypair
from api.utils.secrets import get_environment_keys
from django.test import Client
from django.utils import timezone

ORIGIN = "https://erp.example.test"
ENDPOINT = "/auth/carbon/"


@pytest.fixture
def setup(db, monkeypatch, client):
    monkeypatch.setenv("CARBON_ROTATION_ORIGIN", ORIGIN)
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
    grant = "cvrot_" + secrets.token_urlsafe(32)
    grant_id = "pgr-" + str(uuid4())
    expires = timezone.now() + timedelta(days=90)
    state = {
        "grantId": grant_id,
        "grantExpiresAt": expires.isoformat(),
        "current": None,
        "previous": None,
    }
    issued = {}

    def send(connection, method, path, payload, headers):
        assert method == "POST" and path == "/api/v1/phase-rotation"
        assert headers["Authorization"] == "Bearer " + grant
        call = json.loads(payload)
        reply = state.copy()
        if call["action"] == "issue":
            nonce = call["nonce"]
            if nonce not in issued:
                assert (state["current"] or {}).get("id") == call["expected"]
                state["previous"] = state["current"]
                state["current"] = {
                    "id": grant_id + "-" + str(uuid4()),
                    "used": False,
                    "active": True,
                    "expiresAt": (timezone.now() + timedelta(days=30)).isoformat(),
                }
                issued[nonce] = "cvpat_" + secrets.token_urlsafe(32)
            reply = {**state, "token": issued[nonce]}
        elif call["action"] == "retire":
            assert (
                state["current"]["used"] and state["current"]["id"] == call["current"]
            )
            assert state["previous"]["id"] == call["previous"]
            state["previous"] = None
            reply = state
        elif call["action"] == "revoke":
            reply = {"revoked": True}
        connection.reply = json.dumps(reply).encode()

    def response(connection):
        return SimpleNamespace(status=200, read=lambda size: connection.reply[:size])

    monkeypatch.setattr("http.client.HTTPSConnection.request", send)
    monkeypatch.setattr("http.client.HTTPSConnection.getresponse", response)

    def post(action, **fields):
        if action == "connect":
            fields = {
                "key": "CARBON_PAT",
                "grant": grant,
                "environment": str(env.pk),
                "automatic": True,
                **fields,
            }
        return client.post(
            ENDPOINT,
            {"action": action, "org": str(org.pk), **fields},
            content_type="application/json",
        )

    return SimpleNamespace(**locals())


def _value(secret):
    public, private = get_environment_keys(secret.environment_id)
    return decrypt_asymmetric(secret.value, private, public)


def test_issue_rotate_retire_and_revoke(setup):
    ctx = setup
    response = ctx.post("list")
    assert response.status_code == 200
    assert response.json()["environments"] == [
        {"id": str(ctx.env.pk), "app": "Assistant", "environment": "Private"}
    ]
    response = ctx.post("connect")
    assert response.status_code == 200, response.content
    link = CarbonRotation.objects.get()
    first = next(iter(ctx.issued.values()))
    assert _value(link.secret) == first
    assert ctx.grant not in link.sealed_grant
    assert not link.sealed_nonce
    assert first not in link.secret.value
    assert "no-store" in response.headers["Cache-Control"]
    for value in [first, ctx.grant, link.sealed_grant, link.grant_digest]:
        assert value not in response.content.decode()
    assert ctx.post("rotate", id=link.pk).status_code == 200
    link.refresh_from_db()
    assert link.previous_id and link.secret.version == 2
    assert _value(link.secret) != first
    assert ctx.post("check", id=link.pk).json()["connections"][0]["waiting"]
    assert ctx.post("rotate", id=link.pk).status_code == 409
    ctx.state["current"]["used"] = True
    assert not ctx.post("check", id=link.pk).json()["connections"][0]["waiting"]
    assert ctx.post("revoke", id=link.pk).status_code == 200
    assert not CarbonRotation.objects.exists()
    assert not Secret.objects.filter(deleted_at=None).exists()
    assert list(
        SecretEvent.objects.order_by("timestamp").values_list("event_type", flat=True)
    ) == ["C", "U", "D"]


def test_lost_reply_reuses_encrypted_nonce_and_keeps_old_value(setup):
    ctx = setup
    assert ctx.post("connect").status_code == 200
    link = CarbonRotation.objects.get()
    old = _value(link.secret)
    with patch("http.client.HTTPSConnection.getresponse", side_effect=TimeoutError):
        assert ctx.post("rotate", id=link.pk).status_code == 503
    link.refresh_from_db()
    assert _value(link.secret) == old
    assert link.sealed_nonce and all(n not in link.sealed_nonce for n in ctx.issued)
    assert ctx.post("check", id=link.pk).status_code == 200
    link.refresh_from_db()
    assert _value(link.secret) != old and len(ctx.issued) == 2
    assert not link.sealed_nonce


def test_manual_edits_are_never_overwritten_or_deleted(setup):
    ctx = setup
    assert ctx.post("connect").status_code == 200
    link = CarbonRotation.objects.get()
    value = encrypt_asymmetric("user-owned", get_environment_keys(ctx.env.pk)[0])
    Secret.objects.filter(pk=link.secret_id).update(value=value)
    assert ctx.post("rotate", id=link.pk).json()["code"] == "edited"
    assert len(ctx.issued) == 1
    assert ctx.post("revoke", id=link.pk).status_code == 200
    assert _value(Secret.objects.get(deleted_at=None)) == "user-owned"
    ctx.state.update(current=None, previous=None)
    assert ctx.post("connect").json()["code"] == "occupied"


def test_scheduled_renewal_rechecks_permissions_and_never_extends_consent(setup):
    ctx = setup
    assert ctx.post("connect").status_code == 200
    link = CarbonRotation.objects.get()
    past = timezone.now() - timedelta(minutes=1)
    soon = timezone.now() + timedelta(days=2)
    CarbonRotation.objects.update(
        expires_at=soon, grant_expires_at=soon, next_check=past
    )
    sweep_carbon_rotations()
    assert len(ctx.issued) == 1
    CarbonRotation.objects.update(expires_at=soon, next_check=past)
    sweep_carbon_rotations()
    assert len(ctx.issued) == 2
    ctx.state["current"]["used"] = True
    CarbonRotation.objects.update(next_check=past)
    sweep_carbon_rotations()
    link.refresh_from_db()
    assert not link.previous_id
    assert ctx.post("schedule", id=link.pk, automatic=False).status_code == 200
    CarbonRotation.objects.update(expires_at=soon, next_check=past)
    sweep_carbon_rotations()
    assert len(ctx.issued) == 2
    EnvironmentKey.objects.update(deleted_at=timezone.now())
    CarbonRotation.objects.update(automatic=True, expires_at=soon, next_check=past)
    sweep_carbon_rotations()
    assert len(ctx.issued) == 2
    assert not ctx.post("list").json()["connections"]


def test_session_scope_and_sse_are_mandatory(setup):
    ctx = setup
    assert (
        Client().post(ENDPOINT, {}, content_type="application/json").status_code == 403
    )
    csrf = Client(enforce_csrf_checks=True)
    csrf.force_login(ctx.user)
    assert csrf.post(ENDPOINT, {}, content_type="application/json").status_code == 403
    assert ctx.post("connect", org=str(uuid4())).status_code == 403
    assert (
        ctx.post("connect", grant="cvpat_" + secrets.token_urlsafe(32)).status_code
        == 400
    )
    assert ctx.post("connect", key="X/Y").status_code == 400
    App.objects.update(sse_enabled=False)
    assert ctx.post("connect").status_code == 403
    assert not ctx.post("list").json()["environments"]
    App.objects.update(sse_enabled=True)
    session = ctx.client.session
    session["auth_time"] = 0
    session.save()
    assert ctx.post("connect").json()["code"] == "reauth_required"
    Organisation.objects.update(require_sso=True)
    assert ctx.post("list").status_code == 403
    Organisation.objects.update(require_sso=False)
    OrganisationMember.objects.update(role=None)
    assert ctx.post("list").status_code == 403
    assert not ctx.issued


def test_pinned_destination_no_redirects_or_provider_errors(setup, monkeypatch):
    ctx = setup
    assert ctx.post("connect").status_code == 200
    link = CarbonRotation.objects.get()
    with patch(
        "http.client.HTTPSConnection.getresponse",
        return_value=SimpleNamespace(status=307),
    ):
        assert ctx.post("revoke", id=link.pk).status_code == 503
    assert CarbonRotation.objects.get().revoking
    assert Secret.objects.filter(deleted_at=None).exists()
    monkeypatch.setenv("CARBON_ROTATION_ORIGIN", "https://other.example.test")
    assert ctx.post("check", id=link.pk).json()["code"] == "configuration"
    assert ctx.post("forget", id=link.pk).status_code == 409
    monkeypatch.setenv("CARBON_ROTATION_ORIGIN", ORIGIN)
    with patch(
        "http.client.HTTPSConnection.getresponse",
        return_value=SimpleNamespace(status=401),
    ):
        assert ctx.post("check", id=link.pk).json()["code"] == "denied"
    assert ctx.post("forget", id=link.pk).status_code == 200
    assert not CarbonRotation.objects.exists()


@pytest.mark.parametrize(
    "origin",
    [
        "",
        "http://erp.test",
        "https://erp.test/x",
        "https://u@erp.test",
        "https://erp.test:65536",
        "https://erp.test?target=other",
    ],
)
def test_bad_origin_fails_closed(monkeypatch, origin):
    monkeypatch.setenv("CARBON_ROTATION_ORIGIN", origin)
    assert not carbon_origin()
    with pytest.raises(RotationError, match="configuration"):
        carbon_call(ORIGIN, "cvrot_" + secrets.token_urlsafe(32), "status")


def test_failed_local_publication_is_recoverable_without_a_second_issue(setup):
    ctx = setup
    with patch(
        "api.tasks.carbon.log_secret_event",
        side_effect=RuntimeError("storage unavailable"),
    ):
        assert ctx.post("connect").json()["code"] == "storage"
    link = CarbonRotation.objects.get()
    assert link.sealed_nonce and len(ctx.issued) == 1
    assert not Secret.objects.exists()
    CarbonRotation.objects.update(next_check=timezone.now() - timedelta(minutes=1))
    sweep_carbon_rotations()
    link.refresh_from_db()
    assert not link.sealed_nonce and not link.error
    assert len(ctx.issued) == 1
    assert _value(link.secret) == next(iter(ctx.issued.values()))


def test_another_administrator_cannot_manage_the_owners_grant(setup):
    ctx = setup
    assert ctx.post("connect").status_code == 200
    link = CarbonRotation.objects.get()
    colleague = CustomUser.objects.create(username="other", email="other@example.test")
    admin = Role.objects.create(
        name="Admin", organisation=ctx.org, is_default=True, managed_key="admin"
    )
    member = OrganisationMember.objects.create(
        organisation=ctx.org, user=colleague, role=admin
    )
    member.apps.add(ctx.app)
    EnvironmentKey.objects.create(environment=ctx.env, user=member)
    ctx.client.force_login(colleague)
    session = ctx.client.session
    session["auth_time"] = int(time.time())
    session.save()
    assert ctx.post("list").json()["connections"] == []
    for action in ("check", "rotate", "revoke", "forget"):
        assert ctx.post(action, id=link.pk).status_code == 403
    assert _value(link.secret) == next(iter(ctx.issued.values()))


def test_expired_pair_recovers_after_an_outage_if_consent_is_still_valid(setup):
    ctx = setup
    assert ctx.post("connect").status_code == 200
    link = CarbonRotation.objects.get()
    assert ctx.post("rotate", id=link.pk).status_code == 200
    past = timezone.now() - timedelta(hours=1)
    for key in ("current", "previous"):
        ctx.state[key].update(active=False, expiresAt=past.isoformat())
    summary = ctx.post("check", id=link.pk).json()["connections"][0]
    assert summary["error"] == "expired" and not summary["waiting"]
    CarbonRotation.objects.update(next_check=past)
    sweep_carbon_rotations()
    link.refresh_from_db()
    assert len(ctx.issued) == 3 and not link.error and not link.previous_id
    assert _value(link.secret) == list(ctx.issued.values())[-1]


def test_rejects_an_external_origin_or_malformed_issue_response(setup):
    ctx = setup
    assert ctx.post("connect").status_code == 200
    link = CarbonRotation.objects.get()
    old = _value(link.secret)
    with patch(
        "http.client.HTTPSConnection.getresponse",
        return_value=SimpleNamespace(
            status=200,
            read=lambda _: json.dumps({**ctx.state, "token": ctx.grant}).encode(),
        ),
    ):
        result = ctx.post("rotate", id=link.pk)
    assert result.status_code == 502
    assert ctx.grant not in result.content.decode()
    link.refresh_from_db()
    assert _value(link.secret) == old


def test_worker_bootstrap_is_opt_in_and_never_queues_a_grant(monkeypatch, settings):
    from api.tasks.carbon import init_carbon_rotations

    monkeypatch.delenv("CARBON_ROTATION_ORIGIN", raising=False)
    with patch("api.tasks.carbon.ensure_recurring_job") as schedule:
        init_carbon_rotations()
        schedule.assert_not_called()
        monkeypatch.setenv("CARBON_ROTATION_ORIGIN", ORIGIN)
        settings.APP_HOST = "cloud"
        init_carbon_rotations()
        schedule.assert_not_called()
        settings.APP_HOST = "self"
        init_carbon_rotations()
        schedule.assert_called_once_with(
            "carbon-pat-rotations",
            sweep_carbon_rotations,
            300,
            queue_name="maintenance",
        )
