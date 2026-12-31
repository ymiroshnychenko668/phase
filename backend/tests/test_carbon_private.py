"""Two independent employees, one owner, a signed gateway and a synthetic Carbon API."""

import hashlib
import json
import secrets
import time
from datetime import timedelta
from types import SimpleNamespace
from uuid import uuid4

import pytest
from api.models import (
    CarbonIdentity,
    CarbonReader,
    CarbonRotation,
    CustomUser,
    EnvironmentKey,
    OrganisationMember,
    Role,
    Secret,
)
from api.tasks.carbon import sweep_carbon_rotations
from api.utils.access.permissions import (
    member_environment_ids,
    role_has_global_access,
    user_can_access_app,
    user_can_access_environment,
    user_has_permission,
)
from api.utils.carbon import RotationError, carbon_call
from django.test import Client
from django.utils import timezone

from tests import test_carbon

setup = test_carbon.setup
signed_gateway = test_carbon.direct

PERSONAL = "/auth/carbon/personal/"
SYSTEM = "/auth/carbon/system/"
READ = "/v1/carbon/token/"
GRANTS = [{"page": "production.jobs", "level": "View"}]


@pytest.fixture
def portal(signed_gateway, monkeypatch):
    direct = signed_gateway
    ctx = direct.ctx
    monkeypatch.setenv("CARBON_OIDC_GROUP", "/employees")
    pat_role = Role.objects.create(
        organisation=ctx.org, managed_key="pat", name="PAT only", is_default=True
    )
    alice = direct.access(sub="alice", email="a@example.org", groups=["/employees"])
    bob = direct.access(sub="bob", email="b@example.org", groups=["/employees"])
    owner = direct.access(groups=["/owners", "/employees"])
    special = direct.access(sub="unknown", email="x@example.org", groups=["/employees"])
    grants, issued = {}, {}
    events = []
    policy = {"rateLimit": 12, "grants": GRANTS}

    def send(connection, method, path, payload, headers):
        assert method == "POST"
        body = json.loads(payload)
        action = body["action"]
        events.append(action)
        bearer = headers["Authorization"].split(" ", 1)[1]
        if path == "/api/v1/phase-connect":
            if action == "companies":
                reply = {"companies": [] if bearer == special else [direct.company]}
            elif action == "systemOptions":
                assert bearer == owner
                reply = {
                    "pages": [
                        {
                            "page": "production.jobs",
                            "label": "Jobs",
                            "module": "Production",
                            "levels": ["View", "Create", "Edit"],
                            "extra": "no",
                        }
                    ],
                    "maxRateLimit": 20,
                }
            else:
                service = action == "authorizeSystem"
                if service:
                    assert (
                        bearer == owner
                        and "preview" not in body
                        and body["grants"] == GRANTS
                        and body["rateLimit"] == 12
                    )
                    assert len(body["nonce"]) == 43
                else:
                    assert action == "authorize" and "grants" not in body
                parent = (
                    ("csk-" + secrets.token_hex(32) + "-1900000000")
                    if service
                    else "pgr-" + str(uuid4())
                )
                reply = {"grantId": parent, "grantExpiresAt": ctx.expires.isoformat()}
                grants[body["grantHash"]] = {**reply, "current": None, "previous": None}
        else:
            assert path == "/api/v1/phase-rotation"
            grant = hashlib.sha256(bearer.encode()).hexdigest()
            if grant not in grants:
                connection.rejected = 401
                return
            state = grants[grant]
            service = state["grantId"].startswith("csk-")
            assert bearer.startswith("cvsvc_" if service else "cvrot_")
            if action == "issue":
                assert body["expected"] == (state["current"] or {}).get("id")
                current = {
                    "id": state["grantId"] + "-" + str(uuid4()),
                    "used": False,
                    "active": True,
                    "expiresAt": (timezone.now() + timedelta(days=30)).isoformat(),
                }
                state.update(previous=state["current"], current=current)
                issued[current["id"]] = (
                    "crbn_" if service else "cvpat_"
                ) + secrets.token_urlsafe(32)
                reply = {**state, "token": issued[current["id"]]}
            elif action == "revoke":
                del grants[grant]
                reply = {"revoked": True}
            else:
                if action == "retire":
                    assert state["current"]["used"]
                    state["previous"] = None
                reply = state
        connection.reply = json.dumps(reply).encode()

    monkeypatch.setattr("http.client.HTTPSConnection.request", send)

    def call(who, action="list", *, system=False, client=None, **fields):
        session = client or (ctx.client if who == owner else Client())
        if system:
            fields["org"] = str(ctx.org.pk)
        return session.post(
            SYSTEM if system else PERSONAL,
            {"action": action, **fields},
            content_type="application/json",
            HTTP_AUTHORIZATION="Bearer " + who,
        )

    def create(who, system=False, key="CARBON"):
        r = call(
            who,
            "issue",
            system=system,
            company=direct.company["id"],
            key=key,
            days=90,
            **(policy if system else {}),
        )
        assert r.status_code == 200, r.status_code
        assert "no-store" in r["Cache-Control"] and "token" not in r.json()
        return r.json()["connections"][0]["id"]

    def reader(who, link, system=False, name="T3 Code"):
        r = call(who, "addReader", system=system, id=link, name=name)
        assert r.status_code == 200
        return r.json()["credential"]

    return SimpleNamespace(**locals())


def read(credential, **headers):
    return Client().get(READ, HTTP_AUTHORIZATION="Bearer " + credential, **headers)


@pytest.mark.django_db
def test_pat_only_has_no_vault_or_admin_session_even_with_an_app_key(portal):
    p = portal
    client = Client()
    assert p.call(p.alice, client=client).status_code == 200
    assert "sessionid" not in client.cookies
    member = CarbonIdentity.objects.get().member
    assert not member.user.has_usable_password()
    assert not member.wrapped_keyring and not member.apps.exists()
    assert member.role_id == str(p.pat_role.pk) and not role_has_global_access(
        member.role
    )
    p.ctx.app.members.add(member)
    EnvironmentKey.objects.create(user=member, environment=p.ctx.env)
    assert not user_can_access_app(member.user_id, p.ctx.app.pk)
    assert not user_can_access_environment(member.user_id, p.ctx.env.pk)
    assert not member_environment_ids(member.user_id, p.ctx.org).exists()
    for resource in (
        "Roles",
        "ServiceAccounts",
        "MemberPersonalAccessTokens",
        "Apps",
        "Members",
    ):
        assert not user_has_permission(member.user, "read", resource, p.ctx.org)
    assert not user_has_permission(
        member.user, "read", "Secrets", p.ctx.org, True, app=p.ctx.app
    )
    assert p.call(p.alice, system=True).status_code == 403
    assert p.call(p.alice, "options", company=p.direct.company["id"]).status_code == 400
    assert (
        p.call(
            p.alice,
            "issue",
            company=p.direct.company["id"],
            days=90,
            key="CARBON",
            **p.policy,
        ).status_code
        == 400
    )
    assert not CarbonRotation.objects.exists()


def test_isolation_including_an_owner_with_both_types_and_legacy_endpoint(portal):
    p = portal
    personal = p.create(p.alice)
    other = p.create(p.bob)
    own = p.create(p.owner)
    service = p.create(p.owner, True)
    assert CarbonRotation.objects.count() == 4 and not Secret.objects.exists()
    assert not CarbonRotation.objects.exclude(environment=None, secret=None).exists()
    assert len({personal, other, own, service}) == 4
    assert CarbonIdentity.objects.count() == 2
    assert p.ctx.post("list").json()["connections"] == []
    for who, system, link in [
        (p.alice, False, personal),
        (p.bob, False, other),
        (p.owner, False, own),
        (p.owner, True, service),
    ]:
        summary = p.call(who, system=system).json()["connections"]
        assert [row["id"] for row in summary] == [link]
        assert summary[0]["policy"] == (p.policy if system else {})
        mine = CarbonRotation.objects.get(pk=link)
        secret = p.issued[mine.current_id]
        assert mine.automatic and mine.sealed_value and secret not in mine.sealed_value
        assert secret not in str(summary) and mine.grant_digest not in str(summary)
        assert p.call(who, "reveal", id=link, system=system).json()["token"] == secret
        for target in {personal, other, own, service} - {link}:
            for action, attrs in [
                ("revoke", {}),
                ("rotate", {}),
                ("reveal", {}),
                ("addReader", {"name": "bad"}),
            ]:
                assert (
                    p.call(who, action, system=system, id=target, **attrs).status_code
                    == 403
                )
        assert p.ctx.post("revoke", id=link).status_code == 403
    assert CarbonRotation.objects.count() == 4 and not CarbonReader.objects.exists()
    assert p.events.count("issue") == 4 and "revoke" not in p.events


@pytest.mark.parametrize("system", [False, True])
def test_readers_follow_automatic_rotation_and_revoke_independently(portal, system):
    p = portal
    who = p.owner if system else p.alice
    link = p.create(who, system)
    row = CarbonRotation.objects.get(pk=link)
    first = p.reader(who, link, system)
    second = p.reader(who, link, system, name="Agent")
    first_reader = CarbonReader.objects.get(name="T3 Code")
    assert first not in first_reader.digest
    assert not first_reader.last_used_at
    assert (
        p.call(who, "addReader", id=link, system=system, name="Agent").status_code
        == 409
    )
    info = p.call(who, system=system).json()
    assert first not in str(info) and second not in str(info)
    before = read(first)
    assert before.status_code == 200 and "no-store" in before["Cache-Control"]
    assert set(before.json()) == {"token", "expiresAt"}
    assert before.json()["token"] == p.issued[row.current_id]
    first_reader.refresh_from_db()
    assert first_reader.last_used_at
    for key in (
        p.issued[row.current_id],
        "phc_" + secrets.token_urlsafe(32),
        p.owner,
        "",
    ):
        assert read(key).status_code == 401
    assert p.call(first, "list").status_code in (401, 403)
    assert read(first, HTTP_COOKIE="sessionid=browser").status_code == 401
    assert read(first, HTTP_ORIGIN="https://example.org").status_code == 401
    assert (
        Client()
        .get(READ + "?id=" + link, HTTP_AUTHORIZATION="Bearer " + first)
        .status_code
        == 401
    )
    assert Client().post(READ, HTTP_AUTHORIZATION="Bearer " + first).status_code == 405
    row.expires_at = timezone.now() + timedelta(days=6)
    row.next_check = timezone.now()
    row.save()
    sweep_carbon_rotations()
    row.refresh_from_db()
    assert row.previous_id and row.current_id and row.sealed_value
    replacement = read(first).json()["token"]
    assert (
        replacement != before.json()["token"]
        and read(second).json()["token"] == replacement
    )
    p.grants[row.grant_digest]["current"]["used"] = True
    assert p.call(who, "check", id=link, system=system).status_code == 200
    assert "retire" in p.events
    assert (
        p.call(
            who, "removeReader", system=system, id=link, reader=str(first_reader.pk)
        ).status_code
        == 200
    )
    assert read(first).status_code == 401 and read(second).status_code == 200
    assert p.call(who, "revoke", system=system, id=link).status_code == 200
    assert read(second).status_code == 401 and not CarbonReader.objects.exists()


def test_portal_never_adopts_an_existing_account_or_reinstates_removed_members(portal):
    p = portal
    owner = p.ctx.user
    assert p.call(p.special).status_code == 403
    assert (
        p.call(
            p.direct.access(sub="another", email=owner.email, groups=["/employees"])
        ).status_code
        == 403
    )
    assert p.call(p.owner, client=Client()).json()["code"] == "owner_login"
    assert p.call(p.alice, client=p.ctx.client).status_code == 403
    assert p.call(p.alice, client=Client(enforce_csrf_checks=True)).status_code == 403
    assert CustomUser.objects.count() == 1
    assert p.call(p.alice).status_code == 200
    assert (
        p.call(
            p.direct.access(
                sub="alice", email="other@example.org", groups=["/employees"]
            )
        ).status_code
        == 403
    )
    assert (
        p.call(
            p.direct.access(sub="other", email="a@example.org", groups=["/employees"])
        ).status_code
        == 403
    )
    member = CarbonIdentity.objects.get().member
    member.delete()
    assert p.call(p.alice).status_code == 403
    assert CustomUser.objects.count() == 2 and OrganisationMember.objects.count() == 2


@pytest.mark.parametrize(
    "overrides",
    [
        {"typ": "ID"},
        {"groups": ["/owners"]},
        {"email_verified": False},
        {"sid": ""},
        {"azp": "other"},
        {"aud": "other"},
        {"auth_time": 1},
        {"exp": int(time.time()) + 1000},
    ],
)
def test_portal_requires_a_fresh_signed_access_token(portal, overrides):
    p = portal
    assert (
        p.call(p.direct.access(**{"groups": ["/employees"], **overrides})).status_code
        == 401
    )
    assert not p.events and not CarbonIdentity.objects.exists()


@pytest.mark.parametrize("system", [False, True])
def test_role_loss_disables_readers_and_scheduled_renewal(portal, system):
    p = portal
    who = p.owner if system else p.alice
    link = p.create(who, system)
    reader = p.reader(who, link, system)
    row = CarbonRotation.objects.get(pk=link)
    manager = p.ctx.member if system else row.owner
    manager.role = Role.objects.create(
        organisation=p.ctx.org,
        name="Owner" if not system else "Admin",
        managed_key="admin",
        is_default=True,
    )
    manager.save()
    assert read(reader).status_code == 401
    assert p.call(who, "reveal", system=system, id=link).status_code == 403
    row.next_check = timezone.now()
    row.save()
    sweep_carbon_rotations()
    row.refresh_from_db()
    assert row.error == "access"


def test_out_of_band_revocation_and_expiry_block_current_token(portal):
    p = portal
    link = p.create(p.alice)
    key = p.reader(p.alice, link)
    row = CarbonRotation.objects.get(pk=link)
    row.expires_at = timezone.now() - timedelta(seconds=1)
    row.save()
    assert read(key).status_code == 401
    row.expires_at = timezone.now() + timedelta(days=30)
    row.save()
    p.grants.clear()
    assert read(key).status_code == 401
    assert p.call(p.alice, "check", id=link).status_code == 403
    assert p.call(p.alice, "forget", id=link).status_code == 200
    assert not CarbonReader.objects.exists()


def test_system_options_and_input_are_minimal_and_separate(portal):
    p = portal
    opts = p.call(p.owner, "options", system=True, company=p.direct.company["id"])
    assert opts.status_code == 200
    assert "extra" not in opts.json()["pages"][0]
    for fields in (
        {"rateLimit": True},
        {"grants": []},
        {"grants": GRANTS * 2},
        {"grants": [dict(GRANTS[0], user="me")]},
        {"grant": "test"},
    ):
        r = p.call(
            p.owner,
            "issue",
            system=True,
            company=p.direct.company["id"],
            key="CRM",
            days=90,
            **{**p.policy, **fields},
        )
        assert r.status_code == 400
    assert not CarbonRotation.objects.exists()


def test_credential_formats_are_not_interchangeable(portal):
    p = portal
    with pytest.raises(RotationError, match="configuration"):
        carbon_call(p.ctx.env, "phc_" + secrets.token_urlsafe(32), "status")


def test_service_key_follows_only_the_verified_successor_and_never_transfers_pats(
    portal, monkeypatch
):
    p = portal
    pat = p.create(p.owner)
    service = p.create(p.owner, True)
    key = p.reader(p.owner, service, True)
    original = read(key).json()["token"]
    row = CarbonRotation.objects.get(pk=service)
    assert row.owner_id is None and row.service_org_id == str(p.ctx.org.pk)
    assert CarbonRotation.objects.get(pk=pat).service_org_id is None

    former = p.ctx.member
    former.role = p.pat_role
    former.save()
    assert read(key).status_code == 401
    user = CustomUser.objects.create_user(username="new-owner", email="new@example.org")
    OrganisationMember.objects.create(
        organisation=p.ctx.org, user=user, role=p.ctx.role
    )
    assert read(key).status_code == 401
    monkeypatch.setenv("GATEWAY_LOCAL_USER_ID", str(user.pk))
    monkeypatch.setenv("GATEWAY_OIDC_SUBJECT", "new-owner")
    proof = p.direct.access(
        sub="new-owner", email=user.email, groups=["/owners", "/employees"]
    )
    client = Client()
    client.force_login(user)
    session = client.session
    session["auth_time"] = int(time.time())
    session["auth_method"] = "sso"
    session.save()
    assert p.call(p.owner, system=True).status_code == 403
    assert p.call(proof, client=client).json()["connections"] == []
    assert p.call(proof, "reveal", id=pat, client=client).status_code == 403
    assert (
        p.call(proof, system=True, client=client).json()["connections"][0]["id"]
        == service
    )
    assert (
        p.call(proof, "reveal", system=True, id=service, client=client).json()["token"]
        == original
    )
    assert read(key).json()["token"] == original
