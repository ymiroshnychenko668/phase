"""Issue service tokens through GraphQL and use them as a separate REST client.

The account has the stock Service role (including writes) and real environment
grants. Only the issued credential is restricted. All key material is synthetic.
"""

import hashlib
import json
import re
import secrets
from datetime import timedelta
from types import SimpleNamespace
from urllib.parse import urlencode

import pytest
from django.db import DatabaseError, connection
from django.db.migrations.loader import MigrationLoader
from django.test import Client
from django.utils import timezone
from nacl.signing import SigningKey

from api.models import (
    App,
    AuditEvent,
    DynamicSecret,
    DynamicSecretLease,
    Environment,
    EnvironmentKey,
    EnvironmentKeyGrant,
    NetworkAccessPolicy,
    OpenAIRotation,
    Organisation,
    Role,
    RotatingSecret,
    Secret,
    SecretEvent,
    SecretFolder,
    SecretReadEvent,
    ServerEnvironmentKey,
    ServiceAccount,
    ServiceAccountToken,
    Team,
    TeamAppEnvironment,
    TeamMembership,
)
from api.tasks import openai_keys
from api.utils.crypto import ed25519_pk_to_kx, encrypt_asymmetric, get_server_keypair
from api.utils.rest import get_live_token
from api.utils.secrets import compute_key_digest, get_environment_keys
from api.utils.service_accounts import generate_server_managed_sa_keys
from api.views.graphql import UNEXPECTED_ERROR_MESSAGE
from backend.schema import schema
from tests.webauth_fixtures import make_member

SECRETS = "/v1/secrets/"
SERVER = """
mutation Issue($id: ID!, $scope: SecretReadScopeInput, $expiry: BigInt,
               $offline: Boolean, $session: ID, $link: String) {
  issued: createServerSideServiceAccountToken(
    serviceAccountId: $id, name: "reader", secretReadScope: $scope, expiry: $expiry,
    offlineAccess: $offline, pinSessionId: $session, pinLinkKey: $link
  ) { tokenString token { id readOnly } }
}
"""
CLIENT = """
mutation Issue($id: ID!, $scope: SecretReadScopeInput, $expiry: BigInt,
               $token: String!, $identity: String!, $share: String!, $signature: String!) {
  issued: createServiceAccountToken(
    serviceAccountId: $id, name: "reader", secretReadScope: $scope, expiry: $expiry,
    token: $token, identityKey: $identity, wrappedKeyShare: $share, signature: $signature
  ) { token { id readOnly } }
}
"""
REVOKE = """
mutation Revoke($id: ID!) { deleteServiceAccountToken(tokenId: $id) { ok } }
"""
LIST = """
query Tokens($org: ID!, $id: ID!) {
  serviceAccounts(orgId: $org, serviceAccountId: $id) { tokens { id readOnly } }
}
"""
ENVIRONMENTS = """
query Environments($org: ID!, $id: ID!) {
  serviceAccounts(orgId: $org, serviceAccountId: $id) {
    appMemberships { id environments { id } }
    readTokenEnvironments { id name appName }
  }
}
"""


class _Context(SimpleNamespace):
    def __repr__(self):
        return "<synthetic tenant>"


def _private_equal(actual, expected):
    # Keep pytest's assertion rewriting from printing credentials or digests.
    if actual != expected:
        pytest.fail("Unexpected private material")


def _not_disclosed(content, *private):
    if any(item and item in content for item in private):
        pytest.fail("Private material was disclosed")


def _environment(ctx, app, name):
    env = Environment.objects.create(app=app, name=name)
    EnvironmentKey.objects.create(environment=env, user=ctx.owner.member)
    EnvironmentKey.objects.create(environment=env, service_account=ctx.sa)
    public = get_server_keypair()[0].hex()
    ServerEnvironmentKey.objects.create(
        environment=env,
        wrapped_seed=encrypt_asymmetric(secrets.token_hex(32), public),
        wrapped_salt=encrypt_asymmetric(secrets.token_hex(32), public),
    )
    return env


def _secret(env, key, value, path="/"):
    public, _ = get_environment_keys(env.pk)
    secret = Secret(
        environment=env,
        key=encrypt_asymmetric(key, public),
        key_digest=compute_key_digest(key, env.pk),
        value=encrypt_asymmetric(value, public),
        comment=encrypt_asymmetric(secrets.token_hex(16), public),
        path=path,
    )
    secret.save(trigger_sync=False)
    return secret


@pytest.fixture
def ctx(db, client, settings):
    settings.SECRET_READ_LOG_PARTITIONING = False
    owner = make_member("reader")
    org = owner.organisation
    app = App.objects.create(organisation=org, name="Shop", sse_enabled=True)
    identity, wrapped, recovery = generate_server_managed_sa_keys()
    sa = ServiceAccount.objects.create(
        organisation=org,
        role=Role.objects.create(
            organisation=org, name="Service", managed_key="service", is_default=True
        ),
        name="worker",
        identity_key=identity,
        server_wrapped_keyring=wrapped,
        server_wrapped_recovery=recovery,
    )
    owner.member.apps.add(app)
    sa.apps.add(app)
    client.force_login(owner.user)
    ctx = _Context(owner=owner, org=org, app=app, sa=sa, browser=client, rest=Client())
    ctx.env = _environment(ctx, app, "Staging")
    ctx.value = secrets.token_hex(24)
    ctx.secret = _secret(ctx.env, "PRIMARY", ctx.value)
    ctx.other = secrets.token_hex(24)
    _secret(ctx.env, "OTHER", ctx.other)
    ctx.query = {
        "app_id": str(app.pk),
        "env": ctx.env.name,
        "path": "/",
        "key": "PRIMARY",
        "dynamic": "false",
    }
    return ctx


def _signed_material(ctx, token=None, *, keys=("PRIMARY",), expiry=None):
    signing = SigningKey.generate()
    ctx.sa.identity_key = signing.verify_key.encode().hex()
    ctx.sa.server_wrapped_keyring = ctx.sa.server_wrapped_recovery = None
    ctx.sa.save()
    identity = ed25519_pk_to_kx(ctx.sa.identity_key)
    token = secrets.token_hex(32) if token is None else token
    share = secrets.token_hex(56)
    if keys is None:
        message = f"{token}:{identity}:{share}".encode()
    else:
        message = json.dumps(
            [
                "phase:secret-read:v1",
                token,
                identity,
                share,
                str(ctx.env.pk),
                keys,
                expiry,
            ],
            ensure_ascii=False,
            separators=(",", ":"),
        ).encode()
    return {
        "token": token,
        "identity": identity,
        "share": share,
        "signature": signing.sign(message).signature.hex(),
    }


def _graphql(ctx, query, variables, *, denied=False):
    response = ctx.browser.post(
        "/graphql/",
        {"query": query, "variables": variables},
        content_type="application/json",
    )
    assert response.status_code == 200
    body = response.json()
    if denied:
        _not_disclosed(
            response.content.decode(),
            *(
                variables.get(key)
                for key in ("token", "identity", "share", "signature")
            ),
        )
        errors = body.get("errors", [])
        assert len(errors) > 0
        assert all(error["message"] != UNEXPECTED_ERROR_MESSAGE for error in errors)
        _private_equal((body.get("data") or {}).get("issued"), None)
        return
    if body.get("errors"):
        pytest.fail("GraphQL request failed")
    return body["data"]


def _issue(
    ctx, keys=("PRIMARY",), *, material=None, env=None, expiry=None, denied=False
):
    variables = {"id": str(ctx.sa.pk), "expiry": expiry, **(material or {})}
    if keys is not None:
        variables["scope"] = {"environmentId": str((env or ctx.env).pk), "keys": keys}
    previous = ServiceAccountToken.objects.count()
    body = _graphql(ctx, CLIENT if material else SERVER, variables, denied=denied)
    if denied:
        assert ServiceAccountToken.objects.count() == previous
        return
    issued = body["issued"]
    row = ServiceAccountToken.objects.get(pk=issued["token"]["id"])
    assert issued["token"]["readOnly"] is (keys is not None)
    if material:
        raw = material["token"]
        _not_disclosed(json.dumps(issued), *material.values())
    elif keys is None:
        parts = issued["tokenString"].split(":")
        _private_equal(len(parts), 6)
        _private_equal(parts[:2], ["pss_service", "v2"])
        raw = parts[2]
    else:
        match = re.fullmatch(r"ServiceAccount ([0-9a-f]{64})", issued["tokenString"])
        if not match:
            pytest.fail("Unexpected read-only credential format")
        raw = match.group(1)
    return row, "Bearer ServiceAccount " + raw


@pytest.fixture
def reader(ctx):
    ctx.row, auth = _issue(ctx)
    ctx.rest.defaults["HTTP_AUTHORIZATION"] = auth
    return ctx


def _denied(ctx, response):
    assert response.status_code in (401, 403)
    _not_disclosed(
        response.content.decode(),
        ctx.value,
        ctx.other,
        ctx.rest.defaults["HTTP_AUTHORIZATION"].split()[-1],
        ctx.row.read_digest,
        *ctx.row.read_key_digests,
    )


def _environments(ctx):
    data = _graphql(ctx, ENVIRONMENTS, {"org": str(ctx.org.pk), "id": str(ctx.sa.pk)})
    (account,) = data["serviceAccounts"]
    return account


def test_environment_choices_expose_only_environment_labels_and_ids():
    graphql = schema.graphql_schema
    choices = graphql.get_type("ServiceAccountType").fields["readTokenEnvironments"]
    assert str(choices.type) == "[SecretReadEnvironment!]!"
    fields = graphql.get_type("SecretReadEnvironment").fields
    assert {k: str(v.type) for k, v in fields.items()} == {
        "id": "ID!",
        "name": "String!",
        "appName": "String!",
    }


@pytest.mark.parametrize("team_only", [False, True], ids=["direct", "team-only"])
def test_environment_choices_match_the_live_grant_without_changing_memberships(
    ctx, team_only
):
    key = EnvironmentKey.objects.get(environment=ctx.env, service_account=ctx.sa)
    if team_only:
        ctx.sa.apps.remove(ctx.app)
        team = Team.objects.create(
            organisation=ctx.org, name="Workers", service_account_role=ctx.sa.role
        )
        TeamMembership.objects.create(team=team, service_account=ctx.sa)
        TeamAppEnvironment.objects.create(team=team, app=ctx.app, environment=ctx.env)
        EnvironmentKeyGrant.objects.create(
            environment_key=key, grant_type=EnvironmentKeyGrant.TEAM, team=team
        )
    else:
        EnvironmentKeyGrant.objects.create(
            environment_key=key, grant_type=EnvironmentKeyGrant.INDIVIDUAL
        )

    # The issuer has access to another environment that the account lacks.
    private = _environment(ctx, ctx.app, "Private")
    EnvironmentKey.objects.filter(environment=private, service_account=ctx.sa).delete()
    account = _environments(ctx)
    assert account["readTokenEnvironments"] == [
        {"id": str(ctx.env.pk), "name": ctx.env.name, "appName": ctx.app.name}
    ]
    direct = [{"id": str(ctx.app.pk), "environments": [{"id": str(ctx.env.pk)}]}]
    assert account["appMemberships"] == ([] if team_only else direct)
    _issue(ctx, env=private, denied=True)
    _, auth = _issue(ctx)
    response = ctx.rest.get(SECRETS, ctx.query, HTTP_AUTHORIZATION=auth)
    assert response.status_code == 200
    _private_equal(response.json()[0]["value"], ctx.value)
    if team_only:
        # An explicit team role replaces the account's own app permissions.
        team.service_account_role = Role.objects.create(
            organisation=ctx.org, name="No secret reads"
        )
        team.save(update_fields=["service_account_role"])
        assert _environments(ctx)["readTokenEnvironments"] == []
        _issue(ctx, denied=True)
        response = ctx.rest.get(SECRETS, ctx.query, HTTP_AUTHORIZATION=auth)
        assert response.status_code == 403


def test_graphql_scope_is_optional_and_the_result_flag_is_required():
    graphql = schema.graphql_schema
    for name in ("createServiceAccountToken", "createServerSideServiceAccountToken"):
        args = graphql.mutation_type.fields[name].args
        assert str(args["secretReadScope"].type) == "SecretReadScopeInput"
    fields = graphql.get_type("SecretReadScopeInput").fields
    assert {k: str(v.type) for k, v in fields.items()} == {
        "environmentId": "ID!",
        "keys": "[String!]!",
    }
    assert (
        str(graphql.get_type("ServiceAccountTokenType").fields["readOnly"].type)
        == "Boolean!"
    )


@pytest.mark.parametrize("signed", [False, True], ids=["server", "client"])
def test_issue_uses_only_digests_and_reads_one_root_key(ctx, signed):
    keys = ["PRIMARY", "MISSING_2"]
    expiry = int((timezone.now() + timedelta(hours=1)).timestamp() * 1000)
    material = _signed_material(ctx, keys=keys, expiry=expiry) if signed else None
    row, auth = _issue(ctx, keys, material=material, expiry=expiry)
    raw = auth.split()[-1]
    _private_equal(row.read_digest, hashlib.sha256(raw.encode("ascii")).hexdigest())
    _private_equal(
        sorted(row.read_key_digests),
        sorted(compute_key_digest(key, ctx.env.pk) for key in keys),
    )
    assert row.read_environment_id == str(ctx.env.pk)
    _private_equal((row.token, row.identity_key, row.wrapped_key_share), ("", "", ""))
    assert row.offline_access is False
    assert row.device_id is None
    assert round(row.expires_at.timestamp() * 1000) == expiry
    event = AuditEvent.objects.get(resource_type="sa_token", resource_id=row.pk)
    assert event.resource_metadata["offline_access"] is False
    assert event.resource_metadata["read_only"] is True
    _not_disclosed(
        json.dumps([event.resource_metadata, event.new_values, event.description]),
        raw,
        row.read_digest,
        *row.read_key_digests,
        *(material or {}).values(),
    )

    _secret(ctx.env, "PRIMARY", ctx.other, path="/folder")
    ctx.rest.defaults["HTTP_AUTHORIZATION"] = auth
    response = ctx.rest.get(SECRETS, ctx.query)
    assert response.status_code == 200
    assert "no-store" in response.headers["Cache-Control"]
    results = response.json()
    _private_equal(len(results), 1)
    result = results[0]
    assert set(result) <= {
        "key",
        "value",
        "path",
        "environment",
        "id",
        "type",
        "lifecycle",
    }
    assert result["key"] == "PRIMARY" and result["path"] == "/"
    assert result["lifecycle"] == "static"
    _private_equal(result["value"], ctx.value)
    _not_disclosed(
        response.content.decode(),
        ctx.other,
        raw,
        row.read_digest,
        *row.read_key_digests,
    )
    row.refresh_from_db()
    assert row.last_used_at is not None
    read = SecretEvent.objects.get(event_type=SecretEvent.READ)
    assert read.secret_id == str(ctx.secret.pk)
    assert read.service_account_token_id == row.pk
    assert read.user_id is None
    _private_equal((read.value, read.key, read.key_digest), ("", "", ""))

    response = ctx.rest.get(SECRETS, {**ctx.query, "key": "MISSING_2"})
    assert response.status_code == 200
    _private_equal(response.json(), [])


@pytest.mark.parametrize("signed", [False, True], ids=["server", "client"])
def test_no_scope_keeps_full_token_format_bootstrap_and_access(ctx, signed):
    material = _signed_material(ctx, keys=None) if signed else None
    row, auth = _issue(ctx, None, material=material)
    _private_equal(
        (row.read_digest, row.read_environment_id, row.read_key_digests),
        (None, None, None),
    )
    assert row.offline_access is True
    _private_equal(row.token, auth.split()[-1])
    _private_equal(bool(row.wrapped_key_share and row.identity_key), True)
    ctx.rest.defaults["HTTP_AUTHORIZATION"] = auth
    assert ctx.rest.get("/secrets/tokens/").status_code == 200
    query = {"app_id": str(ctx.app.pk), "env": ctx.env.name}
    response = ctx.rest.get(SECRETS, query)
    assert response.status_code == 200
    assert {item["key"] for item in response.json()} == {"PRIMARY", "OTHER"}
    response = ctx.rest.post(
        SECRETS + "?" + urlencode(query),
        {"secrets": [{"key": "NEW", "value": secrets.token_hex(16)}]},
        content_type="application/json",
    )
    assert response.status_code == 200
    assert Secret.objects.filter(environment=ctx.env).count() == 3


@pytest.mark.parametrize("signed", [False, True], ids=["server", "client"])
@pytest.mark.parametrize("literal", [False, True], ids=["variable", "literal"])
def test_null_scope_must_not_silently_issue_full_access(ctx, signed, literal):
    query = CLIENT if signed else SERVER
    variables = {"id": str(ctx.sa.pk), "expiry": None}
    if signed:
        variables.update(_signed_material(ctx, keys=None))
    if literal:
        query = query.replace("$scope: SecretReadScopeInput, ", "").replace(
            "secretReadScope: $scope", "secretReadScope: null"
        )
    else:
        variables["scope"] = None
    _graphql(ctx, query, variables, denied=True)
    assert not ServiceAccountToken.objects.exists()


@pytest.mark.parametrize("scoped", [False, True], ids=["full", "reader"])
def test_repeated_issuance_is_denied_without_a_database_error(ctx, scoped, caplog):
    keys = ["PRIMARY"] if scoped else None
    material = _signed_material(ctx, keys=keys)
    row, _ = _issue(ctx, keys, material=material)
    errors = []

    def watch(execute, sql, params, many, context):
        try:
            return execute(sql, params, many, context)
        except DatabaseError as error:
            errors.append(type(error))
            raise

    with connection.execute_wrapper(watch):
        _issue(ctx, keys, material=material, denied=True)
    assert not errors
    _not_disclosed(caplog.text, *material.values(), row.read_digest)
    assert AuditEvent.objects.filter(resource_type="sa_token").count() == 1


def test_tokens_on_the_same_account_keep_distinct_scopes(reader):
    full, _ = _issue(reader, None)
    other, auth = _issue(reader, ["OTHER"])
    listing = _graphql(
        reader, LIST, {"org": str(reader.org.pk), "id": str(reader.sa.pk)}
    )
    tokens = listing["serviceAccounts"][0]["tokens"]
    assert {t["id"]: t["readOnly"] for t in tokens} == {
        reader.row.pk: True,
        other.pk: True,
        full.pk: False,
    }
    for key, value, header in (
        ("PRIMARY", reader.value, reader.rest.defaults["HTTP_AUTHORIZATION"]),
        ("OTHER", reader.other, auth),
    ):
        for name in ("PRIMARY", "OTHER"):
            response = reader.rest.get(
                SECRETS, {**reader.query, "key": name}, HTTP_AUTHORIZATION=header
            )
            if name == key:
                assert response.status_code == 200
                _private_equal(response.json()[0]["value"], value)
            else:
                _denied(reader, response)


@pytest.mark.parametrize(
    "keys",
    [
        [],
        ["PRIMARY", "PRIMARY"],
        [f"K{i}" for i in range(65)],
        [""],
        ["A" * 65],
        ["lower"],
        ["_A"],
        ["1A"],
        ["A-B"],
        ["A\n"],
        ["A "],
        ["A/B"],
        ["AЖ"],
    ],
)
def test_invalid_scope_never_mints_a_token(ctx, keys):
    _issue(ctx, keys, denied=True)


def test_maximum_scope_accepts_first_and_last_key(ctx):
    keys = ["A", *(f"K{i}" for i in range(62)), "B" * 64]
    for key in (keys[0], keys[-1]):
        _secret(ctx.env, key, ctx.value)
    row, auth = _issue(ctx, keys)
    _private_equal(len(row.read_key_digests), 64)
    for key in (keys[0], keys[-1]):
        response = ctx.rest.get(
            SECRETS, {**ctx.query, "key": key}, HTTP_AUTHORIZATION=auth
        )
        assert response.status_code == 200
        _private_equal(response.json()[0]["value"], ctx.value)


def test_scope_does_not_waive_the_service_account_signature(ctx):
    material = _signed_material(ctx)
    material["signature"] = secrets.token_hex(64)
    _issue(ctx, material=material, denied=True)


def test_client_can_sign_a_null_expiry(ctx):
    row, _ = _issue(ctx, material=_signed_material(ctx))
    assert row.expires_at is None


def test_signature_binds_the_scope_order_expiry_and_mode(ctx):
    other = _environment(ctx, ctx.app, "Development")
    keys = ["PRIMARY", "OTHER"]
    expiry = int((timezone.now() + timedelta(hours=1)).timestamp() * 1000)
    signed = _signed_material(ctx, keys=keys, expiry=expiry)
    for changed in (None, ["OTHER"], keys[::-1], ["PRIMARY", "NEW"]):
        _issue(ctx, changed, material=signed, expiry=expiry, denied=True)
    _issue(ctx, keys, material=signed, env=other, expiry=expiry, denied=True)
    _issue(ctx, keys, material=signed, expiry=expiry + 1, denied=True)
    _issue(ctx, keys, material=signed, expiry=None, denied=True)
    _issue(ctx, keys, material=signed, expiry=expiry)


def test_legacy_signature_cannot_be_reused_for_scoped_issuance(ctx):
    _issue(ctx, material=_signed_material(ctx, keys=None), denied=True)


@pytest.mark.parametrize(
    "raw",
    ["", "a" * 63, "a" * 65, "z" * 64, "a" * 63 + "é", "A" * 64],
    ids=["missing", "short", "long", "nonhex", "unicode", "uppercase"],
)
def test_signed_reader_requires_exact_hex_material(ctx, raw):
    _issue(ctx, material=_signed_material(ctx, raw), denied=True)


@pytest.mark.parametrize(
    "mount", [SECRETS, "/public/v1/secrets/", "/service/v1/secrets/"]
)
def test_rest_can_only_read_one_granted_name_under_each_mount(reader, mount):
    response = reader.rest.get(mount, {**reader.query, "env": reader.env.name.lower()})
    assert response.status_code == 200
    _private_equal(response.json()[0]["value"], reader.value)
    _denied(reader, reader.rest.get(mount, {**reader.query, "key": "OTHER"}))


def test_rest_partitioned_log_attributes_only_successful_reads(reader, settings):
    settings.SECRET_READ_LOG_PARTITIONING = True
    _denied(reader, reader.rest.get(SECRETS, {**reader.query, "key": "OTHER"}))
    assert reader.rest.get(SECRETS, reader.query).status_code == 200
    event = SecretReadEvent.objects.get(environment=reader.env)
    assert event.secret_count == 1
    assert event.service_account_token_id == reader.row.pk
    assert event.service_account_id == str(reader.sa.pk)
    assert event.user_id is None


@pytest.mark.parametrize("field", ["app_id", "env", "path", "key", "dynamic"])
def test_rest_requires_each_parameter_exactly_once(reader, field):
    query = reader.query.copy()
    value = query.pop(field)
    for extra in ({}, {field: ""}, {field: [value, value]}, {field: ["OTHER", value]}):
        _denied(reader, reader.rest.get(SECRETS, {**query, **extra}))


@pytest.mark.parametrize(
    "extra",
    [
        {"tags": "shared"},
        {"include_dynamic": "false"},
        {"includeDynamic": "true"},
        {"dynamic": "true"},
        {"dynamic": "0"},
        {"lease": "true"},
        {"lease": "false"},
        {"lease_ttl": "60"},
        {"path": "/folder"},
        {"path": "//"},
        {"path": "/folder/.."},
        {"key": "UNKNOWN"},
        {"key": "primary"},
        {"key": "PRIMARY,OTHER"},
        {"key": "PRIMARY\n"},
        {"key": "/PRIMARY"},
        {"appId": "other"},
        {"secret_id": "other"},
        {"format": "json"},
    ],
)
def test_rest_rejects_other_queries(reader, extra):
    _denied(reader, reader.rest.get(SECRETS, {**reader.query, **extra}))


def test_rest_rejects_header_targets_and_get_bodies(reader):
    for headers in (
        {"HTTP_ENVIRONMENT": str(reader.env.pk)},
        {"HTTP_SECRET_ID": str(reader.secret.pk)},
        {"HTTP_KEY": "OTHER"},
        {"HTTP_X_HTTP_METHOD_OVERRIDE": "DELETE"},
    ):
        _denied(reader, reader.rest.get(SECRETS, reader.query, **headers))
    url = SECRETS + "?" + urlencode(reader.query)
    _denied(reader, reader.rest.generic("GET", url, b"{}", "application/json"))


def test_rest_only_accepts_the_exact_bearer_header(reader):
    auth = reader.rest.defaults["HTTP_AUTHORIZATION"]
    raw = auth.split()[-1]
    for incorrect in (
        "",
        raw,
        "ServiceAccount " + raw,
        "Bearer " + raw,
        "Bearer User " + raw,
        "Bearer Service " + raw,
        "Bearer Agent " + raw,
        "bearer ServiceAccount " + raw,
        "Bearer ServiceAccount  " + raw,
        "Bearer ServiceAccount " + reader.row.read_digest,
        auth + " extra",
        auth + " ",
    ):
        response = reader.rest.get(SECRETS, reader.query, HTTP_AUTHORIZATION=incorrect)
        _denied(reader, response)


@pytest.mark.parametrize(
    "method", ["POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"]
)
def test_rest_denies_non_get_methods_without_changes(reader, method):
    pk = str(reader.secret.pk)
    value = secrets.token_hex(24)
    entries = {
        "POST": [{"key": "NEW", "value": value}],
        "PUT": [{"id": pk, "value": value}],
        "DELETE": [pk],
    }
    data = json.dumps({"secrets": entries[method]}) if method in entries else ""
    url = SECRETS + "?" + urlencode(reader.query)
    _denied(reader, reader.rest.generic(method, url, data, "application/json"))
    assert Secret.objects.count() == 2
    current = Secret.objects.get(pk=pk, deleted_at=None)
    _private_equal(current.value, reader.secret.value)
    assert not SecretEvent.objects.exists()


def test_rest_no_bootstrap_encrypted_reads_or_management(reader):
    for path in (
        "/secrets/tokens/",
        "/secrets/",
        "/v1/apps/",
        f"/v1/apps/{reader.app.pk}/",
        "/v1/environments/",
        f"/v1/environments/{reader.env.pk}/",
        "/v1/service-accounts/",
        f"/v1/service-accounts/{reader.sa.pk}/tokens/",
        "/v1/roles/",
        "/v1/members/",
    ):
        _denied(reader, reader.rest.get(path))
        _denied(reader, reader.rest.get(path, reader.query))
    _denied(reader, reader.rest.get("/secrets/", HTTP_ENVIRONMENT=str(reader.env.pk)))
    _denied(
        reader,
        reader.rest.post(
            "/graphql/", {"query": "{ __typename }"}, content_type="application/json"
        ),
    )
    reader.row.refresh_from_db()
    assert reader.row.last_used_at is None


def test_rest_cannot_fetch_dynamic_values_or_request_leases(reader, monkeypatch):
    dynamic = DynamicSecret.objects.create(
        environment=reader.env,
        name="generated",
        provider="aws",
        config={},
        default_ttl=timedelta(minutes=5),
        max_ttl=timedelta(minutes=10),
    )

    def unexpected(*args, **kwargs):
        pytest.fail("Lease issuance was reached")

    monkeypatch.setattr("api.views.secrets.create_dynamic_secret_lease", unexpected)
    for path in (SECRETS + "dynamic/", SECRETS + "dynamic/leases/"):
        _denied(reader, reader.rest.get(path, {"secret_id": str(dynamic.pk)}))
    params = {**reader.query, "dynamic": "true", "lease": "true", "lease_ttl": "60"}
    _denied(reader, reader.rest.get(SECRETS, params))
    assert not DynamicSecretLease.objects.exists()


def test_rest_is_bound_to_one_environment_even_with_other_grants(reader):
    other_app = App.objects.create(
        organisation=reader.org, name="Other", sse_enabled=True
    )
    reader.sa.apps.add(other_app)
    for env in (
        _environment(reader, reader.app, "Development"),
        _environment(reader, other_app, reader.env.name),
    ):
        _secret(env, "PRIMARY", reader.other)
        query = {**reader.query, "app_id": str(env.app_id), "env": env.name}
        _denied(reader, reader.rest.get(SECRETS, query))


@pytest.mark.parametrize(
    "reference",
    [
        "${OTHER}",
        "prefix ${Development.PRIMARY}",
        "${Shop::Staging.OTHER}",
        "${MISSING}",
    ],
)
def test_rest_rejects_references_without_expanding_or_returning_them(reader, reference):
    public, _ = get_environment_keys(reader.env.pk)
    Secret.objects.filter(pk=reader.secret.pk).update(
        value=encrypt_asymmetric(reference, public)
    )
    response = reader.rest.get(SECRETS, reader.query)
    _denied(reader, response)
    _not_disclosed(response.content.decode(), reference)
    assert not SecretEvent.objects.exists()


def test_rest_does_not_trust_a_digest_without_checking_the_encrypted_name(reader):
    public, _ = get_environment_keys(reader.env.pk)
    Secret.objects.filter(pk=reader.secret.pk).update(
        key=encrypt_asymmetric("OTHER", public)
    )
    _denied(reader, reader.rest.get(SECRETS, reader.query))


def test_rest_rejects_ambiguous_root_rows(reader):
    _secret(reader.env, "PRIMARY", reader.other)
    _denied(reader, reader.rest.get(SECRETS, reader.query))


@pytest.mark.parametrize("source", ["folder", "rotation", "orphan-output"])
def test_rest_only_reads_static_root_rows(reader, source):
    if source == "folder":
        folder = SecretFolder.objects.create(environment=reader.env, name="private")
        Secret.objects.filter(pk=reader.secret.pk).update(folder=folder)
    elif source == "orphan-output":
        Secret.objects.filter(pk=reader.secret.pk).update(rotating_output_id="output")
    else:
        rotation = RotatingSecret.objects.create(
            environment=reader.env,
            name="rotating",
            provider="synthetic",
            rotation_interval=timedelta(days=1),
            is_active=False,
            key_map=[
                {
                    "id": "output",
                    "key_name": reader.secret.key,
                    "key_digest": reader.secret.key_digest,
                }
            ],
        )
        Secret.objects.filter(pk=reader.secret.pk).update(
            rotating_secret=rotation, rotating_output_id="output"
        )
    _denied(reader, reader.rest.get(SECRETS, reader.query))


def test_rest_reads_the_latest_static_openai_publication_without_a_provider(
    ctx, monkeypatch
):
    def unexpected(*args, **kwargs):
        pytest.fail("A read must not contact an OpenAI provider")

    monkeypatch.setattr("http.client.HTTPSConnection.request", unexpected)
    link = OpenAIRotation.objects.create(
        owner=ctx.owner.member,
        environment=ctx.env,
        key="OPENAI_API_KEY",
        origin="https://example.test/v1",
        project_id="synthetic",
        automatic=False,
    )
    _, auth = _issue(ctx, [link.key])
    for version in (1, 2):
        value = secrets.token_urlsafe(32)
        openai_keys._publish(link, ctx.env, value)
        link.save()
        link.refresh_from_db()
        assert link.secret.version == version
        assert link.secret.rotating_secret_id is None
        assert link.secret.rotating_output_id == ""
        response = ctx.rest.get(
            SECRETS, {**ctx.query, "key": link.key}, HTTP_AUTHORIZATION=auth
        )
        assert response.status_code == 200
        (result,) = response.json()
        assert result["lifecycle"] == "static"
        assert result["key"] == link.key
        _private_equal(result["value"], value)


def test_rest_soft_deleted_root_is_absent_even_if_a_nested_name_matches(reader):
    _secret(reader.env, "PRIMARY", reader.other, path="/folder")
    Secret.objects.filter(pk=reader.secret.pk).update(deleted_at=timezone.now())
    response = reader.rest.get(SECRETS, reader.query)
    assert response.status_code == 200
    _private_equal(response.json(), [])


def test_rest_stops_immediately_after_graphql_revocation(reader):
    assert reader.rest.get(SECRETS, reader.query).status_code == 200
    result = _graphql(reader, REVOKE, {"id": str(reader.row.pk)})
    assert result["deleteServiceAccountToken"]["ok"] is True
    _denied(reader, reader.rest.get(SECRETS, reader.query))
    assert SecretEvent.objects.filter(event_type=SecretEvent.READ).count() == 1


def test_0161_collector_can_purge_the_environment_after_revocation(reader):
    _graphql(reader, REVOKE, {"id": str(reader.row.pk)})
    digest = reader.row.read_digest
    state = MigrationLoader(None).project_state([("api", "0161_carbon_private_tokens")])
    # A code rollback keeps the newer schema. The old ORM knows nothing about
    # the FK, so PostgreSQL itself must detach the revoked reader on purge.
    old_environment = state.apps.get_model("api", "Environment")
    old_environment._base_manager.filter(pk=reader.env.pk).delete()
    connection.check_constraints()
    reader.row.refresh_from_db()
    assert reader.row.deleted_at is not None
    assert reader.row.read_environment_id is None
    _private_equal(reader.row.read_digest, digest)
    _denied(reader, reader.rest.get(SECRETS, reader.query))
    _denied(reader, reader.rest.get("/secrets/tokens/"))


def test_rest_cannot_use_an_expired_token(reader):
    ServiceAccountToken.objects.filter(pk=reader.row.pk).update(
        expires_at=timezone.now()
    )
    _denied(reader, reader.rest.get(SECRETS, reader.query))


def test_rest_enforces_the_service_accounts_ip_policy(reader):
    Organisation.objects.filter(pk=reader.org.pk).update(plan=Organisation.PRO_PLAN)
    policy = NetworkAccessPolicy.objects.create(
        name="workers",
        organisation=reader.org,
        allowed_ips="192.0.2.1",
        is_global=False,
    )
    reader.sa.network_policies.add(policy)
    _denied(reader, reader.rest.get(SECRETS, reader.query, REMOTE_ADDR="192.0.2.2"))
    response = reader.rest.get(SECRETS, reader.query, REMOTE_ADDR="192.0.2.1")
    assert response.status_code == 200


@pytest.mark.parametrize(
    "expiry", [0, -1, 2**63 - 1], ids=["past", "negative", "overflow"]
)
def test_issuance_refuses_elapsed_or_out_of_range_expiry(ctx, expiry):
    _issue(ctx, expiry=expiry, denied=True)


@pytest.mark.parametrize("option", ["offline", "session", "link"])
def test_read_only_issuance_cannot_enable_offline_or_device_access(ctx, option):
    variables = {
        "id": str(ctx.sa.pk),
        "scope": {"environmentId": str(ctx.env.pk), "keys": ["PRIMARY"]},
        option: True if option == "offline" else secrets.token_hex(16),
    }
    _graphql(ctx, SERVER, variables, denied=True)
    assert not ServiceAccountToken.objects.exists()


def test_issue_requires_permission_to_create_service_account_tokens(ctx):
    ctx.owner.member.role = ctx.sa.role
    ctx.owner.member.save()
    assert _environments(ctx)["readTokenEnvironments"] == []
    _issue(ctx, denied=True)


def test_issue_requires_the_caller_to_cover_the_service_accounts_grants(ctx):
    role = Role.objects.create(
        organisation=ctx.org,
        name="Limited issuer",
        permissions={
            "permissions": {
                "ServiceAccounts": ["read"],
                "ServiceAccountTokens": ["create"],
            }
        },
    )
    ctx.owner.member.role = role
    ctx.owner.member.save()
    assert _environments(ctx)["readTokenEnvironments"] == []
    _issue(ctx, denied=True)


def test_issuance_rejects_an_environment_in_another_organisation(ctx):
    other_org = Organisation.objects.create(name="Other org")
    app = App.objects.create(
        organisation=other_org, sse_enabled=True, name=ctx.app.name
    )
    # An inconsistent key assignment alone must never cross an organisation.
    env = _environment(ctx, app, ctx.env.name)
    assert _environments(ctx)["readTokenEnvironments"] == [
        {"id": str(ctx.env.pk), "name": ctx.env.name, "appName": ctx.app.name}
    ]
    _issue(ctx, env=env, denied=True)


@pytest.mark.parametrize(
    "change",
    ["grant", "membership", "permission", "sse", "server-key", "environment", "app"],
)
def test_issue_and_read_recheck_current_grants_and_sse(reader, change):
    assert reader.rest.get(SECRETS, reader.query).status_code == 200
    now = timezone.now()
    if change == "grant":
        EnvironmentKey.objects.filter(
            environment=reader.env, service_account=reader.sa
        ).update(deleted_at=now)
    elif change == "membership":
        reader.sa.apps.remove(reader.app)
    elif change == "permission":
        ServiceAccount.objects.filter(pk=reader.sa.pk).update(role=None)
    elif change == "sse":
        App.objects.filter(pk=reader.app.pk).update(sse_enabled=False)
    elif change == "server-key":
        ServerEnvironmentKey.objects.filter(environment=reader.env).update(
            deleted_at=now
        )
    elif change == "environment":
        Environment.objects.filter(pk=reader.env.pk).update(deleted_at=now)
    elif change == "app":
        App.objects.filter(pk=reader.app.pk).update(deleted_at=now)

    _denied(reader, reader.rest.get(SECRETS, reader.query))
    assert _environments(reader)["readTokenEnvironments"] == []
    _issue(reader, denied=True)
    assert SecretEvent.objects.filter(event_type=SecretEvent.READ).count() == 1


@pytest.mark.parametrize("target", ["organisation", "account", "scope"])
def test_rest_rejects_an_orphaned_reader(reader, target):
    if target == "organisation":
        Organisation.objects.filter(pk=reader.org.pk).update(deleted_at=timezone.now())
    elif target == "account":
        ServiceAccount.objects.filter(pk=reader.sa.pk).update(deleted_at=timezone.now())
    else:
        ServiceAccountToken.objects.filter(pk=reader.row.pk).update(
            read_environment=None
        )
    _denied(reader, reader.rest.get(SECRETS, reader.query))
    _denied(reader, reader.rest.get("/secrets/tokens/"))


def test_rest_malformed_stored_scope_cannot_grant_access(reader):
    digest = reader.secret.key_digest
    for invalid in ([], digest, {digest: True}, [digest, None], [digest, digest]):
        ServiceAccountToken.objects.filter(pk=reader.row.pk).update(
            read_key_digests=invalid
        )
        _denied(reader, reader.rest.get(SECRETS, reader.query))


def test_reader_never_doubles_as_a_regular_token_even_after_revocation(reader):
    auth = reader.rest.defaults["HTTP_AUTHORIZATION"]
    assert get_live_token(auth) is None
    reader.row.delete()
    # Ignore conflicts so PostgreSQL does not log any duplicate key material.
    regular = ServiceAccountToken(
        service_account=reader.sa,
        created_by=reader.owner.member,
        name="regular",
        token=auth.split()[-1],
        identity_key=secrets.token_hex(32),
        wrapped_key_share=secrets.token_hex(56),
    )
    ServiceAccountToken.objects.bulk_create([regular], ignore_conflicts=True)
    assert not ServiceAccountToken.objects.filter(pk=regular.pk).exists()
    _denied(reader, reader.rest.get(SECRETS, reader.query))
    _denied(reader, reader.rest.get("/secrets/tokens/"))


def test_rest_revocation_during_a_read_stops_delivery_and_audit(reader, monkeypatch):
    from api.views import secrets as view

    read = view.read_root_secret

    def revoke_after_read(*args):
        result = read(*args)
        reader.row.delete()
        return result

    monkeypatch.setattr(view, "read_root_secret", revoke_after_read)
    _denied(reader, reader.rest.get(SECRETS, reader.query))
    assert not SecretEvent.objects.exists()
