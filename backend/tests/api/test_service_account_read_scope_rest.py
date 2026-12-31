"""REST must never silently turn a read-only request into a full token."""

from unittest.mock import Mock
from urllib.parse import urlencode

import pytest
from rest_framework.test import APIRequestFactory, force_authenticate

from api.views import service_accounts as views


@pytest.fixture(autouse=True)
def no_issuance(monkeypatch):
    monkeypatch.setattr(views.IsIPAllowed, "has_permission", Mock(return_value=True))
    monkeypatch.setattr(
        views.PlanBasedRateThrottle, "allow_request", Mock(return_value=True)
    )
    monkeypatch.setattr(views, "user_has_permission", Mock(return_value=True))
    monkeypatch.setattr(views, "service_account_access_beyond", Mock(return_value=[]))
    monkeypatch.setattr(views, "Role", Mock())
    monkeypatch.setattr(views, "ServiceAccount", Mock())
    monkeypatch.setattr(views, "ServiceAccountToken", Mock())
    monkeypatch.setattr(views, "generate_server_managed_sa_keys", Mock())
    monkeypatch.setattr(views, "_mint_sa_token", Mock())
    views.ServiceAccount.objects.get.return_value = Mock(
        team=None, server_wrapped_keyring="synthetic"
    )

    yield

    views.generate_server_managed_sa_keys.assert_not_called()
    views.ServiceAccount.objects.create.assert_not_called()
    views._mint_sa_token.assert_not_called()
    views.ServiceAccountToken.objects.create.assert_not_called()


def _post(endpoint, data, encoding="json", query=None):
    path = "/v1/service-accounts/"
    view = views.PublicServiceAccountsView
    kwargs = {}
    if endpoint == "token":
        path += "account-id/tokens/"
        view = views.PublicServiceAccountTokensView
        kwargs = {"sa_id": "account-id"}
    if query:
        path += "?" + urlencode(query, doseq=True)

    factory = APIRequestFactory()
    if encoding == "form":
        request = factory.post(
            path, urlencode(data), content_type="application/x-www-form-urlencoded"
        )
    else:
        request = factory.post(path, data, format=encoding)

    member = Mock()
    force_authenticate(
        request,
        user=member.user,
        token={"auth_type": "User", "org_member": member, "organisation": Mock()},
    )
    return view.as_view()(request, **kwargs)


@pytest.mark.parametrize("endpoint", ["account", "token"])
@pytest.mark.parametrize(
    "encoding, field, value",
    [
        ("json", "secretReadScope", {"keys": ["EXAMPLE"]}),
        ("json", "secret_read_scope", {}),
        ("json", "secretReadScope", None),
        ("json", "readOnly", True),
        ("json", "read_only", False),
        ("form", "secret_read_scope", ""),
        ("form", "readOnly", "false"),
        ("form", "secretReadScope[environmentId]", "env-id"),
        ("form", "secretReadScope[keys][]", "EXAMPLE"),
        ("form", "secret_read_scope.keys[0]", "EXAMPLE"),
        ("multipart", "secretReadScope", "{}"),
        ("multipart", "read_only", ""),
        ("multipart", "secret_read_scope[environment_id]", "env-id"),
        ("multipart", "secretReadScope.keys", "EXAMPLE"),
        ("query", "readOnly", "true"),
        ("query", "read_only", ""),
        ("query", "secretReadScope", "{}"),
        ("query", "secret_read_scope", ""),
        ("query", "secretReadScope[keys][]", ["ONE", "TWO"]),
        ("query", "secret_read_scope.environment_id", "env-id"),
    ],
)
def test_rest_rejects_scope_before_issuance(endpoint, encoding, field, value):
    data = {"name": "example"}
    if endpoint == "account":
        data["role_id"] = "role-id"
    if encoding == "query":
        response = _post(endpoint, data, query={field: value})
    else:
        response = _post(endpoint, {**data, field: value}, encoding)

    assert response.status_code == 400
    assert set(response.data) == {"error"}
    assert "read-only" in response.data["error"]
    assert "Phase console" in response.data["error"]
    views.Role.objects.get.assert_not_called()


def test_unrelated_names_and_values_do_not_request_scope():
    request = Mock(
        data={"name": "readOnly", "read_only_note": "", "metadata[readOnly]": ""},
        query_params={"secretReadScopeHint": "", "filter": "secret_read_scope"},
    )
    assert views._token_request_error(request) is None


@pytest.mark.parametrize("endpoint", ["account", "token"])
def test_scope_does_not_override_token_create_permission(endpoint):
    views.user_has_permission.side_effect = (
        lambda account, action, resource, *args: resource == "ServiceAccounts"
    )
    response = _post(endpoint, {"name": "example", "readOnly": True})

    assert response.status_code == 403
    views.ServiceAccount.objects.get.assert_not_called()


def test_scope_does_not_reveal_hidden_account(monkeypatch):
    monkeypatch.setattr(views, "_can_access_service_account", Mock(return_value=False))
    response = _post("token", {"name": "example", "readOnly": True})

    assert response.status_code == 404


def test_scope_does_not_override_caller_ceiling():
    views.service_account_access_beyond.return_value = [views.BEYOND_PERMISSIONS]
    response = _post("token", {"name": "example", "readOnly": True})

    assert response.status_code == 403


@pytest.mark.parametrize("endpoint", ["account", "token"])
def test_non_object_body_returns_bad_request(endpoint):
    response = _post(endpoint, [{"readOnly": True}])

    assert response.status_code == 400
    assert "object" in response.data["error"]
