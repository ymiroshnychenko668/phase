"""The GitLab gateway changes transport only, including across GitLab redirects."""

from types import SimpleNamespace
from unittest.mock import patch

import pytest

from api.utils.syncing.gitlab import main as gitlab

PUBLIC = "https://gitlab.example.test/code"
GATEWAY = "https://gateway.example.test:8443/gitlab"
CA = "/certs/example.pem"


@pytest.fixture(autouse=True)
def route(monkeypatch, settings):
    settings.APP_HOST = "self"
    monkeypatch.setenv("GITLAB_PUBLIC_ORIGIN", PUBLIC)
    monkeypatch.setenv("GITLAB_ROTATION_ORIGIN", GATEWAY)
    monkeypatch.setenv("GITLAB_ROTATION_CA", CA)


@pytest.mark.parametrize(
    "suffix", ["", "/", "/api/v4/projects/a%2Fb?x=1&y=%23#details"]
)
def test_logical_and_transport_addresses(suffix):
    rewrite = gitlab._rewrite_configured_gitlab_origin
    assert rewrite(PUBLIC + suffix) == (GATEWAY + suffix, CA)
    assert rewrite("https://GitLab.example.test:443/code" + suffix) == (
        GATEWAY + suffix,
        CA,
    )
    assert rewrite(GATEWAY + suffix) == (GATEWAY + suffix, CA)


@pytest.mark.parametrize(
    "url",
    [
        "https://other.example.test/code/api/v4/user",
        "http://gitlab.example.test/code/api/v4/user",
        "https://gitlab.example.test:8443/code/api/v4/user",
        "https://gitlab.example.test/codes/api/v4/user",
        "https://gitlab.example.test/api/v4/user",
        "https://user@gitlab.example.test/code/api/v4/user",
        "https://gateway.example.test:8443/other/api/v4/user",
        PUBLIC + "/%2e%2e/other",
    ],
)
def test_unrelated_urls_do_not_use_the_gateway_or_its_ca(url):
    assert gitlab._rewrite_configured_gitlab_origin(url) == (url, None)


def test_settings_are_dynamic_and_cloud_is_always_disabled(monkeypatch, settings):
    rewrite = gitlab._rewrite_configured_gitlab_origin
    settings.APP_HOST = "cloud"
    assert rewrite(PUBLIC) == (PUBLIC, None)
    assert rewrite(GATEWAY) == (GATEWAY, None)
    settings.APP_HOST = "self"
    monkeypatch.delenv("GITLAB_ROTATION_CA")
    assert rewrite(PUBLIC) == (GATEWAY, None)
    monkeypatch.setenv("GITLAB_PUBLIC_ORIGIN", "https://gitlab.example.test")
    assert rewrite(PUBLIC) == (GATEWAY + "/code", None)
    monkeypatch.setenv("GITLAB_PUBLIC_ORIGIN", "http://gitlab.example.test")
    assert rewrite(PUBLIC) == (PUBLIC, None)
    monkeypatch.delenv("GITLAB_PUBLIC_ORIGIN")
    assert rewrite(PUBLIC) == (PUBLIC, None)
    monkeypatch.setenv("GITLAB_ROTATION_ORIGIN", GATEWAY + "/../other")
    assert rewrite(GATEWAY) == (GATEWAY, None)
    monkeypatch.delenv("GITLAB_ROTATION_ORIGIN")
    assert rewrite(GATEWAY) == (GATEWAY, None)


def test_already_routed_path_on_the_public_host_is_not_prefixed_twice(monkeypatch):
    monkeypatch.setenv("GITLAB_ROTATION_ORIGIN", PUBLIC + "/proxy")
    url = PUBLIC + "/proxy/api/v4/projects"
    assert gitlab._rewrite_configured_gitlab_origin(url) == (url, CA)


def _reply(location=None):
    return SimpleNamespace(
        status_code=307 if location else 200, headers={"Location": location}
    )


@pytest.mark.parametrize(
    "location", [PUBLIC + "/api/v4/renamed", "renamed", "/code/api/v4/renamed"]
)
def test_redirect_checked_and_resolved_against_logical_host(location):
    headers = {"Private-Token": "synthetic"}
    body = {"key": "A", "value": "test"}
    with patch.object(
        gitlab.safe_requests, "request", side_effect=[_reply(location), _reply()]
    ) as send:
        response = gitlab.gitlab_request(
            "PUT", PUBLIC + "/api/v4/old", headers=headers, json=body
        )
    assert response.status_code == 200
    assert [call.args for call in send.call_args_list] == [
        ("PUT", GATEWAY + "/api/v4/old"),
        ("PUT", GATEWAY + "/api/v4/renamed"),
    ]
    for call in send.call_args_list:
        assert call.kwargs == {
            "allow_redirects": False,
            "timeout": gitlab.GITLAB_REQUEST_TIMEOUT,
            "verify": CA,
            "headers": headers,
            "json": body,
        }


@pytest.mark.parametrize("foreign", ["https://other.example.test", GATEWAY])
def test_foreign_redirect_including_transport_host_is_rejected(foreign):
    with (
        patch.object(
            gitlab.safe_requests, "request", return_value=_reply(foreign + "/sensitive")
        ) as send,
        pytest.raises(Exception, match="another address") as exc,
    ):
        gitlab.gitlab_request("POST", PUBLIC + "/api/v4/user")
    assert "sensitive" not in str(exc.value)
    send.assert_called_once()


def test_each_hop_selects_its_own_ca_and_honours_explicit_verify():
    with patch.object(
        gitlab.safe_requests,
        "request",
        side_effect=[_reply("/other"), _reply(), _reply()],
    ) as send:
        gitlab.gitlab_request("GET", PUBLIC + "/api/v4/user")
        gitlab.gitlab_request("GET", GATEWAY + "/api/v4/user", verify=True)
    first, second, direct = send.call_args_list
    assert first.kwargs["verify"] == CA
    assert second.args[1] == "https://gitlab.example.test/other"
    assert "verify" not in second.kwargs
    assert direct.kwargs["verify"] is True
