"""Self-hosted gateway authentication. No network, realm or database required."""

import json
import os
import tempfile
import time
from pathlib import Path
from unittest.mock import patch

import jwt
from api.views.gateway import gateway_login
from cryptography.hazmat.primitives.asymmetric import rsa
from django.contrib.auth import get_user_model
from django.contrib.sessions.middleware import SessionMiddleware
from django.http import Http404
from django.test import RequestFactory, SimpleTestCase, override_settings


@override_settings(APP_HOST="self")
class GatewayTest(SimpleTestCase):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.signer = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        public = jwt.algorithms.RSAAlgorithm.to_jwk(
            cls.signer.public_key(), as_dict=True
        )
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        cls.jwks = Path(tmp.name) / "public.json"
        cls.jwks.write_text(
            json.dumps({"keys": [dict(public, kid="test", use="sig", alg="RS256")]})
        )

    def setUp(self):
        self.enterContext(
            patch.dict(
                os.environ,
                {
                    "ENABLE_GATEWAY_SSO": "true",
                    "GATEWAY_OIDC_ISSUER": "https://id.example.org",
                    "GATEWAY_OIDC_GROUP": "/owners",
                    "GATEWAY_OIDC_SUBJECT": "owner-id",
                    "GATEWAY_OIDC_CLIENT": "test-client",
                    "GATEWAY_OIDC_JWKS": str(self.jwks),
                    "GATEWAY_LOCAL_USER_ID": "local-id",
                },
            )
        )
        self.user = get_user_model()(userId="local-id", email="user@example.org")
        self.get = self.enterContext(
            patch.object(get_user_model().objects, "get", return_value=self.user)
        )
        self.mfa = self.enterContext(
            patch("api.views.gateway.user_has_mfa", return_value=False)
        )
        self.login = self.enterContext(patch("api.views.gateway.login"))
        now = int(time.time())
        self.claims = {
            "iss": "https://id.example.org",
            "aud": "test-client",
            "azp": "test-client",
            "sub": "owner-id",
            "email": self.user.email,
            "email_verified": True,
            "groups": ["/owners"],
            "typ": "ID",
            "auth_time": now - 60,
            "iat": now,
            "exp": now + 300,
        }

    def call(self, *, query=None, authorization=None, **claims):
        if authorization is None:
            token = jwt.encode(
                {**self.claims, **claims},
                self.signer,
                algorithm="RS256",
                headers={"kid": "test"},
            )
            authorization = "Bearer " + token
        request = RequestFactory().get(
            "/auth/gateway/", query or {}, HTTP_AUTHORIZATION=authorization
        )
        SessionMiddleware(lambda _: None).process_request(request)
        self.request = request
        return gateway_login(request)

    def test_bound_user_and_deep_link(self):
        response = self.call(query={"callback_url": "/team/settings?tab=1"})
        self.assertEqual(response.url, "/team/settings?tab=1")
        self.get.assert_called_once_with(
            pk="local-id", email__iexact=self.user.email, active=True
        )
        self.login.assert_called_once_with(self.request, self.user)
        self.assertEqual(self.request.session["auth_method"], "sso")
        self.assertEqual(self.request.session["auth_time"], self.claims["auth_time"])
        self.assertNotIn("auth_sso_org_id", self.request.session)
        self.assertIn("no-store", response["Cache-Control"])

    def test_never_creates_users(self):
        self.get.side_effect = get_user_model().DoesNotExist
        self.assertEqual(self.call().status_code, 403)
        self.login.assert_not_called()

    def test_denied_before_lookup(self):
        for invalid in (
            {"authorization": ""},
            {"authorization": "Bearer invalid"},
            {"iss": "https://other.example.org"},
            {"aud": "other"},
            {"azp": "other"},
            {"sub": "other"},
            {"groups": []},
            {"groups": "/owners"},
            {"exp": 1},
            {"email_verified": False},
            {"email_verified": "true"},
            {"typ": "Bearer"},
        ):
            with self.subTest(fields=list(invalid)):
                self.assertEqual(self.call(**invalid).status_code, 403)
        self.get.assert_not_called()
        self.login.assert_not_called()

    def test_disabled_by_default_and_on_cloud(self):
        with override_settings(APP_HOST="cloud"), self.assertRaises(Http404):
            self.call()
        del os.environ["ENABLE_GATEWAY_SSO"]
        with self.assertRaises(Http404):
            self.call()

    def test_unknown_signing_key_is_rejected(self):
        token = jwt.encode(
            self.claims, self.signer, algorithm="RS256", headers={"kid": "unknown"}
        )
        self.assertEqual(self.call(authorization="Bearer " + token).status_code, 403)
        self.get.assert_not_called()

    def test_extra_factor_precedes_login(self):
        self.mfa.return_value = True
        self.assertEqual(self.call(query={"callbackUrl": "/team"}).url, "/login/mfa")
        self.login.assert_not_called()
        self.assertEqual(self.request.session["mfa_pending_method"], "sso")
        self.assertEqual(self.request.session["mfa_pending_return_to"], "/team")

    def test_redirect_is_local_and_cannot_loop(self):
        for dest in (
            "https://example.org",
            "//example.org",
            "/login",
            "/signup",
            "/sso/logout",
        ):
            self.assertEqual(self.call(query={"callbackUrl": dest}).url, "/")

    def test_refresh_cannot_reset_authentication_time(self):
        query = {"reauth": "1", "callbackUrl": "/account"}
        response = self.call(auth_time=1, query=query)
        self.assertTrue(response.url.startswith("/sso/reauth?rd="))
        query["challenged"] = "1"
        self.assertEqual(self.call(auth_time=1, query=query).status_code, 403)
        self.login.assert_not_called()
