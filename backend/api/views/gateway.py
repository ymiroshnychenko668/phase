"""Sign in a pre-bound local user behind an OIDC gateway on self-hosted instances."""

import os
import time
from pathlib import Path
from urllib.parse import urlencode, urlsplit

import jwt
from api.utils.mfa import user_has_mfa
from api.utils.reauth import AUTH_FRESHNESS_MAX_AGE, is_safe_redirect_path
from api.views.auth_mfa import set_mfa_pending
from django.conf import settings
from django.contrib.auth import get_user_model, login
from django.http import Http404, HttpResponse
from django.shortcuts import redirect
from django.views.decorators.cache import never_cache
from django.views.decorators.http import require_GET


def verified_gateway_claims(token, *, access_audience=None):
    return _claims(
        token,
        access_audience,
        os.environ["GATEWAY_OIDC_SUBJECT"],
        os.environ["GATEWAY_OIDC_GROUP"],
    )


def verified_personal_claims(token):
    """Verify a Carbon employee for the PAT portal. Never use this to log in to Phase."""
    audience = os.environ["CARBON_OIDC_AUDIENCE"]
    if not audience or audience == os.environ["GATEWAY_OIDC_CLIENT"]:
        raise ValueError
    claims = _claims(token, audience, None, os.environ["CARBON_OIDC_GROUP"])
    if (
        not isinstance(claims["sub"], str)
        or not claims["sub"]
        or not isinstance(claims.get("sid"), str)
        or not claims["sid"]
        or type(claims["iat"]) is not int
        or type(claims["exp"]) is not int
        or not 0 < claims["exp"] - claims["iat"] <= 300
        or type(claims.get("auth_time")) is not int
        or not 0 < claims["auth_time"] <= claims["iat"]
    ):
        raise ValueError
    return claims


def _claims(token, access_audience, subject, group):
    # The gateway owns the code flow and nonce. Only the operator selects
    # the expected token type, audience and public keys.
    issuer = os.environ["GATEWAY_OIDC_ISSUER"]
    client = os.environ["GATEWAY_OIDC_CLIENT"]
    if not (
        issuer.startswith("https://")
        and client
        and group
        and (subject is None or subject)
    ):
        raise ValueError
    keys = jwt.PyJWKSet.from_json(Path(os.environ["GATEWAY_OIDC_JWKS"]).read_text())
    kid = jwt.get_unverified_header(token)["kid"]
    key = keys[kid]
    if key.public_key_use != "sig" or key.algorithm_name != "RS256":
        raise ValueError
    claims = jwt.decode(
        token,
        key=key.key,
        algorithms=["RS256"],
        issuer=issuer,
        audience=access_audience or client,
        subject=subject,
        options={"require": ["exp", "iat", "sub", "iss", "aud"]},
    )
    if (
        claims.get("azp") != client
        or claims.get("typ") != ("Bearer" if access_audience else "ID")
        or claims.get("email_verified") is not True
        or not isinstance(claims.get("email"), str)
        or not claims["email"]
        or not isinstance(claims.get("groups"), list)
        or group not in claims["groups"]
    ):
        raise ValueError
    return claims


def _destination(request):
    dest = request.GET.get("callback_url") or request.GET.get("callbackUrl")
    if is_safe_redirect_path(dest):
        first = urlsplit(dest).path.split("/")[1]
        if first not in {"login", "register", "signup", "service", "oauth2", "sso"}:
            return dest
    return "/"


@never_cache
@require_GET
def gateway_login(request):
    if settings.APP_HOST == "cloud" or os.getenv("ENABLE_GATEWAY_SSO") != "true":
        raise Http404

    User = get_user_model()
    try:
        scheme, token = request.headers.get("Authorization", "").split(" ", 1)
        if scheme != "Bearer":
            raise ValueError
        claims = verified_gateway_claims(token)
        # No signup, auto-link, role grant or password change. Both immutable
        # identifiers are pinned separately. Email is only an additional check.
        user = User.objects.get(
            pk=os.environ["GATEWAY_LOCAL_USER_ID"],
            email__iexact=claims["email"],
            active=True,
        )
    except (
        jwt.PyJWTError,
        ValueError,
        KeyError,
        TypeError,
        OSError,
        User.DoesNotExist,
    ):
        return HttpResponse("Single sign-on could not be verified.", status=403)

    dest = _destination(request)
    auth_time = claims.get("auth_time")
    if type(auth_time) is not int or not 0 < auth_time <= time.time():
        auth_time = 0
    # A gateway refresh (iat) is not fresh user authentication (auth_time).
    if (
        request.GET.get("reauth") == "1"
        and time.time() - auth_time > AUTH_FRESHNESS_MAX_AGE
    ):
        if request.GET.get("challenged") == "1":
            return HttpResponse("A fresh sign-in is required.", status=403)
        back = "/login?" + urlencode(
            {"callbackUrl": dest, "reauth": 1, "challenged": 1}
        )
        return redirect("/sso/reauth?" + urlencode({"rd": back}))

    request.session.flush()
    if user_has_mfa(user):
        set_mfa_pending(request.session, user, "sso")
        request.session["mfa_pending_return_to"] = dest
        return redirect("/login/mfa")

    login(request, user)
    request.session["auth_method"] = "sso"
    request.session["auth_time"] = auth_time
    return redirect(dest)
