# Carbon personal access tokens

## Connect in Phase

1. Open **Integrations → Carbon** with a recent single sign-on session. Phase selects the only eligible company or asks you to choose one.
2. Select a private app environment with server-side encryption and an unused root key such as `CARBON_PAT`. Check its readers and sync targets. They can act as you in Carbon.
3. Set the access period (1–365 days, default 90) and select **Issue token**. Point the client at the Phase secret and reload it on changes.

Phase checks the signed-in owner, organisation role and environment permissions. Carbon matches the verified issuer and subject to an existing employee and checks the company again. An unlinked account or an additional Carbon MFA requirement blocks enrollment.

## Manage access

- A token lasts up to 30 days within the approved period. Automatic rotation starts seven days before expiry when a replacement extends access. **Rotate now** requests a replacement immediately.
- **Waiting for client** means the old token is still valid until its own expiry or the next check after the new token's first accepted API call. Use **Check status** for an immediate check.
- Phase retries incomplete writes and preserves unrelated edits to the secret. Before the access period ends, connect a new key and switch the client.
- **Revoke** cancels the permission and both token generations. It removes only the unchanged Phase secret. Revoke before deleting an app or removing its owner. Carbon Security can revoke access if Phase is unavailable.

## Self-hosted setup

Configure `CARBON_ROTATION_ORIGIN` and optionally `CARBON_ROTATION_CA` for the backend and worker. Use a fixed HTTPS origin and allow only the two [private POST routes](backend/api/utils/carbon.py). Run migrations and restart Phase. The maintenance queue runs [rotation](backend/api/tasks/carbon.py).

With gateway SSO, set `CARBON_OIDC_AUDIENCE` to the dedicated Carbon audience. Strip incoming browser authentication headers. Forward the gateway's short-lived access token only to `POST /auth/carbon/connect/`. Phase and Carbon both verify it. Carbon accepts the grant hash at `/api/v1/phase-connect`. Phase stores the encrypted grant for `/api/v1/phase-rotation` and publishes only the PAT. The worker requires no SSO token.

Installations without gateway SSO retain manual grant import. Leaving the origin unset disables the integration.
