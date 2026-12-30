# Carbon personal access tokens

Use one grant per employee, company and client. A grant lets Phase issue, rotate and revoke one client's personal access token (PAT). Carbon shows the grant once. Phase encrypts it with the server key and publishes only the PAT as an ordinary encrypted secret. Anyone who can read that secret can act as the employee.

## Enable on a self-hosted server

1. Use a Carbon installation with the Phase grant option and the [management endpoint](backend/api/utils/carbon.py) at `POST /api/v1/phase-rotation`. Standard Carbon PATs cannot authorize rotation.
2. Set `CARBON_ROTATION_ORIGIN` to the fixed HTTPS origin on the Phase backend and worker. Set `CARBON_ROTATION_CA` to a trusted CA file for a private issuer. The client ignores proxy settings and rejects redirects. Leave the origin unset to disable the integration.
3. Run the normal Phase migrations and restart the backend, frontend and RQ worker. The existing maintenance queue runs the [rotation job](backend/api/tasks/carbon.py). No separate service or Enterprise rotation module is required.

## Connect a client

1. As a Phase Owner or Admin, choose an app with server-side encryption enabled and an environment restricted to the intended readers. Check its sync targets. Open **Integrations → Carbon** and confirm the destination is listed.
2. In Carbon, open **Account settings → Security → New Token**. Select **Allow Phase to issue and rotate this token** and choose a grant lifetime. The default is 90 days.
3. Paste the grant in Phase, select the environment and choose an unused key at the root, such as `CARBON_PAT`. Select **Issue token**. Configure the client to read that secret and reload it on changes.

## Rotation and revocation

- A PAT lasts up to 30 days and ends by the grant expiry. Automatic rotation starts seven days before expiry if a new PAT can extend access. **Rotate now** requests a replacement immediately.
- When **Waiting for client** appears, reload the secret in the client and make an authenticated API request. Phase retires the old PAT on the next check after first use or expiry. **Check status** checks immediately. Neither token's original lifetime is extended.
- Phase retries incomplete writes. It stops overwriting a secret if someone moved, replaced or deleted it. Restoring an old secret version does not reactivate a retired PAT.
- Before consent expires, create a new grant in Carbon, connect it under a separate key and switch the client. Revoke the old grant after confirming the switch.
- Use **Revoke** before deleting an app or removing the owner. This revokes both token generations in Carbon and removes the unchanged secret from Phase. If Phase is unavailable, revoke in Carbon Security. After Carbon refuses the grant, verify revocation there before removing the local connection.
