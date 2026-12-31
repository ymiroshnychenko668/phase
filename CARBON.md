# Carbon tokens

## Personal

Open **My personal tokens** at `/personal-tokens` on the Phase server. Select **New personal token**, choose a company, enter a name and an access period (1–365 days), then select **Issue PAT**. Carbon acts as the signed-in employee.

The first verified visit creates a **PAT only** membership. It has no vault session, app permissions or access to other people's tokens. Carbon requires an existing Keycloak identity and an active employee. An additional Carbon MFA requirement blocks enrollment.

## Service

In **Integrations → Carbon → Service tokens**, the Phase Owner selects a company, request limit and page permissions. Carbon requires the company group owner with active administrator and API key management rights. The key belongs to the organisation. Requests use the Carbon API key permissions and the `system` audit user.

**App environments** keeps the previous personal PAT workflow. Everyone who can read the environment or its sync targets can act as that employee. Personal and service tokens created in the new panels never enter an app environment.

## Clients

Use **Add client** once per application or agent. Save the one-time client key in its protected credential store. The key reads only the current value for this connection. Fetch it on startup, refresh periodically and retry once after an authentication failure. This Node.js example uses a fixed, trusted Phase origin on the server.

```js
async function carbonToken(phaseOrigin, clientKey) {
  const response = await fetch(new URL('/service/v1/carbon/token/', phaseOrigin), {
    headers: { Authorization: `Bearer ${clientKey}` },
    redirect: 'error', cache: 'no-store', signal: AbortSignal.timeout(8000),
  })
  if (!response.ok) throw new Error(`Phase HTTP ${response.status}`)
  const { token } = await response.json()
  return token
}
```

Send the returned token to Carbon API v1 as a bearer credential. Keep both values out of logs. **Remove client** blocks future reads. **Revoke** withdraws both token generations and all client keys. Carbon Security also supports emergency PAT revocation.

Tokens last at most 30 days. Phase renews seven days before expiry when the remaining access period allows it. The previous token retires after an accepted request with the replacement or its own expiry. **Check status** runs the check immediately. Rotation never extends the approved period.

## Self-hosted setup

Configure `CARBON_ROTATION_ORIGIN` and optional `CARBON_ROTATION_CA` on the API and worker. Use a fixed HTTPS origin. Run migrations and start the maintenance worker. The [Carbon job](backend/api/tasks/carbon.py) holds encrypted grants and retry nonces. It does not keep OAuth sessions.

For the private panels, enable gateway SSO. Configure the pinned owner, `CARBON_OIDC_AUDIENCE` and `CARBON_OIDC_GROUP`. Restrict the console to the owner. Allow employees only the portal, its static files, CSRF and personal endpoint. Strip browser identity headers. Forward the signed access token only on the personal, system and connect POST routes. Keep the client read endpoint separate from browser SSO.

Without the gateway, only manual grant import into an eligible environment is available. Leaving the Carbon origin unset disables the integration.
