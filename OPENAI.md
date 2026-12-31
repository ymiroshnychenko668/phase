# OpenAI project keys

## Connect in Phase

1. As an organisation owner or admin, open **Integrations → OpenAI** with a recent sign-in. Save an OpenAI Admin API key or select an existing credential. Phase encrypts the admin key with the server public key.
2. Choose a project, an environment with server-side encryption and an unused root key such as `OPENAI_API_KEY`. Review its readers and sync targets. They will receive the service account key and can incur project charges.
3. Set a service account name prefix, a rotation interval (1–365 days) and a grace period (0–604,800 seconds). Select **Issue API key** and configure clients to reload the Phase secret when it changes.

## Manage access

- **Rotate now** and automatic rotation create a new service account and publish its key. Only the service account key goes into the environment. Allow time for all clients to reload it. Zero grace retires the old account immediately after publication.
- Phase waits for the previous account to retire before rotating again. **Check status** verifies project access and retires any account whose grace period has elapsed. Turning off automatic rotation leaves retirement active.
- **Revoke access** deletes both managed accounts and removes the unchanged Phase secret. Phase preserves a secret edited outside the integration. Revoke before removing an owner, credential, environment or app.
- If OpenAI denies access, restore the admin credential or delete the managed accounts in OpenAI before selecting **Remove** and confirming **Remove from Phase**. This removes only the local connection and its unchanged secret.
- If the response to an issue request is lost, check OpenAI for an unused account with the chosen prefix and request timestamp. Phase needs the returned account ID to delete it automatically.

## Self-hosted setup

Set `OPENAI_ROTATION_ORIGIN` on the backend and worker to the fixed HTTPS API base, including its version path, for example `https://example.test/openai/v1`. For a private CA, set `OPENAI_ROTATION_CA` to the mounted CA bundle path. Leaving the origin unset disables the integration. Cloud mode also disables it.

Restrict the private gateway to the backend and worker. Allow only these routes under the configured base and keep authorization headers and bodies out of logs.

- `GET /organization/projects` with `limit` and optional `after`
- `POST /organization/projects/{project_id}/service_accounts`
- `DELETE /organization/projects/{project_id}/service_accounts/{service_account_id}`

Run migrations and restart Phase. The maintenance worker [checks due rotations](backend/api/tasks/openai_keys.py) every five minutes.
