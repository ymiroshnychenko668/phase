# GitLab access tokens and CI sync

## Connect in Phase

1. Open **Integrations → GitLab** with a recently authenticated organisation owner or admin session. Choose a private environment with server-side encryption and an unused root key such as `GITLAB_TOKEN`. Check its readers and sync destinations before granting access.
2. For a project, group or user token, save a GitLab credential with API access. Load targets, choose the target and grant only the scopes and role the client needs. Issuing a personal access token for a user requires a GitLab administrator.
3. For a self-rotating personal access token, supply a dedicated active PAT with permission to inspect and rotate itself. **GitLab invalidates it immediately on successful rotation.** Phase stores the replacement encrypted and publishes it to the environment. The pasted token is never saved.
4. Point clients at the Phase secret and reload it on changes. **Syncs → GitLab CI** can also use a saved GitLab credential to manage project or group CI/CD variables. Keep that credential valid for as long as the sync or any rotation uses it.

## Manage access

- Automatic renewal starts seven days before expiry by default. GitLab expiry dates start at midnight UTC. **Rotate now** issues a replacement immediately.
- For project, group and administrator-issued user tokens, the previous token remains valid during the configured grace period or until it expires. Zero grace retires it immediately. **Check status** retires a due predecessor. Self-rotation has no overlap.
- Phase retries incomplete local writes using the encrypted replacement. If a GitLab response is lost before Phase receives the token, inspect GitLab for an untracked replacement and revoke it before reconnecting.
- **Revoke** revokes both generations and removes only an unchanged Phase secret. Revoke before deleting an app, owner or management credential. If GitLab denies access, revoke in GitLab before selecting **Remove** and confirming **Remove from Phase**.

## Self-hosted setup

Set `GITLAB_ROTATION_ORIGIN` on the backend and worker to a fixed HTTPS GitLab API gateway or GitLab server. Include any base path, such as `/gitlab`, and omit `/api/v4`. Set `GITLAB_PUBLIC_ORIGIN` to the public HTTPS address saved with credentials. It defaults to the rotation origin. Set `GITLAB_ROTATION_CA` to a trusted CA bundle path when needed.

[Token management](backend/api/utils/gitlab_tokens.py) uses the configured origin directly. [GitLab CI Sync](backend/api/utils/syncing/gitlab/main.py) routes matching public URLs through the same gateway and checks redirects against the logical GitLab host. Other GitLab hosts keep their existing routes.

Run migrations and restart the backend and worker. The maintenance queue checks [due rotations](backend/api/tasks/gitlab_tokens.py) every five minutes. Leaving the rotation origin unset disables token management and gateway routing. Both features are disabled on Phase Cloud.
