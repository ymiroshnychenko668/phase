# Read-only service tokens

## Issue a token

1. Explicitly grant the service account read access to an environment with server-side encryption (SSE).
2. In the organisation's **Access → Service Accounts**, choose the account, then **Create token → Read-only API**. Set a name and expiry.
3. Choose one environment. Enter 1–64 distinct root names matching `[A-Z][A-Z0-9_]{0,63}`, separated by commas or new lines. Select **Create read-only token**.
4. Save the one-time credential in the client's protected store. **Download token** saves plain text. Keep credentials out of terminals, command arguments and logs.

Both GraphQL creation mutations accept `secretReadScope` with `environmentId` and `keys`. Legacy clients omit it for full account access. Phase rejects `secretReadScope: null`.

## Read and verify

Use a private HTTPS client with redirects disabled. Build `Authorization: Bearer ServiceAccount <value>` in memory. The credential already includes `ServiceAccount`.

Send only `GET /v1/secrets/` relative to the trusted public API base, without a body. Supply exactly `app_id` (app ID), `env` (environment name), `path=/`, `key` (one allowed name) and `dynamic=false`, once each.

Only current static root values (`lifecycle=static`) are readable. The [OpenAI integration](backend/api/tasks/openai_keys.py) stores its key as an ordinary root secret. Phase rejects `RotatingSecret` outputs and values containing references. These tokens cannot list or write secrets, read history, manage rotation, access dynamic secrets or leases, or authenticate the CLI or SDKs.

Verify one allowed read and denial of an existing unlisted name. Record only the outcome.

## Replace or revoke

Before expiry, issue and verify a replacement, then switch the client. In **Access Tokens**, select **Delete** on the old token. Verify it can no longer read the same secret, then remove it from storage.

## Upgrade or roll back

Run the boolean `SELECT EXISTS` check in [migration 0162](backend/api/migrations/0162_service_account_token_read_scope.py) before upgrading. If it finds duplicate legacy tokens, including revoked ones, stop and contact the operator without printing credentials.

Apply the additive migration and upgrade all backends before issuance. Existing permissions remain unchanged. Purging an environment clears the token's foreign key (`ON DELETE SET NULL`) and blocks reads.

Before rollback, stop issuance, revoke all read-only tokens and verify denial. Roll back both images together and leave the migration in place.
