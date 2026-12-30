'use client'

import { type FormEvent, useContext, useEffect, useState } from 'react'
import { getCsrfToken } from '@/apollo/client'
import { useSessionFresh } from '@/components/account/useReauthState'
import { Button } from '@/components/common/Button'
import { organisationContext } from '@/contexts/organisationContext'
import { buildReauthUrl } from '@/utils/accountErrors'

type Destination = { id: string; app: string; environment: string }
type Connection = {
  id: string
  environment: string
  key: string
  automatic: boolean
  waiting: boolean
  issuing: boolean
  revoking: boolean
  expiresAt: string | null
  grantExpiresAt: string
  lastIssuedAt: string | null
  checkedAt: string | null
  error: string
}
type Overview = { environments: Destination[]; connections: Connection[] }

const errors: Record<string, string> = {
  disabled: 'Carbon rotation is disabled on this Phase server.',
  access: 'This action requires an administrator with access to the selected environment.',
  invalid: 'Check the key name and paste the Phase grant created in Carbon Security.',
  occupied: 'A secret already uses this key. Choose another name or environment.',
  bound: 'This grant or destination is already in use. Create a separate grant for each client.',
  edited: 'The secret was edited, moved or deleted outside this integration. Rotation has stopped.',
  denied: 'Carbon refused the grant. Check its expiry and your access in Carbon Security.',
  unavailable: 'Carbon could not be reached. The last published secret is unchanged.',
  conflict: 'The token in Carbon changed. Check Carbon Security before trying again.',
  waiting: 'Waiting for the client to use the new token.',
  expired: 'The token expired. Rotate it if the grant is still valid.',
  configuration: 'Ask the operator to verify the configured Carbon server.',
  storage: 'Phase could not finish saving the change. Check the connection before retrying.',
  invalid_reply: 'Carbon returned an unexpected reply. Check the configured server.',
  reauth_required: 'Sign in again to manage this connection.',
  unknown: 'Could not confirm the change. Refresh this page before retrying.',
}

async function request(
  org: string,
  action: string,
  fields: Record<string, unknown> = {}
): Promise<Overview> {
  const csrf = await getCsrfToken()
  if (!csrf) throw new Error('reauth_required')
  const response = await fetch(`${process.env.NEXT_PUBLIC_BACKEND_API_BASE}/auth/carbon/`, {
    method: 'POST',
    credentials: 'include',
    redirect: 'error',
    cache: 'no-store',
    headers: { 'Content-Type': 'application/json', 'X-CSRFToken': csrf },
    body: JSON.stringify({ org, action, ...fields }),
  })
  const result = await response.json()
  if (!response.ok) throw new Error(result.code || 'unknown')
  return result
}

const date = (value: string | null) => (value ? new Date(value).toLocaleString() : '—')
const label = (item: Destination) => `${item.app} / ${item.environment}`
const field =
  'mt-1 block w-full rounded-md border border-neutral-500/30 bg-transparent px-3 py-2 text-sm dark:bg-zinc-900'
const panel = 'space-y-4 rounded-lg border border-neutral-500/20 p-4'
const message = (err: unknown) =>
  err instanceof Error && Object.hasOwn(errors, err.message) ? err.message : 'unknown'

export default function CarbonPage() {
  const { activeOrganisation } = useContext(organisationContext)
  return activeOrganisation ? (
    <Carbon key={activeOrganisation.memberId} org={activeOrganisation.id} />
  ) : null
}

function Carbon({ org }: { org: string }) {
  const { isFresh } = useSessionFresh()
  const [data, setData] = useState<Overview>()
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)
  const [adding, setAdding] = useState(false)
  const [confirmation, setConfirmation] = useState('')

  useEffect(() => {
    let current = true
    request(org, 'list')
      .then((result) => {
        if (current) setData(result)
      })
      .catch((err) => {
        if (current) setError(message(err))
      })
    return () => {
      current = false
    }
  }, [org])

  async function change(action: string, fields: Record<string, unknown>) {
    if (busy) return
    if (!isFresh()) {
      setError('reauth_required')
      return
    }
    setBusy(true)
    setError('')
    setConfirmation('')
    try {
      setData(await request(org, action, fields))
      if (action === 'connect') setAdding(false)
    } catch (err) {
      setError(message(err))
      // The encrypted request may already be durable after a network failure.
      try {
        setData(await request(org, 'list'))
      } catch {
        /* Keep the last known metadata. */
      }
    } finally {
      setBusy(false)
    }
  }

  function connect(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    const form = event.currentTarget
    const input = form.elements.namedItem('grant') as HTMLInputElement
    const grant = input.value.trim()
    input.value = ''
    const fields = new FormData(form)
    void change('connect', {
      grant,
      environment: fields.get('environment'),
      key: fields.get('key'),
      automatic: fields.has('automatic'),
    })
  }

  const showForm = adding || data?.connections.length === 0
  const needsLogin = error === 'reauth_required' || (data && !isFresh())
  return (
    <section className="max-w-3xl space-y-5 pb-10 text-sm">
      <header className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h2 className="text-base font-semibold">Carbon personal access tokens</h2>
          <p className="mt-1 text-neutral-500">
            Manage your own grants and publish each token to one private environment.
          </p>
        </div>
        {data && !needsLogin && !showForm && data.environments.length > 0 && (
          <Button disabled={busy} onClick={() => setAdding(true)}>
            Connect Carbon
          </Button>
        )}
      </header>
      {(error || needsLogin) && (
        <div role="alert" className="rounded-md border border-amber-500/40 p-3">
          {needsLogin ? errors.reauth_required : errors[error]}
          {needsLogin && (
            <a className="ml-2 underline" href={buildReauthUrl(window.location.pathname)}>
              Sign in
            </a>
          )}
        </div>
      )}
      {!data && !error && <p role="status">Loading connections…</p>}
      {data && data.environments.length === 0 && (
        <p className={panel}>
          Create a private app with server-side encryption enabled, or ask for access to a suitable
          environment. Anyone with read access to the token can act as you in Carbon.
        </p>
      )}
      {data && !needsLogin && data.environments.length > 0 && showForm && (
        <form onSubmit={connect} className={panel}>
          <h3 className="font-semibold">Connect a client</h3>
          <ol className="list-decimal space-y-1 pl-5 text-neutral-500">
            <li>In Carbon, open Account settings → Security → New Token.</li>
            <li>Choose “Allow Phase to issue and rotate this token” and set the grant lifetime.</li>
            <li>
              Paste the grant below. Only the personal access token goes into the environment.
            </li>
          </ol>
          <div className="grid gap-4 sm:grid-cols-2">
            <label>
              App and environment
              <select required name="environment" className={field} defaultValue="">
                <option disabled value="">
                  Choose a private environment
                </option>
                {data.environments.map((e) => (
                  <option key={e.id} value={e.id}>
                    {label(e)}
                  </option>
                ))}
              </select>
            </label>
            <label>
              Secret name at /
              <input
                name="key"
                required
                pattern="[A-Z][A-Z0-9_]{0,63}"
                maxLength={64}
                defaultValue="CARBON_PAT"
                className={field}
              />
            </label>
          </div>
          <label className="block">
            Phase grant from Carbon
            <input
              name="grant"
              className={field + ' ph-no-capture sentry-block'}
              type="password"
              autoComplete="new-password"
              spellCheck={false}
              required
              placeholder="cvrot_…"
            />
          </label>
          <p className="text-xs text-amber-700 dark:text-amber-400">
            Anyone who can read this secret can act as you. Use one grant per client.
          </p>
          <label className="flex items-center gap-2">
            <input type="checkbox" name="automatic" defaultChecked /> Rotate seven days before the
            30-day token expires
          </label>
          <div className="flex gap-2">
            <Button type="submit" isLoading={busy}>
              Issue token
            </Button>
            {adding && (
              <Button
                type="button"
                variant="secondary"
                disabled={busy}
                onClick={() => setAdding(false)}
              >
                Cancel
              </Button>
            )}
          </div>
        </form>
      )}
      {data?.connections.map((link) => {
        const target = data.environments.find((e) => e.id === link.environment)
        const act = (action: string) => void change(action, { id: link.id })
        const endsWithGrant =
          link.expiresAt && Date.parse(link.grantExpiresAt) <= Date.parse(link.expiresAt)
        return (
          <article key={link.id} className={panel}>
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div>
                <h3 className="break-all font-mono font-semibold">{link.key}</h3>
                <p className="mt-1 text-neutral-500">{target && label(target)}</p>
              </div>
              <span className="rounded-md bg-neutral-500/10 px-2 py-1 text-xs">
                {link.revoking
                  ? 'Revocation pending'
                  : link.issuing
                    ? 'Issue pending'
                    : link.waiting
                      ? 'Waiting for client'
                      : link.automatic
                        ? 'Automatic'
                        : 'Manual'}
              </span>
            </div>
            <dl className="grid gap-3 text-xs sm:grid-cols-2">
              {(
                [
                  ['Token expires', link.expiresAt],
                  ['Grant expires', link.grantExpiresAt],
                  ['Last issued', link.lastIssuedAt],
                  ['Last checked', link.checkedAt],
                ] as const
              ).map(([name, value]) => (
                <div key={name}>
                  <dt className="text-neutral-500">{name}</dt>
                  <dd className="mt-1">{date(value)}</dd>
                </div>
              ))}
            </dl>
            {link.error && (
              <p className="text-amber-700 dark:text-amber-400">
                {errors[link.error] || errors.unknown}
              </p>
            )}
            {link.waiting && (
              <p>
                Reload the secret in your client and make an API call. Phase will retire the
                previous token after Carbon accepts the new one. Both tokens keep their original
                expiry.
              </p>
            )}
            {endsWithGrant && (
              <p>
                Automatic rotation ends with this grant. Issue a new grant in Carbon before it
                expires.
              </p>
            )}
            <label className="flex items-center gap-2">
              <input
                type="checkbox"
                checked={link.automatic}
                disabled={busy || needsLogin || link.revoking}
                onChange={() =>
                  void change('schedule', { id: link.id, automatic: !link.automatic })
                }
              />
              Rotate seven days before expiry
            </label>
            {needsLogin ? null : confirmation === link.id ? (
              <div className="space-y-3" role="alert">
                <p>
                  {link.error === 'denied'
                    ? 'Remove this connection and its unchanged secret from Phase? Verify revocation in Carbon first.'
                    : 'Revoke this grant and both generations in Carbon? The client will immediately lose access.'}
                </p>
                <div className="flex gap-2">
                  <Button
                    disabled={busy}
                    variant="danger"
                    onClick={() => act(link.error === 'denied' ? 'forget' : 'revoke')}
                  >
                    {link.error === 'denied' ? 'Remove from Phase' : 'Revoke access'}
                  </Button>
                  <Button variant="secondary" onClick={() => setConfirmation('')}>
                    Cancel
                  </Button>
                </div>
              </div>
            ) : (
              <div className="flex flex-wrap gap-2">
                <Button
                  disabled={
                    busy || link.waiting || link.issuing || link.revoking || link.error === 'denied'
                  }
                  onClick={() => act('rotate')}
                >
                  Rotate now
                </Button>
                <Button variant="secondary" disabled={busy} onClick={() => act('check')}>
                  {link.issuing || link.revoking ? 'Retry' : 'Check status'}
                </Button>
                <Button
                  variant="textWarning"
                  disabled={busy}
                  onClick={() => setConfirmation(link.id)}
                >
                  {link.error === 'denied' ? 'Remove' : 'Revoke'}
                </Button>
              </div>
            )}
          </article>
        )
      })}
    </section>
  )
}
