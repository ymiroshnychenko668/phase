'use client'

import Link from 'next/link'
import { type FormEvent, useContext, useEffect, useState } from 'react'
import { getCsrfToken } from '@/apollo/client'
import { useSessionFresh } from '@/components/account/useReauthState'
import { Button } from '@/components/common/Button'
import { CarbonTokens } from '@/components/integrations/CarbonTokens'
import { organisationContext } from '@/contexts/organisationContext'
import { buildReauthUrl } from '@/utils/accountErrors'

type Destination = { id: string; app: string; environment: string }
type Company = { id: string; name: string }
type Connection = {
  company: string | null
  id: string
  environment: string
  key: string
  automatic: boolean
  waiting: boolean
  issuing: boolean
  revoking: boolean
  expiresAt: string | null
  grantExpiresAt: string | null
  lastIssuedAt: string | null
  checkedAt: string | null
  error: string
}
type Overview = {
  system?: boolean
  direct: boolean
  environments: Destination[]
  connections: Connection[]
}

const errors: Record<string, string> = {
  disabled: 'Carbon rotation is disabled on this Phase server.',
  access: 'This action requires an administrator with access to the selected environment.',
  invalid: 'Check the company, secret name and access period.',
  identity:
    'Your sign-in could not be matched to an eligible Carbon employee. Check your company access and MFA policy.',
  occupied: 'A secret already uses this key. Choose another name or environment.',
  bound: 'This connection or destination is already in use. Choose a separate key for each client.',
  edited: 'The secret was edited, moved or deleted outside this integration. Rotation has stopped.',
  denied: 'Carbon refused this connection. It may have expired or been revoked.',
  unavailable: 'Carbon could not be reached. The last published secret is unchanged.',
  conflict: 'Carbon reported a conflicting token. Check the connection before retrying.',
  waiting: 'Waiting for the client to use the new token.',
  expired: 'The token expired. Rotate it while the access period is still open.',
  configuration: 'Ask the operator to verify the configured Carbon server.',
  storage: 'Phase could not finish saving the change. Check the connection before retrying.',
  invalid_reply: 'Carbon returned an unexpected reply. Check the configured server.',
  reauth_required: 'Sign in again to manage this connection.',
  unknown: 'Could not confirm the change. Refresh this page before retrying.',
}

async function request<T = Overview>(
  org: string,
  action: string,
  fields: Record<string, unknown> = {}
): Promise<T> {
  const csrf = await getCsrfToken()
  if (!csrf) throw new Error('reauth_required')
  const enrollment = action === 'companies' || action === 'authorize'
  const path = enrollment ? 'auth/carbon/connect/' : 'auth/carbon/'
  const response = await fetch(`${process.env.NEXT_PUBLIC_BACKEND_API_BASE}/${path}`, {
    method: 'POST',
    credentials: 'include',
    redirect: 'error',
    cache: 'no-store',
    headers: { 'Content-Type': 'application/json', 'X-CSRFToken': csrf },
    body: JSON.stringify({ org, action, ...fields }),
  })
  if (response.status === 401) throw new Error('reauth_required')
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
  const [environmentMode, setEnvironmentMode] = useState(false)
  const [companies, setCompanies] = useState<Company[]>()
  const [attempt, setAttempt] = useState(0)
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
      if (action === 'connect' || action === 'authorize') setAdding(false)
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

  const showForm = adding || data?.connections.length === 0
  const needsLogin = error === 'reauth_required' || (data && !isFresh())
  const discover = !!(
    data?.direct &&
    (!data.system || environmentMode) &&
    data.environments.length &&
    showForm &&
    !needsLogin
  )

  useEffect(() => {
    if (!discover) return
    let current = true
    setCompanies(undefined)
    request<{ companies: Company[] }>(org, 'companies')
      .then((result) => {
        if (current) setCompanies(result.companies)
      })
      .catch((err) => {
        if (current) {
          setCompanies([])
          setError(message(err))
        }
      })
    return () => {
      current = false
    }
  }, [org, discover, attempt])

  function connect(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    const form = event.currentTarget
    const fields = new FormData(form)
    const destination = {
      environment: fields.get('environment'),
      key: fields.get('key'),
      automatic: fields.has('automatic'),
    }
    if (data?.direct) {
      void change('authorize', {
        ...destination,
        company: fields.get('company'),
        days: Number(fields.get('days')),
      })
    } else if (data?.direct === false) {
      const input = form.elements.namedItem('grant') as HTMLInputElement
      const grant = input.value.trim()
      input.value = ''
      void change('connect', { ...destination, grant })
    }
  }

  const navigation = data?.system && (
    <nav aria-label="Carbon credentials" className="flex flex-wrap items-center gap-2">
      <Button
        aria-pressed={!environmentMode}
        variant={environmentMode ? 'ghost' : 'primary'}
        onClick={() => setEnvironmentMode(false)}
      >
        Service tokens
      </Button>
      <Link
        prefetch={false}
        className="rounded-full px-3 py-1 text-xs font-medium hover:underline"
        href="/personal-tokens"
      >
        My personal tokens
      </Link>
      <Button
        aria-pressed={environmentMode}
        variant={environmentMode ? 'primary' : 'ghost'}
        onClick={() => setEnvironmentMode(true)}
      >
        App environments
      </Button>
    </nav>
  )
  if (data?.system && !environmentMode)
    return (
      <section className="max-w-3xl space-y-5 pb-10 text-sm">
        {navigation}
        <CarbonTokens org={org} />
      </section>
    )

  return (
    <section className="max-w-3xl space-y-5 pb-10 text-sm">
      {navigation}
      <header className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h2 className="text-base font-semibold">Carbon personal access tokens</h2>
          <p className="mt-1 text-neutral-500">
            Issue, rotate and revoke your personal tokens here. Each token goes to one private
            environment.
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
      {discover && !companies && <p role="status">Checking company access…</p>}
      {discover && companies?.length === 0 && (
        <div className={panel}>
          {!error && <p>No eligible Carbon company is linked to your sign-in.</p>}
          <div className="flex gap-2">
            <Button
              variant="secondary"
              onClick={() => {
                setError('')
                setAttempt((n) => n + 1)
              }}
            >
              Retry
            </Button>
            {adding && (
              <Button
                variant="secondary"
                onClick={() => {
                  setAdding(false)
                  setError('')
                }}
              >
                Cancel
              </Button>
            )}
          </div>
        </div>
      )}
      {data &&
        !needsLogin &&
        data.environments.length > 0 &&
        showForm &&
        (data.direct === false || !!companies?.length) && (
          <form onSubmit={connect} className={panel}>
            <h3 className="font-semibold">Connect a client</h3>
            {data.direct && companies ? (
              <div className="grid gap-4 sm:grid-cols-2">
                <label>
                  Carbon company
                  <select
                    required
                    name="company"
                    className={field}
                    defaultValue={companies.length === 1 ? companies[0].id : ''}
                  >
                    {companies.length > 1 && (
                      <option disabled value="">
                        Select a company
                      </option>
                    )}
                    {companies.map((company) => (
                      <option key={company.id} value={company.id}>
                        {company.name}
                      </option>
                    ))}
                  </select>
                </label>
                <label>
                  Access period (days)
                  <input
                    name="days"
                    type="number"
                    min={1}
                    max={365}
                    step={1}
                    defaultValue={90}
                    className={field}
                    required
                  />
                </label>
              </div>
            ) : null}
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
            {data.direct === false && (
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
            )}
            {data.direct && (
              <p className="text-neutral-500">
                By issuing a token, you allow Phase to manage this client’s access for the selected
                period. Individual tokens last up to 30 days.
              </p>
            )}
            <p className="text-xs text-amber-700 dark:text-amber-400">
              Anyone who can read this secret can act as you in Carbon. Check the environment’s
              readers and sync targets.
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
          link.expiresAt &&
          link.grantExpiresAt &&
          Date.parse(link.grantExpiresAt) <= Date.parse(link.expiresAt)
        return (
          <article key={link.id} className={panel}>
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div>
                <h3 className="break-all font-mono font-semibold">{link.key}</h3>
                <p className="mt-1 text-neutral-500">
                  {link.company && `${link.company} · `}
                  {target && label(target)}
                </p>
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
                  ['Access ends', link.grantExpiresAt],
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
                To keep access after this period, connect a new token here and switch the client
                before this one expires.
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
                    ? 'Remove this connection and its unchanged secret from Phase? This cannot revoke a token if Carbon refused access.'
                    : 'Revoke the current and previous tokens? The client will immediately lose access.'}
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
