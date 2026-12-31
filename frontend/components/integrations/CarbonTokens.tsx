'use client'

import { useEffect, useCallback, useState, type FormEvent } from 'react'
import { getCsrfToken, handleSignout } from '@/apollo/client'
import { Button } from '@/components/common/Button'
import { buildReauthUrl } from '@/utils/accountErrors'

type Company = { id: string; name: string }
type Grant = { page: string; level: string }
type Page = { page: string; module: string; label: string; levels: string[] }
type Options = { pages: Page[]; maxRateLimit: number }
type Reader = { id: string; name: string; lastUsedAt: string | null }
type Link = {
  id: string
  company: string
  key: string
  expiresAt: string | null
  grantExpiresAt: string | null
  lastIssuedAt: string | null
  issuing: boolean
  waiting: boolean
  revoking: boolean
  error: string
  policy: { grants?: Grant[]; rateLimit?: number }
  readers: Reader[]
}
type Overview = { account: string; connections: Link[] }
type Reply = Overview & { credential?: string; token?: string }
type Fields = Record<string, unknown>
type Display = { value: string; client: boolean; id: string }

const messages: Record<string, string> = {
  access: 'This connection is unavailable for your account.',
  disabled: 'The Carbon integration is disabled.',
  invalid: 'Check the name, company, duration and permissions.',
  invalid_reply: 'Carbon returned an unexpected response.',
  identity:
    'Check that this Keycloak account is linked to an active Carbon employee in the selected company.',
  bound: 'This name is already in use. Choose another name.',
  conflict: 'Carbon reported a change. Check the connection before trying again.',
  denied: 'Carbon has withdrawn access. Remove this connection after checking the revocation.',
  expired: 'The token expired. Renew it within the approved access period or issue a new token.',
  waiting: 'The client has not yet used the replacement.',
  unavailable: 'Carbon is unavailable. Try again later.',
  storage: 'Phase could not confirm the change. Check the connection before retrying.',
  reauth_required: 'Sign in again to manage tokens.',
  owner_login: 'Sign in to your Phase account to continue.',
  unknown: 'Phase could not confirm the change. Refresh to check its status.',
}
const errorCode = (err: unknown) =>
  err instanceof Error && Object.hasOwn(messages, err.message) ? err.message : 'unknown'
const formatDate = (date: string | null) => (date ? new Date(date).toLocaleString() : '—')
const field =
  'mt-1 block w-full rounded-md border border-neutral-500/40 bg-white px-3 py-2 text-sm dark:bg-zinc-900'
const card = 'rounded-xl border border-neutral-500/20 bg-white/60 p-4 space-y-4 dark:bg-zinc-900/60'
const base = process.env.NEXT_PUBLIC_BACKEND_API_BASE

async function request<T>(
  org: string | undefined,
  action: string,
  fields: Fields = {}
): Promise<T> {
  const csrf = await getCsrfToken()
  if (!csrf) throw new Error('reauth_required')
  const response = await fetch(`${base}/auth/carbon/${org ? 'system' : 'personal'}/`, {
    method: 'POST',
    credentials: 'include',
    redirect: 'error',
    cache: 'no-store',
    headers: { 'Content-Type': 'application/json', 'X-CSRFToken': csrf },
    body: JSON.stringify({ action, ...(org ? { org } : {}), ...fields }),
  })
  const result = await response.json().catch(() => null)
  if (!response.ok)
    throw new Error(result?.code || (response.status === 401 ? 'reauth_required' : 'unknown'))
  if (!result) throw new Error('unknown')
  return result
}

function IssueForm({
  org,
  busy,
  issue,
  cancel,
  onError,
}: {
  org?: string
  busy: boolean
  issue: (fields: Fields) => void
  cancel: () => void
  onError: (code: string) => void
}) {
  const [companies, setCompanies] = useState<Company[]>()
  const [company, setCompany] = useState('')
  const [options, setOptions] = useState<Options>()
  const [page, setPage] = useState('')
  const [grants, setGrants] = useState<Grant[]>([])
  useEffect(() => {
    let active = true
    request<{ companies: Company[] }>(org, 'companies')
      .then(({ companies }) => {
        if (!active) return
        setCompanies(companies)
        if (companies.length === 1) setCompany(companies[0].id)
      })
      .catch((err) => {
        if (active) {
          setCompanies([])
          onError(errorCode(err))
        }
      })
    return () => {
      active = false
    }
  }, [org, onError])
  useEffect(() => {
    if (!org || !company) return
    let active = true
    request<Options>(org, 'options', { company })
      .then((value) => {
        if (active) setOptions(value)
      })
      .catch((err) => {
        if (active) {
          setOptions({ pages: [], maxRateLimit: 0 })
          onError(errorCode(err))
        }
      })
    return () => {
      active = false
    }
  }, [org, company, onError])
  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    const data = new FormData(event.currentTarget)
    if (!company || (org && !grants.length)) return
    issue({
      company,
      key: String(data.get('key')).trim(),
      days: Number(data.get('days')),
      ...(org ? { rateLimit: Number(data.get('rateLimit')), grants } : {}),
    })
  }
  const pages = options?.pages ?? []
  const choice = pages.find((row) => row.page === page)
  const available = pages.filter((row) => !grants.some((g) => g.page === row.page))
  return (
    <form className={card} onSubmit={submit}>
      <h3 className="font-semibold">{org ? 'New service token' : 'New personal access token'}</h3>
      {!companies ? (
        <p role="status">Checking company access…</p>
      ) : companies.length === 0 ? (
        <p>No eligible Carbon company is linked to this account.</p>
      ) : (
        <>
          <div className="grid gap-3 sm:grid-cols-2">
            <label>
              Company
              <select
                className={field}
                name="company"
                value={company}
                required
                onChange={(e) => {
                  setCompany(e.target.value)
                  setPage('')
                  setOptions(undefined)
                  setGrants([])
                  onError('')
                }}
              >
                <option value="">Choose a company</option>
                {companies.map((c) => (
                  <option key={c.id} value={c.id}>
                    {c.name}
                  </option>
                ))}
              </select>
            </label>
            <label>
              Token name
              <input
                className={field}
                name="key"
                required
                maxLength={48}
                autoComplete="off"
                placeholder={org ? 'ERP sync' : 'T3 Code'}
              />
            </label>
            <label>
              Access period (days)
              <input
                className={field}
                name="days"
                type="number"
                required
                min={1}
                max={365}
                defaultValue={90}
              />
            </label>
            {org && options && options.maxRateLimit > 0 && (
              <label>
                Requests per minute
                <input
                  className={field}
                  name="rateLimit"
                  type="number"
                  required
                  min={1}
                  max={options.maxRateLimit}
                  defaultValue={Math.min(20, options.maxRateLimit)}
                />
              </label>
            )}
          </div>
          {org &&
            company &&
            (!options ? (
              <p role="status">Checking permissions…</p>
            ) : pages.length === 0 ? (
              <p>
                No permissions available. Service tokens require a company owner with API key
                management rights in Carbon.
              </p>
            ) : (
              <fieldset className="space-y-3">
                <legend className="font-medium">Allowed pages</legend>
                <p className="text-xs text-neutral-500">
                  Choose up to 32 pages. The service has no other page access.
                </p>
                {grants.map((g) => (
                  <div className="flex items-center justify-between gap-3" key={g.page}>
                    <span>
                      {g.page} · {g.level}
                    </span>
                    <Button
                      type="button"
                      variant="ghost"
                      onClick={() =>
                        setGrants((current) => current.filter((row) => row.page !== g.page))
                      }
                    >
                      Remove
                    </Button>
                  </div>
                ))}
                {grants.length < 32 && available.length > 0 && (
                  <div className="flex flex-wrap items-end gap-2">
                    <label className="min-w-0 flex-1">
                      Page
                      <select
                        name="page"
                        className={field}
                        value={page}
                        onChange={(e) => setPage(e.target.value)}
                      >
                        <option value="">Choose a page</option>
                        {available.map((p) => (
                          <option key={p.page} value={p.page}>
                            {p.module} / {p.label}
                          </option>
                        ))}
                      </select>
                    </label>
                    <label>
                      Access
                      <select
                        disabled={!choice}
                        name="level"
                        className={field}
                        value=""
                        onChange={(e) => {
                          if (!choice || !e.target.value) return
                          setGrants([...grants, { page, level: e.target.value }])
                          setPage('')
                        }}
                      >
                        <option value="">Add level…</option>
                        {choice?.levels.map((level) => <option key={level}>{level}</option>)}
                      </select>
                    </label>
                  </div>
                )}
              </fieldset>
            ))}
          <p className="text-xs text-neutral-500">
            Phase rotates tokens automatically. Each token lasts up to 30 days. Rotation never
            extends the approved period.
          </p>
        </>
      )}
      <div className="flex gap-2">
        <Button type="submit" isLoading={busy} disabled={!company || !!(org && !grants.length)}>
          {org ? 'Issue service token' : 'Issue PAT'}
        </Button>
        <Button type="button" disabled={busy} variant="secondary" onClick={cancel}>
          Cancel
        </Button>
      </div>
    </form>
  )
}

function Credential({ display, close }: { display: Display; close: () => void }) {
  const [shown, setShown] = useState(false)
  const [status, setStatus] = useState('')
  useEffect(() => {
    const clear = () => close()
    const timer = window.setTimeout(clear, 120000)
    window.addEventListener('pagehide', clear)
    return () => {
      window.clearTimeout(timer)
      window.removeEventListener('pagehide', clear)
    }
  }, [display, close])
  const copy = async () => {
    try {
      await navigator.clipboard.writeText(display.value)
      setStatus('Copied')
    } catch {
      setStatus('Select and copy the value manually.')
    }
  }
  return (
    <div className="space-y-2 rounded-lg border border-emerald-500/40 p-3">
      <p className="font-medium">
        {display.client ? 'Save this client key now. It is shown once.' : 'Current Carbon token'}
      </p>
      {display.client ? (
        <p className="text-xs">
          Use this key as a bearer credential to fetch the current token. Store the key in the
          client’s secure settings.
        </p>
      ) : (
        <p className="text-xs">
          For automatic updates, use Add client. This value changes at rotation.
        </p>
      )}
      <input
        readOnly
        autoComplete="off"
        aria-label={display.client ? 'Client key' : 'Carbon token'}
        type={shown ? 'text' : 'password'}
        value={display.value}
        className={field + ' font-mono'}
        onFocus={(e) => e.target.select()}
      />
      <div className="flex flex-wrap items-center gap-2">
        <Button onClick={copy}>Copy</Button>
        <Button variant="secondary" onClick={() => setShown(!shown)}>
          {shown ? 'Hide' : 'Show'}
        </Button>
        <Button variant="ghost" onClick={close}>
          Done
        </Button>
        <span className="text-xs" role="status">
          {status}
        </span>
      </div>
      <p className="text-xs text-neutral-500">Cleared from this page after two minutes.</p>
    </div>
  )
}

export function PortalSignOut() {
  return (
    <Button variant="ghost" onClick={() => void handleSignout('/sso/logout')}>
      Sign out
    </Button>
  )
}

export function CarbonTokens({ org }: { org?: string }) {
  const [data, setData] = useState<Overview>()
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)
  const [adding, setAdding] = useState(false)
  const [editing, setEditing] = useState('')
  const [confirm, setConfirm] = useState('')
  const [display, setDisplay] = useState<Display>()
  const clearDisplay = useCallback(() => setDisplay(undefined), [])
  const [reload, setReload] = useState(0)
  useEffect(() => {
    let active = true
    request<Overview>(org, 'list')
      .then((result) => {
        if (active) setData(result)
      })
      .catch((err) => {
        if (active) setError(errorCode(err))
      })
    return () => {
      active = false
    }
  }, [org, reload])
  const login = error === 'owner_login' || error === 'reauth_required'
  async function change(action: string, fields: Fields) {
    if (busy) return
    setDisplay(undefined)
    setError('')
    setBusy(true)
    setConfirm('')
    try {
      const { credential, token, account, connections } = await request<Reply>(org, action, fields)
      setData({ account, connections })
      if (action === 'issue') setAdding(false)
      setEditing('')
      if (credential || token)
        setDisplay({ id: String(fields.id), client: !!credential, value: credential || token! })
    } catch (err) {
      const code = errorCode(err)
      setError(code)
      if (['unknown', 'storage', 'unavailable', 'denied', 'conflict'].includes(code))
        setReload((current) => current + 1)
    } finally {
      setBusy(false)
    }
  }
  function remove(id: string, reader?: Reader, forget = false) {
    const target = reader?.id ?? id
    const label = forget ? 'Remove connection' : reader ? 'Remove client' : 'Revoke'
    if (confirm !== target)
      return (
        <Button
          variant="textWarning"
          disabled={busy}
          onClick={() => {
            setDisplay(undefined)
            setConfirm(target)
          }}
        >
          {label}
        </Button>
      )
    return (
      <div className="space-y-2">
        <p className="text-xs">
          {reader
            ? 'This client will lose future reads. A token already fetched can still work until expiry or revocation.'
            : forget
              ? 'Removes the local connection and all client keys. Confirm Carbon access was revoked first.'
              : 'Revoke both token versions and remove all client keys?'}
        </p>
        <div className="flex gap-2">
          <Button
            variant="danger"
            disabled={busy}
            onClick={() =>
              void change(
                reader ? 'removeReader' : forget ? 'forget' : 'revoke',
                reader ? { id, reader: reader.id } : { id }
              )
            }
          >
            Confirm
          </Button>
          <Button variant="secondary" onClick={() => setConfirm('')}>
            Cancel
          </Button>
        </div>
      </div>
    )
  }
  return (
    <section className="space-y-5">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="max-w-lg space-y-1">
          <h2 className="text-lg font-semibold">
            {org ? 'Carbon service tokens' : 'My personal access tokens'}
          </h2>
          <p className="text-neutral-600 dark:text-neutral-400">
            {org
              ? 'Owner only. Requests run as the Carbon system user with the permissions you select.'
              : 'Carbon records actions in your name. Only you and clients you authorize can read these tokens.'}
          </p>
          {data && <p className="text-xs text-neutral-500">{data.account}</p>}
        </div>
        {data && !adding && !login && (
          <Button
            disabled={busy}
            onClick={() => {
              setAdding(true)
              setEditing('')
              setError('')
              setDisplay(undefined)
            }}
          >
            {org ? 'New service token' : 'New personal token'}
          </Button>
        )}
      </div>
      {error && (
        <div className="space-x-2 rounded-lg border border-amber-500/40 p-3" role="alert">
          <span>{messages[error]}</span>
          {login ? (
            <a
              className="underline"
              href={
                org || error === 'owner_login'
                  ? buildReauthUrl(window.location.pathname)
                  : '/sso/reauth?rd=%2Fpersonal-tokens'
              }
            >
              Sign in
            </a>
          ) : (
            <Button
              variant="text"
              onClick={() => {
                setError('')
                setReload((current) => current + 1)
              }}
            >
              Refresh
            </Button>
          )}
        </div>
      )}
      {!data && !error && <p role="status">Loading tokens…</p>}
      {adding && !login && (
        <IssueForm
          org={org}
          busy={busy}
          onError={setError}
          issue={(fields) => void change('issue', fields)}
          cancel={() => {
            setAdding(false)
            setError('')
          }}
        />
      )}
      {data && !login && !adding && !data.connections.length && (
        <div className={card}>
          <p>{org ? 'No service tokens yet.' : 'You have no personal tokens yet.'}</p>
          <p className="text-xs text-neutral-500">
            After issuing a token, use Add client to give an application or agent access across
            rotations. Each client can be removed separately.
          </p>
        </div>
      )}
      {!login &&
        data?.connections.map((link) => {
          const usable =
            !!link.expiresAt &&
            new Date(link.expiresAt).getTime() > Date.now() &&
            !link.revoking &&
            link.error !== 'denied'
          const active = display?.id === link.id
          return (
            <article key={link.id} className={card}>
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="min-w-0">
                  <h3 className="break-words font-semibold">{link.key}</h3>
                  <p className="text-xs text-neutral-500">{link.company}</p>
                </div>
                <span className="text-xs font-medium">
                  {link.revoking
                    ? 'Revoking'
                    : link.issuing
                      ? 'Issuing'
                      : link.waiting
                        ? 'Waiting for client'
                        : usable
                          ? 'Automatic rotation'
                          : 'Inactive'}
                </span>
              </div>
              {org && link.policy.grants && (
                <div className="flex flex-wrap gap-2 text-xs">
                  {link.policy.grants.map((grant) => (
                    <span
                      className="rounded border border-neutral-500/25 px-2 py-1"
                      key={grant.page}
                    >
                      {grant.page} · {grant.level}
                    </span>
                  ))}
                  <span className="p-1">{link.policy.rateLimit} requests/min</span>
                </div>
              )}
              <dl className="grid gap-3 text-xs sm:grid-cols-2">
                <div>
                  <dt className="text-neutral-500">Current token expires</dt>
                  <dd>{formatDate(link.expiresAt)}</dd>
                </div>
                <div>
                  <dt className="text-neutral-500">Access ends</dt>
                  <dd>{formatDate(link.grantExpiresAt)}</dd>
                </div>
              </dl>
              {link.waiting && (
                <p className="text-xs">
                  The previous token is retired after Carbon accepts a request with the new token or
                  the previous token expires.
                </p>
              )}
              {link.error && <p role="alert">{messages[link.error] || messages.unknown}</p>}
              <div className="flex flex-wrap items-center gap-2">
                {usable && (
                  <>
                    <Button
                      disabled={busy}
                      onClick={() => {
                        setEditing(link.id)
                        setAdding(false)
                        setDisplay(undefined)
                      }}
                    >
                      Add client
                    </Button>
                    <Button
                      variant="secondary"
                      disabled={busy}
                      onClick={() => void change('reveal', { id: link.id })}
                    >
                      View token
                    </Button>
                  </>
                )}
                {!link.revoking && link.error !== 'denied' && (
                  <Button
                    variant="secondary"
                    disabled={busy || link.waiting || link.issuing}
                    onClick={() => void change('rotate', { id: link.id })}
                  >
                    Rotate now
                  </Button>
                )}
                <Button
                  variant="ghost"
                  disabled={busy}
                  onClick={() => void change('check', { id: link.id })}
                >
                  Check status
                </Button>
                {remove(link.id, undefined, link.error === 'denied')}
              </div>
              {editing === link.id && (
                <form
                  className="flex flex-wrap items-end gap-3"
                  onSubmit={(e) => {
                    e.preventDefault()
                    const name = String(new FormData(e.currentTarget).get('name')).trim()
                    if (name) void change('addReader', { id: link.id, name })
                  }}
                >
                  <label className="min-w-0 flex-1">
                    Client name
                    <input
                      name="name"
                      required
                      maxLength={64}
                      autoComplete="off"
                      className={field}
                      placeholder="T3 Code, CAD agent…"
                    />
                  </label>
                  <Button type="submit" isLoading={busy}>
                    Create client key
                  </Button>
                  <Button
                    variant="secondary"
                    type="button"
                    disabled={busy}
                    onClick={() => setEditing('')}
                  >
                    Cancel
                  </Button>
                </form>
              )}
              {active && display && <Credential display={display} close={clearDisplay} />}
              {link.readers.length > 0 && (
                <div className="space-y-2 border-t border-neutral-500/20 pt-3">
                  <h4 className="font-medium">Clients</h4>
                  {link.readers.map((reader) => (
                    <div
                      key={reader.id}
                      className="flex flex-wrap items-center justify-between gap-2 text-xs"
                    >
                      <span className="break-all">{reader.name}</span>
                      <span className="text-neutral-500">
                        {reader.lastUsedAt
                          ? 'Last read ' + formatDate(reader.lastUsedAt)
                          : 'Never used'}
                      </span>
                      {remove(link.id, reader)}
                    </div>
                  ))}
                  <p className="text-xs text-neutral-500">
                    Fetch the current token with the client key in the Authorization header. Refresh
                    on startup and after rotation.
                  </p>
                  <code className="block break-all text-xs">
                    GET {base}/v1/carbon/token/
                    <br />
                    Authorization: Bearer &lt;client key&gt;
                  </code>
                </div>
              )}
            </article>
          )
        })}
    </section>
  )
}
