'use client'

import { type FormEvent, useContext, useEffect, useRef, useState } from 'react'
import { getCsrfToken } from '@/apollo/client'
import { useSessionFresh } from '@/components/account/useReauthState'
import { Button } from '@/components/common/Button'
import { organisationContext } from '@/contexts/organisationContext'
import { buildReauthUrl } from '@/utils/accountErrors'

type Destination = { id: string; app: string; environment: string }
type Target = { id: string; name: string }
type TokenKind = 'project' | 'group' | 'user_pat' | 'self_pat'
type Connection = {
  id: string
  environment: string
  credentialId: string | null
  credentialName: string
  key: string
  tokenKind: TokenKind
  targetId: string
  targetName: string
  tokenName: string
  scopes: string[]
  accessLevel: number | null
  ttlDays: number
  renewBeforeDays: number
  graceSeconds: number
  currentTokenId: string
  waiting: boolean
  automatic: boolean
  revoking: boolean
  expiresAt: string | null
  retireAfter: string | null
  lastIssuedAt: string | null
  checkedAt: string | null
  error: string
}
type Overview = {
  publicOrigin: string
  environments: Destination[]
  credentials: { id: string; name: string; host: string }[]
  connections: Connection[]
}
type Action =
  | 'save_credential'
  | 'targets'
  | 'create'
  | 'rotate'
  | 'check'
  | 'schedule'
  | 'revoke'
  | 'forget'

const kinds = {
  project: 'Project access token',
  group: 'Group access token',
  user_pat: 'User personal access token',
  self_pat: 'Rotate my personal access token',
}
const levels: Record<number, string> = {
  10: 'Guest',
  20: 'Reporter',
  30: 'Developer',
  40: 'Maintainer',
  50: 'Owner',
}
const scopes = [
  'api',
  'read_api',
  'read_user',
  'create_runner',
  'manage_runner',
  'k8s_proxy',
  'self_rotate',
  'read_repository',
  'write_repository',
  'read_registry',
  'write_registry',
  'read_virtual_registry',
  'write_virtual_registry',
  'ai_features',
]
const errors: Record<string, string> = {
  disabled: 'GitLab rotation is disabled on this Phase server.',
  access: 'This action requires an administrator with access to the selected environment.',
  admin_required:
    'Creating tokens for other users requires a GitLab administrator credential. To rotate your own token, choose “Rotate my personal access token”.',
  invalid: 'Check the token, target, scopes, secret name and rotation settings.',
  no_scope: 'Choose at least one scope for the new token.',
  renewal: 'The renewal period must be shorter than the token lifetime.',
  occupied: 'A secret already uses this key. Choose another name or environment.',
  bound: 'This connection or destination is already in use. Choose a separate key for each client.',
  edited: 'The secret was edited, moved or deleted outside this integration. Rotation has stopped.',
  denied: 'GitLab refused access. Check the token, its scopes and your permissions.',
  unavailable: 'GitLab could not be reached. Check the configured Phase gateway and try again.',
  configuration: 'Ask the operator to verify the configured GitLab server.',
  invalid_reply: 'GitLab returned an unexpected reply. Check the configured server.',
  conflict: 'The connection changed. Check its status before retrying.',
  waiting: 'Wait for the previous token to retire before rotating again.',
  expired: 'The GitLab token has expired. Check its status before reconnecting.',
  not_found: 'The GitLab target or token could not be found. Check its status and your access.',
  storage: 'Phase could not finish saving the change. Check the connection before retrying.',
  reauth_required: 'Sign in again to manage GitLab credentials and access tokens.',
  load_failed: 'Could not load GitLab connections. Try again.',
  discovery_failed: 'Could not load eligible GitLab targets. Try again.',
  unknown: 'Could not confirm the change. Refresh this page before retrying.',
}

const message = (err: unknown, fallback = 'unknown') =>
  err instanceof Error && Object.hasOwn(errors, err.message) ? err.message : fallback
const label = (item: Destination) => `${item.app} / ${item.environment}`
const date = (value: string | null) => (value ? new Date(value).toLocaleString() : '—')
const field =
  'mt-1 block w-full rounded-md border border-neutral-500/30 bg-transparent px-3 py-2 text-sm dark:bg-zinc-900'
const panel = 'space-y-4 rounded-lg border border-neutral-500/20 p-4'
const warning = 'text-xs text-amber-700 dark:text-amber-400'

async function request<T = Overview>(
  org: string,
  action: 'list' | Action,
  fields: Record<string, unknown> = {}
): Promise<T> {
  const csrf = await getCsrfToken()
  if (!csrf) throw new Error('reauth_required')
  const response = await fetch(`${process.env.NEXT_PUBLIC_BACKEND_API_BASE}/auth/gitlab/`, {
    method: 'POST',
    credentials: 'include',
    redirect: 'error',
    cache: 'no-store',
    headers: { 'Content-Type': 'application/json', 'X-CSRFToken': csrf },
    body: JSON.stringify({ org, action, ...fields }),
  })
  if (response.status === 401) throw new Error('reauth_required')
  const result = await response.json()
  if (!response.ok || result?.code) throw new Error(result?.code)
  const lists = action === 'targets' ? ['targets'] : ['credentials', 'environments', 'connections']
  if (!lists.every((key) => Array.isArray(result?.[key]))) throw new Error()
  return result
}

export default function GitLabPage() {
  const { activeOrganisation } = useContext(organisationContext)
  return activeOrganisation ? (
    <GitLab
      key={`${activeOrganisation.id}:${activeOrganisation.memberId}`}
      org={activeOrganisation.id}
    />
  ) : null
}

function GitLab({ org }: { org: string }) {
  const { isFresh } = useSessionFresh()
  const [data, setData] = useState<Overview>()
  const [attempt, setAttempt] = useState(0)
  const [error, setError] = useState('')
  const [pending, setPending] = useState<Action>()
  const inFlight = useRef(false)
  const [adding, setAdding] = useState(false)
  const [savingKey, setSavingKey] = useState(false)
  const [selected, setSelected] = useState('')
  const [tokenKind, setTokenKind] = useState<TokenKind>('project')
  const [targets, setTargets] = useState<Target[]>()
  const [confirmation, setConfirmation] = useState('')

  useEffect(() => {
    let current = true
    request(org, 'list')
      .then((result) => {
        if (current) setData(result)
      })
      .catch((err) => {
        if (current) setError(message(err, 'load_failed'))
      })
    return () => {
      current = false
    }
  }, [org, attempt])

  const busy = !!pending
  const needsLogin = error === 'reauth_required' || (!!data && !isFresh())
  const showForm = !needsLogin && (adding || data?.connections.length === 0)
  const credential = selected || (data?.credentials.length === 1 ? data.credentials[0].id : '')
  const self = tokenKind === 'self_pat'
  const addCredential = savingKey || !data?.credentials.length

  function selectCredential(id: string) {
    setSelected(id)
    setTargets(undefined)
    setError('')
  }

  function toggleForm(open: boolean) {
    setAdding(open)
    setSavingKey(false)
    setTokenKind('project')
    setConfirmation('')
    selectCredential('')
  }

  async function change(action: Action, fields: Record<string, unknown>) {
    if (inFlight.current) return
    if (!isFresh()) {
      setError('reauth_required')
      return
    }
    // Guard a second submit even before React disables the controls.
    inFlight.current = true
    setPending(action)
    setError('')
    setConfirmation('')
    try {
      if (action === 'targets') {
        setTargets(undefined)
        const result = await request<{ targets: Target[] }>(org, action, fields)
        setTargets(result.targets)
        return
      }
      const overview = await request(org, action, fields)
      setData(overview)
      if (action === 'save_credential') {
        const saved = overview.credentials.find(
          (c) => !data?.credentials.some((old) => old.id === c.id)
        )
        selectCredential(saved?.id ?? '')
        setSavingKey(false)
      }
      if (action === 'create') toggleForm(false)
    } catch (err) {
      const code = message(err, action === 'targets' ? 'discovery_failed' : 'unknown')
      setError(code)
      // Never replay a write, especially a PAT rotation that may already have invalidated the input.
      if (action !== 'targets' && code !== 'reauth_required') {
        try {
          setData(await request(org, 'list'))
        } catch {
          // Keep the last known metadata and the original error.
        }
      }
    } finally {
      inFlight.current = false
      setPending(undefined)
    }
  }

  function saveCredential(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    const form = event.currentTarget
    const input = form.elements.namedItem('token') as HTMLInputElement
    const token = input.value.trim()
    input.value = ''
    void change('save_credential', { name: new FormData(form).get('name'), token })
  }

  function issue(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    const form = event.currentTarget
    const fields = new FormData(form)
    const destination = {
      environment: fields.get('environment'),
      key: fields.get('key'),
      tokenKind,
      ttlDays: Number(fields.get('ttlDays')),
      renewBeforeDays: Number(fields.get('renewBeforeDays')),
      automatic: fields.has('automatic'),
    }
    if (destination.renewBeforeDays > Math.max(1, destination.ttlDays - 1)) {
      setError('renewal')
      return
    }
    if (self) {
      const input = form.elements.namedItem('selfToken') as HTMLInputElement
      const selfToken = input.value.trim()
      input.value = ''
      void change('create', { ...destination, selfToken })
      return
    }
    if (!credential || !targets?.length) return
    const selectedScopes = fields.getAll('scopes')
    if (!selectedScopes.length) {
      setError('no_scope')
      return
    }
    void change('create', {
      ...destination,
      credential,
      targetId: fields.get('targetId'),
      tokenName: fields.get('tokenName'),
      scopes: selectedScopes,
      accessLevel: tokenKind === 'user_pat' ? null : Number(fields.get('accessLevel')),
      graceSeconds: Number(fields.get('graceSeconds')),
    })
  }

  return (
    <section className="max-w-3xl space-y-5 pb-10 text-sm">
      <header className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h2 className="text-base font-semibold">GitLab access tokens</h2>
          <p className="mt-1 text-neutral-500">
            Issue and rotate tokens in environments with server-side encryption.
          </p>
          {data?.publicOrigin && (
            <p className="mt-1 break-all font-mono text-xs">{data.publicOrigin}</p>
          )}
        </div>
        {data && !needsLogin && !showForm && (
          <Button disabled={busy} onClick={() => toggleForm(true)}>
            Connect GitLab
          </Button>
        )}
      </header>
      {(error || needsLogin) && (
        <div role="alert" className="rounded-md border border-amber-500/40 p-3">
          {needsLogin ? errors.reauth_required : errors[error]}
          {needsLogin ? (
            <a className="ml-2 underline" href={buildReauthUrl(window.location.pathname)}>
              Sign in
            </a>
          ) : (
            !data && (
              <Button
                variant="secondary"
                classString="ml-2"
                onClick={() => {
                  setError('')
                  setAttempt((n) => n + 1)
                }}
              >
                Retry
              </Button>
            )
          )}
        </div>
      )}
      {!data && !error && <p role="status">Loading connections…</p>}
      {data && showForm && (
        <div className={panel}>
          <div className="flex items-center justify-between gap-2">
            <h3 className="font-semibold">Connect a GitLab token</h3>
            {adding && (
              <Button variant="secondary" disabled={busy} onClick={() => toggleForm(false)}>
                Cancel
              </Button>
            )}
          </div>
          {data.environments.length === 0 && (
            <p>
              Create an app with server-side encryption enabled or ask for access to a suitable
              environment.
            </p>
          )}
          <label className="block">
            Token type
            <select
              name="tokenKind"
              className={field}
              value={tokenKind}
              disabled={busy}
              onChange={(e) => {
                setTokenKind(e.target.value as TokenKind)
                setSavingKey(false)
                setTargets(undefined)
                setError('')
              }}
            >
              {Object.entries(kinds).map(([kind, title]) => (
                <option key={kind} value={kind}>
                  {title}
                </option>
              ))}
            </select>
          </label>
          {!self && (
            <>
              <p className="text-xs text-neutral-500">
                You can also use saved GitLab credentials in Syncs → GitLab CI.
              </p>
              {addCredential ? (
                <form method="post" onSubmit={saveCredential}>
                  <fieldset disabled={busy} className="space-y-4">
                    <div className="grid gap-4 sm:grid-cols-2">
                      <label>
                        Credential name
                        <input name="name" maxLength={64} className={field} required />
                      </label>
                      <label>
                        GitLab access token
                        <input
                          name="token"
                          maxLength={8192}
                          required
                          type="password"
                          autoComplete="new-password"
                          spellCheck={false}
                          className={field + ' ph-no-capture sentry-block'}
                        />
                      </label>
                    </div>
                    <div className="flex gap-2">
                      <Button type="submit" isLoading={pending === 'save_credential'}>
                        Save credential
                      </Button>
                      {data.credentials.length > 0 && (
                        <Button
                          type="button"
                          variant="secondary"
                          onClick={() => setSavingKey(false)}
                        >
                          Use saved credential
                        </Button>
                      )}
                    </div>
                  </fieldset>
                </form>
              ) : (
                <>
                  <label className="block">
                    Saved credential
                    <select
                      className={field}
                      name="credential"
                      required
                      disabled={busy}
                      value={credential}
                      onChange={(e) => selectCredential(e.target.value)}
                    >
                      <option disabled value="">
                        Select a credential
                      </option>
                      {data.credentials.map((c) => (
                        <option key={c.id} value={c.id}>
                          {c.name} · {c.host}
                        </option>
                      ))}
                    </select>
                  </label>
                  <div className="flex flex-wrap gap-2">
                    <Button
                      disabled={busy || !credential || !data.environments.length}
                      isLoading={pending === 'targets'}
                      onClick={() => void change('targets', { credential, tokenKind })}
                    >
                      Load targets
                    </Button>
                    <Button variant="secondary" disabled={busy} onClick={() => setSavingKey(true)}>
                      Add credential
                    </Button>
                  </div>
                  {targets?.length === 0 && (
                    <p role="status">
                      No eligible targets found for this credential and token type.
                    </p>
                  )}
                </>
              )}
            </>
          )}
          {data.environments.length > 0 && (self || (!addCredential && !!targets?.length)) && (
            <form method="post" onSubmit={issue} key={tokenKind}>
              <fieldset disabled={busy} className="space-y-4">
                {self ? (
                  <>
                    <p className={warning}>
                      Submitting immediately rotates the pasted personal access token (PAT). The
                      original stops working and Phase stores only its replacement in the selected
                      secret. Update existing clients to use the new token.
                    </p>
                    <label className="block">
                      Personal access token to rotate
                      <input
                        name="selfToken"
                        maxLength={8192}
                        required
                        type="password"
                        autoComplete="new-password"
                        spellCheck={false}
                        className={field + ' ph-no-capture sentry-block'}
                      />
                    </label>
                  </>
                ) : (
                  <>
                    <div className="grid gap-4 sm:grid-cols-2">
                      <label>
                        {tokenKind === 'project'
                          ? 'Project'
                          : tokenKind === 'group'
                            ? 'Group'
                            : 'User'}
                        <select
                          className={field}
                          name="targetId"
                          required
                          defaultValue={targets?.length === 1 ? targets[0].id : ''}
                        >
                          <option disabled value="">
                            Choose a target
                          </option>
                          {targets?.map((target) => (
                            <option key={target.id} value={target.id}>
                              {target.name}
                            </option>
                          ))}
                        </select>
                      </label>
                      <label>
                        Token name
                        <input
                          name="tokenName"
                          className={field}
                          maxLength={128}
                          placeholder="Generated from the secret name"
                        />
                      </label>
                      {tokenKind !== 'user_pat' && (
                        <label>
                          Access level
                          <select name="accessLevel" className={field} defaultValue={40}>
                            {Object.entries(levels).map(([level, title]) => (
                              <option key={level} value={level}>
                                {title}
                              </option>
                            ))}
                          </select>
                        </label>
                      )}
                      <label>
                        Grace period (seconds)
                        <input
                          name="graceSeconds"
                          type="number"
                          min={0}
                          max={604800}
                          className={field}
                          required
                          defaultValue={3600}
                        />
                      </label>
                    </div>
                    <fieldset>
                      <legend className="mb-2">Scopes</legend>
                      <div className="grid gap-2 sm:grid-cols-2 lg:grid-cols-3">
                        {scopes.map((scope) => (
                          <label key={scope} className="flex items-center gap-2 font-mono text-xs">
                            <input
                              type="checkbox"
                              name="scopes"
                              value={scope}
                              defaultChecked={scope === 'read_api'}
                            />{' '}
                            {scope}
                          </label>
                        ))}
                      </div>
                    </fieldset>
                  </>
                )}
                <div className="grid gap-4 sm:grid-cols-2">
                  <label>
                    App and environment
                    <select name="environment" className={field} required defaultValue="">
                      <option disabled value="">
                        Choose an environment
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
                      className={field}
                      required
                      pattern="[A-Z][A-Z0-9_]{0,63}"
                      maxLength={64}
                      defaultValue="GITLAB_TOKEN"
                    />
                  </label>
                  <label>
                    Token lifetime (days)
                    <input
                      name="ttlDays"
                      className={field}
                      type="number"
                      min={1}
                      max={365}
                      required
                      defaultValue={30}
                    />
                  </label>
                  <label>
                    Renew before expiry (days)
                    <input
                      name="renewBeforeDays"
                      className={field}
                      type="number"
                      min={1}
                      max={90}
                      required
                      defaultValue={7}
                    />
                  </label>
                </div>
                <label className="flex items-center gap-2">
                  <input type="checkbox" name="automatic" defaultChecked /> Rotate automatically
                </label>
                <p className={warning}>
                  Environment readers and sync targets can use the issued token. Check who has
                  access before you continue.
                </p>
                <Button type="submit" isLoading={pending === 'create'}>
                  {self ? 'Rotate and store PAT' : 'Issue token'}
                </Button>
              </fieldset>
            </form>
          )}
        </div>
      )}
      {data?.connections.map((link) => {
        const target = data.environments.find((e) => e.id === link.environment)
        const denied = link.error === 'denied'
        const act = (action: 'rotate' | 'check' | 'revoke' | 'forget') =>
          void change(action, { id: link.id })
        return (
          <article className={panel} key={link.id}>
            <div className="flex flex-wrap items-start justify-between gap-2">
              <div className="min-w-0 break-words">
                <h3 className="break-all font-mono font-semibold">{link.key}</h3>
                <p className="mt-1 text-neutral-500">
                  {link.targetName || link.targetId} · {target && label(target)}
                </p>
                <p className="text-xs text-neutral-500">
                  {link.tokenKind === 'self_pat' ? 'Personal access token' : kinds[link.tokenKind]}
                  {link.credentialName && ` · ${link.credentialName}`}
                </p>
              </div>
              <span className="rounded-md bg-neutral-500/10 px-2 py-1 text-xs">
                {link.revoking
                  ? 'Revocation pending'
                  : link.waiting
                    ? 'Retirement pending'
                    : link.automatic
                      ? `Renew ${link.renewBeforeDays} days before expiry`
                      : 'Manual'}
              </span>
            </div>
            <dl className="grid gap-3 text-xs sm:grid-cols-2">
              {[
                ['Token name', link.tokenName],
                ['Token ID', link.currentTokenId],
                ['Access level', link.accessLevel && levels[link.accessLevel]],
                ['Scopes', link.scopes.join(', ')],
                ['Last issued', date(link.lastIssuedAt)],
                ['Last checked', date(link.checkedAt)],
                ['Token expires', date(link.expiresAt)],
                ['Previous token retires', date(link.retireAfter)],
              ].map(([title, value]) => (
                <div key={title}>
                  <dt className="text-neutral-500">{title}</dt>
                  <dd className="mt-1 break-words">{value || '—'}</dd>
                </div>
              ))}
            </dl>
            {link.error && (
              <p className={warning}>
                {Object.hasOwn(errors, link.error) ? errors[link.error] : errors.unknown}
              </p>
            )}
            {link.waiting && (
              <p>Reload the new token in your clients before Phase retires the previous one.</p>
            )}
            {link.tokenKind === 'self_pat' && (
              <p className={warning}>
                Each rotation immediately invalidates the previous personal access token.
              </p>
            )}
            {needsLogin ? null : confirmation === link.id ? (
              <div className="space-y-3" role="alert">
                <p>
                  {denied
                    ? 'Remove this connection and its unchanged secret from Phase? Revoke any remaining tokens in GitLab.'
                    : 'Revoke the current and previous tokens? Clients using them will lose access.'}
                </p>
                <div className="flex gap-2">
                  <Button
                    variant="danger"
                    disabled={busy}
                    onClick={() => act(denied ? 'forget' : 'revoke')}
                  >
                    {denied ? 'Remove from Phase' : 'Revoke access'}
                  </Button>
                  <Button variant="secondary" onClick={() => setConfirmation('')}>
                    Cancel
                  </Button>
                </div>
              </div>
            ) : (
              <div className="flex flex-wrap gap-2">
                <Button
                  disabled={busy || link.waiting || link.revoking || denied}
                  onClick={() => act('rotate')}
                >
                  Rotate now
                </Button>
                <Button variant="secondary" disabled={busy} onClick={() => act('check')}>
                  Check status
                </Button>
                <Button
                  variant="secondary"
                  disabled={busy || link.revoking || denied}
                  onClick={() =>
                    void change('schedule', { id: link.id, automatic: !link.automatic })
                  }
                >
                  {link.automatic ? 'Pause automatic' : 'Resume automatic'}
                </Button>
                <Button
                  variant="textWarning"
                  disabled={busy}
                  onClick={() => setConfirmation(link.id)}
                >
                  {denied ? 'Remove' : 'Revoke'}
                </Button>
              </div>
            )}
          </article>
        )
      })}
    </section>
  )
}
