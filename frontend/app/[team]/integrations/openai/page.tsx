'use client'

import { type FormEvent, useContext, useEffect, useRef, useState } from 'react'
import { getCsrfToken } from '@/apollo/client'
import { useSessionFresh } from '@/components/account/useReauthState'
import { Button } from '@/components/common/Button'
import { organisationContext } from '@/contexts/organisationContext'
import { buildReauthUrl } from '@/utils/accountErrors'

type Destination = { id: string; app: string; environment: string }
type Project = { id: string; name: string }
type Connection = {
  id: string
  environment: string
  credentialId: string
  credentialName: string
  key: string
  projectId: string
  projectName: string
  namePrefix: string
  currentSaId: string
  currentKeyId: string
  waiting: boolean
  automatic: boolean
  revoking: boolean
  rotationDays: number
  graceSeconds: number
  nextRotationAt: string | null
  retireAfter: string | null
  lastIssuedAt: string | null
  checkedAt: string | null
  error: string
}
type Overview = {
  environments: Destination[]
  credentials: { id: string; name: string }[]
  connections: Connection[]
}
type Action =
  | 'save_credential'
  | 'projects'
  | 'create'
  | 'rotate'
  | 'check'
  | 'schedule'
  | 'revoke'
  | 'forget'

const errors: Record<string, string> = {
  disabled: 'OpenAI rotation is disabled on this Phase server.',
  access: 'This action requires an administrator with access to the selected environment.',
  invalid: 'Check the project, service account name, secret name and rotation settings.',
  occupied: 'A secret already uses this key. Choose another name or environment.',
  edited: 'The secret was edited, moved or deleted outside this integration. Rotation has stopped.',
  denied: 'OpenAI refused access. Check the Admin API key and project permissions.',
  unavailable:
    'OpenAI could not be reached through the configured Phase gateway. Ask the operator to check egress.',
  configuration: 'Ask the operator to verify the configured OpenAI gateway.',
  invalid_reply: 'OpenAI returned an unexpected reply. Check the configured gateway.',
  not_found:
    'The project or service account could not be found. Check the project and your access.',
  conflict: 'The connection changed. Check its status before retrying.',
  waiting: 'Wait for the previous service account to retire before rotating again.',
  storage: 'Phase could not finish saving the change. Check the connection before retrying.',
  reauth_required: 'Sign in again to manage OpenAI credentials and service accounts.',
  load_failed: 'Could not load OpenAI connections. Try again.',
  discovery_failed: 'Could not load active OpenAI projects. Try again.',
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
  const response = await fetch(`${process.env.NEXT_PUBLIC_BACKEND_API_BASE}/auth/openai/`, {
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
  const lists =
    action === 'projects' ? ['projects'] : ['credentials', 'environments', 'connections']
  if (!lists.every((key) => Array.isArray(result?.[key]))) throw new Error()
  return result
}

export default function OpenAIPage() {
  const { activeOrganisation } = useContext(organisationContext)
  return activeOrganisation ? (
    <OpenAI
      key={`${activeOrganisation.id}:${activeOrganisation.memberId}`}
      org={activeOrganisation.id}
    />
  ) : null
}

function OpenAI({ org }: { org: string }) {
  const { isFresh } = useSessionFresh()
  const [data, setData] = useState<Overview>()
  const [attempt, setAttempt] = useState(0)
  const [error, setError] = useState('')
  const [pending, setPending] = useState<Action>()
  const inFlight = useRef(false)
  const [adding, setAdding] = useState(false)
  const [savingKey, setSavingKey] = useState(false)
  const [selected, setSelected] = useState('')
  const [projects, setProjects] = useState<Project[]>()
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

  function selectCredential(id: string) {
    setSelected(id)
    setProjects(undefined)
    setError('')
  }

  function toggleForm(open: boolean) {
    setAdding(open)
    setSavingKey(false)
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
      if (action === 'projects') {
        setProjects(undefined)
        const result = await request<{ projects: Project[] }>(org, action, fields)
        setProjects(result.projects)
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
      const code = message(err, action === 'projects' ? 'discovery_failed' : 'unknown')
      setError(code)
      // A failed response can follow a successful issue. Refresh metadata without replaying it.
      if (action !== 'projects' && code !== 'reauth_required') {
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
    const input = form.elements.namedItem('adminKey') as HTMLInputElement
    const adminKey = input.value.trim()
    input.value = ''
    void change('save_credential', { name: new FormData(form).get('name'), adminKey })
  }

  function issue(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (!credential || !projects?.length) return
    const fields = new FormData(event.currentTarget)
    void change('create', {
      credential,
      environment: fields.get('environment'),
      key: fields.get('key'),
      projectId: fields.get('projectId'),
      namePrefix: fields.get('namePrefix'),
      rotationDays: Number(fields.get('rotationDays')),
      graceSeconds: Number(fields.get('graceSeconds')),
      automatic: fields.has('automatic'),
    })
  }

  return (
    <section className="max-w-3xl space-y-5 pb-10 text-sm">
      <header className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h2 className="text-base font-semibold">OpenAI service accounts</h2>
          <p className="mt-1 text-neutral-500">
            Issue and rotate project API keys in environments with server-side encryption.
          </p>
        </div>
        {data && !needsLogin && !showForm && (
          <Button disabled={busy} onClick={() => toggleForm(true)}>
            Connect OpenAI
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
            <h3 className="font-semibold">Connect an OpenAI project</h3>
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
          {savingKey || data.credentials.length === 0 ? (
            <form method="post" onSubmit={saveCredential}>
              <fieldset disabled={busy} className="space-y-4">
                <div className="grid gap-4 sm:grid-cols-2">
                  <label>
                    Credential name
                    <input name="name" maxLength={64} required className={field} />
                  </label>
                  <label>
                    OpenAI Admin API key
                    <input
                      name="adminKey"
                      required
                      type="password"
                      autoComplete="new-password"
                      spellCheck={false}
                      className={field + ' ph-no-capture sentry-block'}
                    />
                  </label>
                </div>
                <p className="text-xs text-neutral-500">
                  Phase uses this key to manage service accounts. Only the issued project key goes
                  into the environment.
                </p>
                <div className="flex gap-2">
                  <Button type="submit" isLoading={pending === 'save_credential'}>
                    Save credential
                  </Button>
                  {data.credentials.length > 0 && (
                    <Button type="button" variant="secondary" onClick={() => setSavingKey(false)}>
                      Use saved credential
                    </Button>
                  )}
                </div>
              </fieldset>
            </form>
          ) : (
            <form method="post" onSubmit={issue}>
              <fieldset disabled={busy} className="space-y-4">
                <label className="block">
                  Saved credential
                  <select
                    className={field}
                    name="credential"
                    required
                    value={credential}
                    onChange={(e) => selectCredential(e.target.value)}
                  >
                    <option disabled value="">
                      Select a credential
                    </option>
                    {data.credentials.map((c) => (
                      <option key={c.id} value={c.id}>
                        {c.name}
                      </option>
                    ))}
                  </select>
                </label>
                <div className="flex flex-wrap gap-2">
                  <Button
                    type="button"
                    disabled={!credential || !data.environments.length}
                    isLoading={pending === 'projects'}
                    onClick={() => void change('projects', { credential })}
                  >
                    Load projects
                  </Button>
                  <Button type="button" variant="secondary" onClick={() => setSavingKey(true)}>
                    Add credential
                  </Button>
                </div>
                {projects?.length === 0 && (
                  <p role="status">No active projects found for this credential.</p>
                )}
                {!!projects?.length && (
                  <>
                    <div className="grid gap-4 sm:grid-cols-2">
                      <label>
                        OpenAI project
                        <select
                          className={field}
                          name="projectId"
                          required
                          defaultValue={projects.length === 1 ? projects[0].id : ''}
                        >
                          <option disabled value="">
                            Choose an active project
                          </option>
                          {projects.map((p) => (
                            <option key={p.id} value={p.id}>
                              {p.name}
                            </option>
                          ))}
                        </select>
                      </label>
                      <label>
                        Service account name prefix
                        <input
                          name="namePrefix"
                          className={field}
                          required
                          minLength={2}
                          maxLength={40}
                          pattern="[a-zA-Z0-9_\-]{2,40}"
                          defaultValue="phase-sa"
                        />
                      </label>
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
                          defaultValue="OPENAI_API_KEY"
                        />
                      </label>
                      <label>
                        Rotation interval (days)
                        <input
                          name="rotationDays"
                          className={field}
                          type="number"
                          min={1}
                          max={365}
                          required
                          defaultValue={30}
                        />
                      </label>
                      <label>
                        Grace period (seconds)
                        <input
                          name="graceSeconds"
                          className={field}
                          type="number"
                          min={0}
                          max={604800}
                          required
                          defaultValue={3600}
                        />
                      </label>
                    </div>
                    <label className="flex items-center gap-2">
                      <input type="checkbox" name="automatic" defaultChecked /> Rotate automatically
                    </label>
                    <p className={warning}>
                      Environment readers and sync targets can use the issued API key. Check who has
                      access before you continue.
                    </p>
                    <Button type="submit" isLoading={pending === 'create'}>
                      Issue API key
                    </Button>
                  </>
                )}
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
                  {link.projectName || link.projectId} · {target && label(target)}
                </p>
                <p className="text-xs text-neutral-500">
                  {link.credentialName} · {link.namePrefix}
                </p>
              </div>
              <span className="rounded-md bg-neutral-500/10 px-2 py-1 text-xs">
                {link.revoking
                  ? 'Revocation pending'
                  : link.waiting
                    ? 'Retirement pending'
                    : link.automatic
                      ? `Every ${link.rotationDays} days`
                      : 'Manual'}
              </span>
            </div>
            <dl className="grid gap-3 text-xs sm:grid-cols-2">
              {[
                ['Service account ID', link.currentSaId],
                ['Key ID', link.currentKeyId],
                ['Last issued', date(link.lastIssuedAt)],
                ['Last checked', date(link.checkedAt)],
                ['Next rotation', date(link.nextRotationAt)],
                ['Previous account retires', date(link.retireAfter)],
              ].map(([title, value]) => (
                <div key={title}>
                  <dt className="text-neutral-500">{title}</dt>
                  <dd className="mt-1 break-all">{value || '—'}</dd>
                </div>
              ))}
            </dl>
            {link.error && (
              <p className={warning}>
                {Object.hasOwn(errors, link.error) ? errors[link.error] : errors.unknown}
              </p>
            )}
            {link.waiting && (
              <p>
                Reload the new key in your clients before Phase retires the previous service
                account.
              </p>
            )}
            {needsLogin ? null : confirmation === link.id ? (
              <div className="space-y-3" role="alert">
                <p>
                  {denied
                    ? 'Remove this connection and its unchanged secret from Phase? Revoke any remaining service accounts in OpenAI.'
                    : 'Revoke the current and previous service accounts? Clients using their keys will lose access.'}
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
