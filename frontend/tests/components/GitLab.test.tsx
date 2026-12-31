import React, { act } from 'react'
import { createRoot, type Root } from 'react-dom/client'
import { getCsrfToken } from '@/apollo/client'
import GitLabPage from '@/app/[team]/integrations/gitlab/page'

jest.mock('@/contexts/organisationContext', () => ({
  organisationContext: require('react').createContext({
    activeOrganisation: { id: 'org', memberId: 'member' },
  }),
}))
jest.mock('@/apollo/client', () => ({ getCsrfToken: jest.fn(async () => 'fixture') }))
let mockFresh = true
jest.mock('@/components/account/useReauthState', () => ({
  useSessionFresh: () => ({ isFresh: () => mockFresh }),
}))
;(
  globalThis as typeof globalThis & { IS_REACT_ACT_ENVIRONMENT?: boolean }
).IS_REACT_ACT_ENVIRONMENT = true

const publicOrigin = 'https://gitlab.example.org'
const destination = { id: 'env', app: 'Build tools', environment: 'Development' }
const credential = { id: 'credential', name: 'Project manager', host: publicOrigin }
const target = { id: '42', name: 'team/project' }
const connection = {
  id: 'link',
  environment: destination.id,
  key: 'GITLAB_TOKEN',
  tokenKind: 'project',
  targetId: target.id,
  targetName: target.name,
  tokenName: 'Build client',
  scopes: ['read_api'],
  credentialId: credential.id,
  credentialName: credential.name,
  accessLevel: 40,
  currentTokenId: '37',
  waiting: false,
  revoking: false,
  automatic: true,
  ttlDays: 30,
  renewBeforeDays: 7,
  graceSeconds: 3600,
  expiresAt: '2030-01-01T00:00:00Z',
  retireAfter: null,
  checkedAt: null,
  lastIssuedAt: null,
  error: '',
}
const overview = (connections: (typeof connection)[] = [], credentials = [credential]) => ({
  publicOrigin,
  environments: [destination],
  credentials,
  connections,
})
const answer = (payload: unknown, status = 200) => ({
  ok: status === 200,
  status,
  json: async () => payload,
})
const originalFetch = globalThis.fetch
const fetch = jest.fn()
let host: HTMLDivElement
let root: Root
const input = (name: string) => host.querySelector<HTMLInputElement>(`input[name="${name}"]`)!
const select = (name: string) => host.querySelector<HTMLSelectElement>(`select[name="${name}"]`)!
const choose = (name: string, value: string) =>
  act(async () => {
    const item = select(name)
    item.value = value
    item.dispatchEvent(new Event('change', { bubbles: true }))
  })
const button = (text: string) =>
  Array.from(host.querySelectorAll('button')).find((b) => b.textContent === text)!
const click = (text: string) => act(async () => button(text).click())
const body = (index: number) => JSON.parse(fetch.mock.calls[index][1].body)
const alert = () => host.querySelector('[role=alert]')?.textContent
const render = () => act(async () => root.render(<GitLabPage />))

beforeEach(() => {
  mockFresh = true
  fetch.mockReset()
  globalThis.fetch = fetch
  host = document.createElement('div')
  document.body.appendChild(host)
  root = createRoot(host)
})
afterEach(async () => {
  await act(async () => root.unmount())
  host.remove()
  globalThis.fetch = originalFetch
  jest.clearAllMocks()
})

describe('GitLab access tokens', () => {
  it('saves a reusable credential, finds projects and issues a project token with the default scope', async () => {
    fetch
      .mockResolvedValueOnce(answer(overview([], [])))
      .mockResolvedValueOnce(answer(overview()))
      .mockResolvedValueOnce(answer({ targets: [target] }))
      .mockResolvedValueOnce(answer(overview([connection])))
    await render()
    expect(body(0)).toEqual({ org: 'org', action: 'list' })
    expect(host.textContent).toContain(publicOrigin)
    expect(host.textContent).toContain('Syncs → GitLab CI')
    const token = input('token')
    expect(token.type).toBe('password')
    expect(input('name').maxLength).toBe(64)
    input('name').value = credential.name
    token.value = 'token-input'
    await click('Save credential')
    expect(body(1)).toEqual({
      org: 'org',
      action: 'save_credential',
      name: credential.name,
      token: 'token-input',
    })
    expect(token.value).toBe('')
    expect(host.innerHTML).not.toContain('token-input')
    expect(select('credential').value).toBe(credential.id)
    expect(select('tokenKind').value).toBe('project')
    await click('Load targets')
    expect(body(2)).toEqual({
      org: 'org',
      action: 'targets',
      credential: credential.id,
      tokenKind: 'project',
    })
    expect(select('targetId').value).toBe(target.id)
    expect(Array.from(select('accessLevel').options, (o) => o.value)).toEqual([
      '10',
      '20',
      '30',
      '40',
      '50',
    ])
    expect(
      Array.from(
        host.querySelectorAll<HTMLInputElement>('input[name=scopes]'),
        (item) => item.value
      )
    ).toEqual([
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
    ])
    input('tokenName').value = connection.tokenName
    select('environment').value = destination.id
    expect(host.textContent).toContain('readers and sync targets')
    await click('Issue token')
    expect(body(3)).toEqual({
      org: 'org',
      action: 'create',
      credential: credential.id,
      environment: destination.id,
      key: 'GITLAB_TOKEN',
      tokenKind: 'project',
      targetId: target.id,
      tokenName: connection.tokenName,
      scopes: ['read_api'],
      accessLevel: 40,
      ttlDays: 30,
      renewBeforeDays: 7,
      graceSeconds: 3600,
      automatic: true,
    })
    expect(host.querySelector('article')?.textContent).toContain(target.name)
    expect(host.textContent).toContain(connection.tokenName)
    expect(host.textContent).toContain('Maintainer')
    expect(fetch).toHaveBeenCalledTimes(4)
    for (const [url, options] of fetch.mock.calls) {
      expect(url).toBe(`${process.env.NEXT_PUBLIC_BACKEND_API_BASE}/auth/gitlab/`)
      expect(options).toMatchObject({
        method: 'POST',
        credentials: 'include',
        redirect: 'error',
        cache: 'no-store',
        headers: { 'Content-Type': 'application/json', 'X-CSRFToken': 'fixture' },
      })
    }
  })

  it.each([
    { tokenKind: 'group', accessLevel: 30 },
    { tokenKind: 'user_pat', accessLevel: null },
  ])(
    'resets targets on switching to $tokenKind and submits its access level',
    async ({ tokenKind, accessLevel }) => {
      const other = { id: '77', name: 'other' }
      fetch
        .mockResolvedValueOnce(answer(overview()))
        .mockResolvedValueOnce(answer({ targets: [target] }))
        .mockResolvedValueOnce(answer({ targets: [target, other] }))
        .mockResolvedValueOnce(answer(overview([connection])))
      await render()
      await click('Load targets')
      expect(select('targetId').value).toBe(target.id)
      await choose('tokenKind', tokenKind)
      expect(select('targetId')).toBeNull()
      await click('Load targets')
      expect(body(2)).toEqual({
        org: 'org',
        action: 'targets',
        credential: credential.id,
        tokenKind,
      })
      expect(select('targetId').value).toBe('')
      select('targetId').value = other.id
      if (accessLevel === null) expect(select('accessLevel')).toBeNull()
      else select('accessLevel').value = String(accessLevel)
      input('tokenName').value = 'Deployment'
      host.querySelector<HTMLInputElement>('input[value="read_repository"]')!.checked = true
      input('graceSeconds').value = '0'
      input('automatic').checked = false
      select('environment').value = destination.id
      await click('Issue token')
      expect(body(3)).toEqual({
        org: 'org',
        action: 'create',
        tokenKind,
        accessLevel,
        credential: credential.id,
        targetId: other.id,
        tokenName: 'Deployment',
        scopes: ['read_api', 'read_repository'],
        environment: destination.id,
        key: 'GITLAB_TOKEN',
        ttlDays: 30,
        renewBeforeDays: 7,
        graceSeconds: 0,
        automatic: false,
      })
    }
  )

  it('explains administrator access for user PATs and offers self-rotation with an exact payload', async () => {
    fetch
      .mockResolvedValueOnce(answer(overview()))
      .mockResolvedValueOnce(answer({ code: 'admin_required' }, 403))
      .mockResolvedValueOnce(answer(overview([{ ...connection, tokenKind: 'self_pat' }])))
    await render()
    await choose('tokenKind', 'user_pat')
    await click('Load targets')
    expect(alert()).toContain('GitLab administrator credential')
    expect(button('Issue token')).toBeUndefined()
    await choose('tokenKind', 'self_pat')
    expect(alert()).toBeUndefined()
    expect(host.textContent).toContain('immediately rotates')
    expect(host.textContent).toContain('stores only its replacement')
    expect(select('credential')).toBeNull()
    expect(select('targetId')).toBeNull()
    expect(select('accessLevel')).toBeNull()
    expect(input('scopes')).toBeNull()
    expect(input('graceSeconds')).toBeNull()
    const bootstrap = input('selfToken')
    expect(bootstrap.type).toBe('password')
    bootstrap.value = 'bootstrap-input'
    select('environment').value = destination.id
    input('key').value = 'CLIENT_TOKEN'
    input('ttlDays').value = '45'
    input('renewBeforeDays').value = '5'
    input('automatic').checked = false
    await click('Rotate and store PAT')
    expect(body(2)).toEqual({
      org: 'org',
      action: 'create',
      environment: destination.id,
      key: 'CLIENT_TOKEN',
      tokenKind: 'self_pat',
      selfToken: 'bootstrap-input',
      ttlDays: 45,
      renewBeforeDays: 5,
      automatic: false,
    })
    expect(fetch).toHaveBeenCalledTimes(3)
    expect(fetch.mock.calls[2][0]).not.toContain('bootstrap-input')
    expect(bootstrap.value).toBe('')
    expect(host.innerHTML).not.toContain('bootstrap-input')
  })

  it('allows self-rotation with no credentials and never repeats it after a lost response', async () => {
    fetch
      .mockResolvedValueOnce(answer(overview([], [])))
      .mockRejectedValueOnce(new Error('network'))
      .mockResolvedValueOnce(answer(overview([], [])))
    await render()
    await choose('tokenKind', 'self_pat')
    input('selfToken').value = 'bootstrap-input'
    select('environment').value = destination.id
    await click('Rotate and store PAT')
    expect(fetch.mock.calls.map((_, i) => body(i).action)).toEqual(['list', 'create', 'list'])
    expect(alert()).toContain('Could not confirm')
    expect(input('selfToken').value).toBe('')
    expect(host.innerHTML).not.toContain('bootstrap-input')
  })

  it('guards against repeat clicks before the first rotation finishes', async () => {
    let finish!: (reply: ReturnType<typeof answer>) => void
    const pending = new Promise<ReturnType<typeof answer>>((resolve) => {
      finish = resolve
    })
    fetch.mockResolvedValueOnce(answer(overview([connection]))).mockReturnValue(pending)
    await render()
    await act(async () => {
      button('Rotate now').click()
      button('Rotate now').click()
    })
    expect(button('Check status').disabled).toBe(true)
    expect(button('Revoke').disabled).toBe(true)
    await act(async () => finish(answer(overview([connection]))))
    expect(button('Check status').disabled).toBe(false)
    expect(fetch.mock.calls.map((_, i) => body(i).action)).toEqual(['list', 'rotate'])
  })

  it('handles a malformed overview safely and can retry loading it', async () => {
    fetch
      .mockResolvedValueOnce(answer({ detail: 'untrusted detail' }))
      .mockResolvedValueOnce(answer(overview([connection])))
    await render()
    expect(alert()).toContain('Could not load')
    expect(host.innerHTML).not.toContain('untrusted detail')
    await click('Retry')
    expect(host.querySelector('article')?.textContent).toContain(connection.key)
    expect(alert()).toBeUndefined()
  })

  it('rotates, checks, pauses and resumes, then confirms before revoking access', async () => {
    fetch
      .mockResolvedValueOnce(answer(overview([connection])))
      .mockResolvedValueOnce(answer(overview([{ ...connection, waiting: true }])))
      .mockResolvedValueOnce(answer(overview([connection])))
      .mockResolvedValueOnce(answer(overview([{ ...connection, automatic: false }])))
      .mockResolvedValueOnce(answer(overview([connection])))
      .mockResolvedValueOnce(answer(overview()))
    await render()
    await click('Rotate now')
    expect(button('Rotate now').disabled).toBe(true)
    await click('Check status')
    await click('Pause automatic')
    await click('Resume automatic')
    await click('Revoke')
    await click('Cancel')
    await click('Revoke')
    expect(fetch).toHaveBeenCalledTimes(5)
    await click('Revoke access')
    expect(fetch.mock.calls.map((_, i) => body(i)).slice(1)).toEqual([
      { org: 'org', action: 'rotate', id: 'link' },
      { org: 'org', action: 'check', id: 'link' },
      { org: 'org', action: 'schedule', id: 'link', automatic: false },
      { org: 'org', action: 'schedule', id: 'link', automatic: true },
      { org: 'org', action: 'revoke', id: 'link' },
    ])
    expect(host.querySelector('article')).toBeNull()
  })

  it('offers local removal only after a denial and asks for confirmation', async () => {
    fetch
      .mockResolvedValueOnce(answer(overview([{ ...connection, error: 'denied' }])))
      .mockResolvedValueOnce(answer(overview()))
    await render()
    expect(button('Revoke')).toBeUndefined()
    expect(button('Rotate now').disabled).toBe(true)
    await click('Remove')
    expect(fetch).toHaveBeenCalledTimes(1)
    await click('Remove from Phase')
    expect(body(1)).toEqual({ org: 'org', action: 'forget', id: 'link' })
  })

  it('blocks writes and discovery on a stale session or missing CSRF', async () => {
    mockFresh = false
    fetch.mockResolvedValueOnce(answer(overview([], [])))
    await render()
    expect(input('token')).toBeNull()
    expect(host.querySelector('a')?.getAttribute('href')).toContain('reauth=1')
    await act(async () => root.render(null))
    mockFresh = true
    jest.mocked(getCsrfToken).mockResolvedValueOnce('')
    await render()
    expect(host.querySelector('a')?.getAttribute('href')).toContain('reauth=1')
    expect(fetch).toHaveBeenCalledTimes(1)
  })

  it('asks for a fresh sign-in on a server-side authentication failure', async () => {
    fetch
      .mockResolvedValueOnce(answer(overview([connection])))
      .mockResolvedValueOnce(answer({}, 401))
    await render()
    await click('Rotate now')
    expect(host.querySelector('a')?.getAttribute('href')).toContain('reauth=1')
    expect(button('Rotate now')).toBeUndefined()
    expect(fetch).toHaveBeenCalledTimes(2)
  })

  it('shows gateway errors, resets failed target discovery and handles an empty list', async () => {
    fetch
      .mockResolvedValueOnce(answer(overview()))
      .mockResolvedValueOnce(answer({ code: 'unavailable', detail: 'untrusted detail' }, 503))
      .mockResolvedValueOnce(answer({ targets: [] }))
    await render()
    await click('Load targets')
    expect(alert()).toContain('GitLab could not be reached')
    expect(host.innerHTML).not.toContain('untrusted detail')
    await click('Load targets')
    expect(host.textContent).toContain('No eligible targets')
    expect(alert()).toBeUndefined()
  })
})
