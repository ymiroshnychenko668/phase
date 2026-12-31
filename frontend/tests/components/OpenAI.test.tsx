import React, { act } from 'react'
import { createRoot, type Root } from 'react-dom/client'
import { getCsrfToken } from '@/apollo/client'
import OpenAIPage from '@/app/[team]/integrations/openai/page'
import { CreateProviderCredentials } from '@/components/syncing/CreateProviderCredentials'
import { UpdateProviderCredentials } from '@/components/syncing/UpdateProviderCredentials'

jest.mock('@/contexts/organisationContext', () => ({
  organisationContext: require('react').createContext({
    activeOrganisation: {
      id: 'org',
      memberId: 'member',
      role: {
        permissions: JSON.stringify({
          permissions: { IntegrationCredentials: ['read', 'update'] },
        }),
      },
    },
  }),
}))
jest.mock('@/apollo/client', () => ({ getCsrfToken: jest.fn(async () => 'fixture') }))
let mockFresh = true
jest.mock('@/components/account/useReauthState', () => ({
  useSessionFresh: () => ({ isFresh: () => mockFresh }),
}))

jest.mock('@/graphql/queries/syncing/getProviders.gql', () => 'providers')
jest.mock('@/graphql/queries/syncing/getSavedCredentials.gql', () => 'saved')
jest.mock('@/graphql/queries/syncing/getServerKey.gql', () => 'serverKey')
jest.mock('@/graphql/mutations/syncing/saveNewProviderCreds.gql', () => 'create')
jest.mock('@/graphql/mutations/syncing/updateProviderCreds.gql', () => 'update')
jest.mock('@/graphql/mutations/syncing/validateRotationCredentials.gql', () => 'validate')
const mockSave = jest.fn()
const mockUpdate = jest.fn()
const mockValidate = jest.fn()
jest.mock('@apollo/client', () => ({
  ...jest.requireActual('@apollo/client'),
  useQuery: () => ({ data: { providers: [], serverPublicKey: 'fixture' } }),
  useMutation: (operation: string) => [
    operation === 'create' ? mockSave : operation === 'update' ? mockUpdate : mockValidate,
    { loading: false },
  ],
}))
jest.mock('@/utils/syncing/general', () => ({
  ...jest.requireActual('@/utils/syncing/general'),
  encryptProviderCredentials: async (_provider: unknown, fields: Record<string, string>) =>
    Object.fromEntries(Object.keys(fields).map((key) => [key, 'encrypted'])),
}))
jest.mock('@/components/syncing/ProviderIcon', () => ({ ProviderIcon: () => null }))
jest.mock('@/components/syncing/AWS/SetupAWSAuth', () => ({ SetupAWSAuth: () => null }))
jest.mock('@/components/syncing/GitHub/SetupGhAuth', () => ({ SetupGhAuth: () => null }))
jest.mock('@/components/syncing/GCP/SetupGCPAuth', () => ({ SetupGCPAuth: () => null }))
jest.mock('@/components/syncing/AWS/AWSExternalIdDetails', () => ({
  AWSExternalIdDetails: () => null,
}))
jest.mock('@/components/syncing/DeleteProviderCredentialDialog', () => ({
  DeleteProviderCredentialDialog: () => null,
}))
jest.mock('react-toastify', () => ({ toast: { success: jest.fn() } }))
;(
  globalThis as typeof globalThis & { IS_REACT_ACT_ENVIRONMENT?: boolean }
).IS_REACT_ACT_ENVIRONMENT = true

const destination = { id: 'env', app: 'Assistant', environment: 'Development' }
const credential = { id: 'credential', name: 'Project manager' }
const project = { id: 'project', name: 'Assistant tools' }
const connection = {
  id: 'link',
  environment: destination.id,
  key: 'OPENAI_API_KEY',
  projectId: project.id,
  projectName: project.name,
  namePrefix: 'phase-sa',
  credentialId: credential.id,
  credentialName: credential.name,
  currentSaId: 'account-id',
  currentKeyId: 'key-id',
  waiting: false,
  revoking: false,
  automatic: true,
  rotationDays: 30,
  graceSeconds: 3600,
  nextRotationAt: '2030-01-01T00:00:00Z',
  retireAfter: null,
  checkedAt: null,
  lastIssuedAt: null,
  error: '',
}
const overview = (connections: (typeof connection)[] = [], credentials = [credential]) => ({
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
const render = () => act(async () => root.render(<OpenAIPage />))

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

describe('OpenAI service accounts', () => {
  it('loads the overview, saves an Admin API key, lists projects and issues the project key', async () => {
    fetch
      .mockResolvedValueOnce(answer(overview([], [])))
      .mockResolvedValueOnce(answer(overview()))
      .mockResolvedValueOnce(answer({ projects: [project] }))
      .mockResolvedValueOnce(answer(overview([connection])))
    await render()
    expect(body(0)).toEqual({ org: 'org', action: 'list' })
    const adminKey = input('adminKey')
    expect(adminKey.type).toBe('password')
    expect(input('name').maxLength).toBe(64)
    input('name').value = credential.name
    adminKey.value = 'admin-input'
    await click('Save credential')
    expect(body(1)).toEqual({
      org: 'org',
      action: 'save_credential',
      name: credential.name,
      adminKey: 'admin-input',
    })
    expect(adminKey.value).toBe('')
    expect(host.innerHTML).not.toContain('admin-input')
    expect(select('credential').value).toBe(credential.id)
    await click('Load projects')
    expect(body(2)).toEqual({ org: 'org', action: 'projects', credential: credential.id })
    expect(select('projectId').value).toBe(project.id)
    expect(host.textContent).toContain('readers and sync targets')
    select('environment').value = destination.id
    await click('Issue API key')
    expect(body(3)).toEqual({
      org: 'org',
      action: 'create',
      credential: credential.id,
      environment: destination.id,
      key: 'OPENAI_API_KEY',
      projectId: project.id,
      namePrefix: 'phase-sa',
      rotationDays: 30,
      graceSeconds: 3600,
      automatic: true,
    })
    expect(host.querySelector('article')?.textContent).toContain(project.name)
    expect(host.textContent).toContain(connection.currentSaId)
    expect(host.textContent).toContain(connection.currentKeyId)
    expect(fetch).toHaveBeenCalledTimes(4)
    for (const [url, options] of fetch.mock.calls) {
      expect(url).toBe(`${process.env.NEXT_PUBLIC_BACKEND_API_BASE}/auth/openai/`)
      expect(options).toMatchObject({
        method: 'POST',
        credentials: 'include',
        redirect: 'error',
        cache: 'no-store',
        headers: { 'Content-Type': 'application/json', 'X-CSRFToken': 'fixture' },
      })
    }
  })

  it('clears the project list on credential changes and requires a choice for multiple projects', async () => {
    const other = { id: 'other', name: 'Alternative' }
    fetch
      .mockResolvedValueOnce(answer(overview([], [credential, other])))
      .mockResolvedValueOnce(answer({ projects: [project, other] }))
      .mockResolvedValueOnce(answer({ projects: [] }))
    await render()
    expect(button('Load projects').disabled).toBe(true)
    await choose('credential', credential.id)
    await click('Load projects')
    expect(select('projectId').value).toBe('')
    await choose('credential', other.id)
    expect(select('projectId')).toBeNull()
    await click('Load projects')
    expect(body(2).credential).toBe(other.id)
    expect(host.textContent).toContain('No active projects')
    expect(button('Issue API key')).toBeUndefined()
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

  it('explains a gateway outage without disclosing the response or calling it a rejection', async () => {
    fetch
      .mockResolvedValueOnce(answer(overview()))
      .mockResolvedValueOnce(answer({ code: 'unavailable', detail: 'untrusted detail' }, 503))
    await render()
    await click('Load projects')
    expect(alert()).toContain('OpenAI could not be reached')
    expect(alert()).not.toContain('rejected')
    expect(host.innerHTML).not.toContain('untrusted detail')
    expect(button('Load projects').disabled).toBe(false)
  })

  it('gates writes at click time when the sign-in has expired', async () => {
    fetch.mockResolvedValueOnce(answer(overview([connection])))
    await render()
    mockFresh = false
    await click('Rotate now')
    expect(fetch).toHaveBeenCalledTimes(1)
    expect(host.querySelector('a')?.getAttribute('href')).toContain('reauth=1')
    expect(button('Rotate now')).toBeUndefined()
  })

  it('hides credential entry on reauth_required', async () => {
    fetch
      .mockResolvedValueOnce(answer(overview([], [])))
      .mockResolvedValueOnce(answer({ code: 'reauth_required' }, 401))
    await render()
    input('name').value = credential.name
    input('adminKey').value = 'admin-input'
    await click('Save credential')
    expect(host.querySelector('a')?.getAttribute('href')).toContain('reauth=1')
    expect(input('adminKey')).toBeNull()
    expect(fetch).toHaveBeenCalledTimes(2)
  })

  it('refreshes metadata without repeating a rotation after an ambiguous failure', async () => {
    fetch
      .mockResolvedValueOnce(answer(overview([connection])))
      .mockRejectedValueOnce(new Error('offline'))
      .mockResolvedValueOnce(answer(overview([{ ...connection, waiting: true }])))
    await render()
    await click('Rotate now')
    expect(fetch.mock.calls.map((_, i) => body(i).action)).toEqual(['list', 'rotate', 'list'])
    expect(alert()).toContain('Could not confirm')
    expect(button('Rotate now').disabled).toBe(true)
  })
})

describe('OpenAI credential dialogs', () => {
  const provider = {
    id: 'openai',
    name: 'OpenAI',
    expectedCredentials: ['admin_api_key'],
    optionalCredentials: [],
    nonSensitiveCredentials: [],
    endpointCredentials: [],
    authScheme: 'token',
  }
  const encrypted = JSON.stringify({ admin_api_key: 'encrypted' })
  const onComplete = jest.fn()
  const password = () => host.querySelector<HTMLInputElement>('input[type=password]')!
  const typeInto = (element: HTMLInputElement, value: string) =>
    act(async () => {
      Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value')!.set!.call(
        element,
        value
      )
      element.dispatchEvent(new Event('input', { bubbles: true }))
    })
  async function create(initialProvider = provider) {
    await act(async () =>
      root.render(
        <CreateProviderCredentials initialProvider={initialProvider} onComplete={onComplete} />
      )
    )
    await typeInto(password(), 'admin-input')
    await click('Save')
  }
  const edit = () =>
    act(async () =>
      root.render(
        <UpdateProviderCredentials
          credential={{
            ...credential,
            provider,
            purpose: 'integration',
            revision: 'first',
            updatedAt: '2030-01-01',
            credentials: '{}',
            sealedCredentials: ['admin_api_key'],
          }}
        />
      )
    )
  const signIn = 'Sign in again to validate OpenAI credentials.'
  const offline = 'Could not reach the Phase gateway to validate OpenAI credentials. Try again.'
  const unavailable =
    'OpenAI could not be reached through the configured Phase gateway. Ask the operator to check egress.'
  const denied =
    'The provider rejected these credentials. Verify the OpenAI Admin API key and permissions, then try again.'

  beforeEach(() => {
    const saved = { credential: { id: credential.id, revision: 'next' } }
    mockSave.mockReset().mockResolvedValue({ data: { createProviderCredentials: saved } })
    mockUpdate.mockReset().mockResolvedValue({ data: { updateProviderCredentials: saved } })
    mockValidate
      .mockReset()
      .mockResolvedValue({ data: { validateRotationCredentials: { valid: true } } })
  })

  it('validates the encrypted credentials with CSRF and saves directly after gateway success', async () => {
    fetch.mockResolvedValueOnce(answer({ valid: true }))
    await create()
    expect(host.querySelector<HTMLInputElement>('input[type=text]')?.maxLength).toBe(64)
    expect(fetch).toHaveBeenCalledTimes(1)
    const [url, options] = fetch.mock.calls[0]
    expect(url).toBe(`${process.env.NEXT_PUBLIC_BACKEND_API_BASE}/auth/openai/`)
    expect(options).toMatchObject({
      method: 'POST',
      credentials: 'include',
      redirect: 'error',
      cache: 'no-store',
      headers: { 'Content-Type': 'application/json', 'X-CSRFToken': 'fixture' },
    })
    expect(body(0)).toEqual({ org: 'org', action: 'validate', credentials: encrypted })
    expect(mockValidate).not.toHaveBeenCalled()
    expect(mockSave).toHaveBeenCalledTimes(1)
    expect(mockSave.mock.calls[0][0].variables.credentials).toBe(encrypted)
    expect(onComplete).toHaveBeenCalledTimes(1)
  })

  it('uses GraphQL for an explicitly disabled OpenAI gateway', async () => {
    fetch.mockResolvedValueOnce(answer({ code: 'disabled' }, 404))
    await create()
    expect(mockValidate).toHaveBeenCalledWith({
      variables: { organisationId: 'org', providerId: 'openai', credentials: encrypted },
    })
    expect(mockSave).toHaveBeenCalledTimes(1)
  })

  it.each([
    { status: 401, result: {}, expected: signIn },
    { status: 401, result: { code: 'reauth_required' }, expected: signIn },
    { status: 403, result: { code: 'reauth_required' }, expected: signIn },
    {
      status: 400,
      result: { code: 'invalid' },
      expected: 'Check the format of the OpenAI Admin API key and try again.',
    },
    {
      status: 403,
      result: { code: 'access' },
      expected: 'An organisation owner or admin must validate OpenAI credentials.',
    },
    {
      status: 404,
      result: { code: 'not_found' },
      expected: 'The OpenAI projects endpoint was not found. Check the configured gateway.',
    },
    {
      status: 502,
      result: { code: 'invalid_reply' },
      expected: 'OpenAI returned an unexpected reply. Check the configured gateway.',
    },
    {
      status: 503,
      result: { code: 'storage' },
      expected: 'Phase could not read the credential data. Try again.',
    },
    { status: 503, result: { code: 'unavailable' }, expected: unavailable },
    { status: 503, result: { valid: false }, expected: unavailable },
    { status: 502, result: { code: 'unavailable' }, expected: unavailable },
    { status: 200, result: { valid: false, code: 'denied' }, expected: denied },
    { status: 200, result: { valid: false }, expected: denied },
    { status: 403, result: { code: 'denied' }, expected: denied },
    { status: 200, result: { valid: true, code: 'unexpected' }, expected: offline },
    { status: 404, result: {}, expected: offline },
    { status: 500, result: { code: 'disabled' }, expected: offline },
    { status: 200, result: {}, expected: offline },
  ])(
    'stops on status $status and $result with the right explanation',
    async ({ status, result, expected }) => {
      fetch.mockResolvedValueOnce(answer(result, status))
      await create()
      expect(alert()).toBe(expected)
      expect(mockValidate).not.toHaveBeenCalled()
      expect(mockSave).not.toHaveBeenCalled()
      expect(button('Save').disabled).toBe(false)
    }
  )

  it('requires CSRF before sending any credential', async () => {
    jest.mocked(getCsrfToken).mockResolvedValueOnce('')
    await create()
    expect(alert()).toBe(signIn)
    expect(fetch).not.toHaveBeenCalled()
    expect(mockValidate).not.toHaveBeenCalled()
    expect(mockSave).not.toHaveBeenCalled()
  })

  it('distinguishes a network failure from an invalid key', async () => {
    fetch.mockRejectedValueOnce(new Error('transport detail'))
    await create()
    expect(alert()).toBe(offline)
    expect(mockValidate).not.toHaveBeenCalled()
    expect(mockSave).not.toHaveBeenCalled()
  })

  it('preserves the GraphQL path for LiteLLM and skips rotation validation for other providers', async () => {
    await create({ ...provider, id: 'litellm', name: 'LiteLLM', expectedCredentials: ['api_key'] })
    expect(mockValidate.mock.calls[0][0].variables.providerId).toBe('litellm')
    await act(async () => root.render(null))
    await create({ ...provider, id: 'custom', name: 'Custom', expectedCredentials: ['token'] })
    expect(mockValidate).toHaveBeenCalledTimes(1)
    expect(mockSave).toHaveBeenCalledTimes(2)
    expect(fetch).not.toHaveBeenCalled()
  })

  it('keeps the saved sealed key when it is left blank, then validates a replacement', async () => {
    await edit()
    expect(host.querySelector<HTMLInputElement>('input[type=text]')?.maxLength).toBe(64)
    expect(password().value).toBe('')
    expect(password().placeholder).toContain('•')
    expect(button('Save').disabled).toBe(true)
    await typeInto(password(), 'unused')
    await typeInto(password(), '')
    expect(button('Save').disabled).toBe(true)
    await typeInto(host.querySelector<HTMLInputElement>('input[type=text]')!, 'Renamed')
    await click('Save')
    expect(fetch).not.toHaveBeenCalled()
    expect(mockUpdate.mock.calls[0][0].variables).toEqual({
      credentialId: credential.id,
      name: 'Renamed',
      expectedRevision: 'first',
      credentials: '{}',
    })
    fetch.mockResolvedValueOnce(answer({ valid: true }))
    await typeInto(password(), 'replacement')
    await click('Save')
    expect(body(0)).toEqual({ org: 'org', action: 'validate', credentials: encrypted })
    expect(mockValidate).not.toHaveBeenCalled()
    expect(mockUpdate.mock.calls[1][0].variables).toEqual({
      credentialId: credential.id,
      name: 'Renamed',
      expectedRevision: 'next',
      credentials: encrypted,
    })
    expect(password().value).toBe('')
  })

  it('stops updates on gateway outages and falls back only on disabled', async () => {
    await edit()
    await typeInto(password(), 'replacement')
    fetch
      .mockResolvedValueOnce(answer({}, 503))
      .mockResolvedValueOnce(answer({ code: 'disabled' }, 404))
    await click('Save')
    expect(alert()).toBe(unavailable)
    expect(mockValidate).not.toHaveBeenCalled()
    expect(mockUpdate).not.toHaveBeenCalled()
    await click('Save')
    expect(mockValidate).toHaveBeenCalledTimes(1)
    expect(mockUpdate).toHaveBeenCalledTimes(1)
    expect(alert()).toBeUndefined()
  })
})
