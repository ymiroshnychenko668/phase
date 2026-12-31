import React, { act } from 'react'
import { createRoot, type Root } from 'react-dom/client'
import { useApolloClient, useQuery } from '@apollo/client'
import { toast } from 'react-toastify'
import type { ServiceAccountType } from '@/apollo/graphql'
import { ServiceAccountTokens } from '@/app/[team]/access/service-accounts/[account]/_components/ServiceAccountTokens'
import {
  isReadOnlyToken,
  parseKeyNames,
} from '@/app/[team]/access/service-accounts/[account]/_components/ReadOnlyToken'
import { generateSAToken } from '@/utils/crypto/service-accounts'
import { userHasPermission } from '@/utils/access/permissions'

jest.mock('@/graphql/queries/service-accounts/getServiceAccountTokens.gql', () => ({
  GetServiceAccountTokens: 'list',
}))
jest.mock('@/graphql/mutations/service-accounts/createServiceAccountToken.gql', () => ({
  CreateSAToken: 'handler',
}))
jest.mock('@/graphql/mutations/service-accounts/createServerSideServiceAccountToken.gql', () => ({
  CreateServerSideSAToken: 'server',
}))
jest.mock('@/graphql/mutations/service-accounts/deleteServiceAccountToken.gql', () => ({
  DeleteServiceAccountTokenOp: 'delete',
}))
jest.mock('@apollo/client', () => ({
  useApolloClient: jest.fn(),
  useQuery: jest.fn(),
  useMutation: () => [jest.fn(), { loading: false }],
}))
jest.mock('@/contexts/organisationContext', () => ({
  organisationContext: jest
    .requireActual('react')
    .createContext({ activeOrganisation: { id: 'org-1' } }),
}))
jest.mock('@/contexts/keyringContext', () => ({
  KeyringContext: jest.requireActual('react').createContext({ keyring: {} }),
}))
jest.mock('@/utils/access/permissions', () => ({
  userHasPermission: jest.fn(),
  describeAccessBeyondCaller: () => '',
}))
jest.mock('@/utils/crypto', () => ({
  getUserKxPublicKey: jest.fn(),
  getUserKxPrivateKey: jest.fn(),
  decryptAsymmetric: async () => '{}',
}))
jest.mock('@/utils/crypto/service-accounts', () => ({ generateSAToken: jest.fn() }))
jest.mock('@/components/dashboard/CliCommand', () => ({ CliCommand: () => null }))
jest.mock('react-toastify', () => ({ toast: { success: jest.fn(), error: jest.fn() } }))
;(
  globalThis as typeof globalThis & { IS_REACT_ACT_ENVIRONMENT?: boolean }
).IS_REACT_ACT_ENVIRONMENT = true
Element.prototype.getAnimations = () => []

const tokenValue = 'ab'.repeat(32)
const apiToken = `ServiceAccount ${tokenValue}`
const cliToken = `pss_service:v2:${tokenValue}:test-identity:test-share:test-wrap`
const scope = { environmentId: 'env-1', keys: ['Z_KEY', 'A_FIRST', 'TEST_3'] }
const serverVariables = { serviceAccountId: 'sa-1', name: 'reader', expiry: null }
const handlerVariables = {
  ...serverVariables,
  token: tokenValue,
  identityKey: 'test-identity',
  wrappedKeyShare: 'test-share',
  signature: 'test-signature',
}
const account = {
  id: 'sa-1',
  name: 'test-bot',
  handlers: [{ user: { self: false } }],
  serverSideKeyManagementEnabled: true,
  appMemberships: [
    { name: 'Hidden', sseEnabled: false, environments: [{ id: 'env-0', name: 'Private' }] },
    { name: 'App', sseEnabled: true, environments: [null, { id: 'env-1', name: 'Test' }] },
    { name: 'Excluded', sseEnabled: true, environments: [{ id: 'env-3', name: 'Excluded' }] },
  ],
  readTokenEnvironments: [
    { id: 'env-1', name: 'Test', appName: 'App' },
    { id: 'env-2', name: 'Test', appName: 'Team app' },
  ],
}
const serverReply = (readOnly: boolean | undefined, tokenString: string | null = apiToken) => ({
  data: { createServerSideServiceAccountToken: { token: { id: 'made', readOnly }, tokenString } },
})
const handlerReply = (readOnly: boolean) => ({
  data: { createServiceAccountToken: { token: { id: 'made', readOnly } } },
})

const click = async (element: HTMLElement) => act(async () => element.click())
const button = (label: string) =>
  Array.from(document.querySelectorAll('button')).find(
    (item) => item.textContent?.trim() === label
  )!
const radio = (mode: string) => document.querySelector<HTMLInputElement>(`input[value="${mode}"]`)!
const submit = () => document.querySelector<HTMLButtonElement>('button[type="submit"]')!
const submitAnyway = () =>
  act(async () => {
    document
      .querySelector('form')!
      .dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }))
  })
const edit = (id: string, value: string) =>
  act(async () => {
    const field = document.getElementById(id)!
    Object.getOwnPropertyDescriptor(Object.getPrototypeOf(field), 'value')!.set!.call(field, value)
    field.dispatchEvent(
      new Event(field.tagName === 'SELECT' ? 'change' : 'input', { bubbles: true })
    )
  })
const chooseScope = async () => {
  await click(radio('read-only'))
  await edit('token-environment', scope.environmentId)
  await edit('token-key-names', ' Z_KEY, A_FIRST\nTEST_3 ')
}

describe('service account token issuance', () => {
  let container: HTMLDivElement
  let root: Root
  const mutate = jest.fn()
  const copy = jest.fn()
  const createUrl = jest.fn()
  const revokeUrl = jest.fn()
  const render = async (props = {}) =>
    act(async () => {
      const serviceAccount = { ...account, ...props } as unknown as ServiceAccountType
      root.render(<ServiceAccountTokens account={serviceAccount} effectivePermissions="test" />)
    })
  const open = async (route = 'server', props = {}) => {
    await render(route === 'handler' ? { handlers: [{ user: { self: true } }], ...props } : props)
    await click(button('Create token'))
    await edit('name', 'reader')
  }

  beforeEach(() => {
    container = document.createElement('div')
    document.body.appendChild(container)
    root = createRoot(container)
    ;(useApolloClient as jest.Mock).mockReturnValue({ mutate })
    ;(useQuery as jest.Mock).mockReturnValue({ data: { serviceAccounts: [{ tokens: [] }] } })
    jest.mocked(userHasPermission).mockReturnValue(true)
    jest
      .mocked(generateSAToken)
      .mockImplementation(async (_id, _keys, _name, _expiry, secretReadScope) => ({
        pssService: cliToken,
        mutationPayload: { ...handlerVariables, ...(secretReadScope && { secretReadScope }) },
      }))
    createUrl.mockReturnValue('blob:local-file')
    Object.defineProperty(URL, 'createObjectURL', { value: createUrl, configurable: true })
    Object.defineProperty(URL, 'revokeObjectURL', { value: revokeUrl, configurable: true })
    Object.defineProperty(navigator, 'clipboard', {
      value: { writeText: copy },
      configurable: true,
    })
  })

  afterEach(async () => {
    await act(async () => root.unmount())
    container.remove()
    jest.restoreAllMocks()
    jest.resetAllMocks()
  })

  test('does not offer token issuance without the create permission', async () => {
    jest
      .mocked(userHasPermission)
      .mockImplementation((_perms, _resource, action) => action !== 'create')
    await render()
    expect(button('Create token')).toBeUndefined()
  })

  test('requires a handler with keys or server-side key management', async () => {
    await open('server', { serverSideKeyManagementEnabled: false })
    await chooseScope()
    await click(submit())
    expect(generateSAToken).not.toHaveBeenCalled()
    expect(mutate).not.toHaveBeenCalled()
    expect(toast.error).toHaveBeenCalledTimes(1)
  })

  test('offers eligible direct and team environments and rechecks the grant on submit', async () => {
    await open()
    await click(radio('read-only'))
    expect(document.querySelector('label[for="token-key-names"]')?.textContent).toBe(
      'Static key names'
    )
    expect(document.body.textContent).toContain(
      'Read static secrets at the root (/) of one SSE environment'
    )
    expect(document.body.textContent).toContain('No references or dynamic secrets')
    const select = document.querySelector('select')!
    expect(Array.from(select.options, (option) => option.textContent)).toEqual([
      'Choose an environment',
      'App / Test',
      'Team app / Test',
    ])
    expect(select.multiple).toBe(false)
    expect(select.value).toBe('')
    await edit('token-key-names', 'TEST')
    expect(submit().disabled).toBe(true)
    await edit('token-environment', 'env-1')
    expect(submit().disabled).toBe(false)
    await render({ readTokenEnvironments: [account.readTokenEnvironments[1]] })
    expect(select.value).toBe('')
    expect(submit().disabled).toBe(true)
    await submitAnyway()
    expect(mutate).not.toHaveBeenCalled()
  })

  test('allows a team-only environment when there are no direct app memberships', async () => {
    const teamEnvironment = account.readTokenEnvironments[1]
    await open('server', { appMemberships: [], readTokenEnvironments: [teamEnvironment] })
    await click(radio('read-only'))
    await edit('token-environment', teamEnvironment.id)
    await edit('token-key-names', 'TEAM_KEY')
    mutate.mockResolvedValueOnce(serverReply(true))
    await click(submit())
    expect(mutate.mock.calls[0][0].variables.secretReadScope).toEqual({
      environmentId: teamEnvironment.id,
      keys: ['TEAM_KEY'],
    })
  })

  test.each([{ readTokenEnvironments: [] }, { readTokenEnvironments: undefined }])(
    'never falls back to direct SSE memberships when the eligible list is $readTokenEnvironments',
    async (props) => {
      await open('server', props)
      await click(radio('read-only'))
      expect(document.body.textContent).toContain('No SSE environments are available')
      expect(document.querySelector('select')).toBeNull()
      expect(submit().disabled).toBe(true)
      await submitAnyway()
      expect(mutate).not.toHaveBeenCalled()
      await click(radio('standard'))
      expect(submit().disabled).toBe(false)
    }
  )

  test('invalid names cannot produce a mutation even on direct submit', async () => {
    await open()
    await chooseScope()
    for (const invalid of ['', 'ONE, ONE', 'a', 'A/TEST', 'A'.repeat(65)]) {
      await edit('token-key-names', invalid)
      expect(submit().disabled).toBe(true)
      await submitAnyway()
    }
    expect(mutate).not.toHaveBeenCalled()
  })

  test.each(['handler', 'server'])(
    '%s sends only the selected scope and offers a masked API credential once',
    async (route) => {
      await open(route)
      await chooseScope()
      mutate.mockResolvedValueOnce(route === 'handler' ? handlerReply(true) : serverReply(true))
      await click(button('Create read-only token'))

      expect(mutate).toHaveBeenCalledTimes(1)
      expect(mutate).toHaveBeenCalledWith({
        mutation: route,
        variables: {
          ...(route === 'handler' ? handlerVariables : serverVariables),
          secretReadScope: scope,
        },
        refetchQueries: [{ query: 'list', variables: { orgId: 'org-1', id: 'sa-1' } }],
        fetchPolicy: 'no-cache',
        context: { sensitive: true },
      })
      expect(mutate.mock.calls[0][0].variables).not.toHaveProperty('offlineAccess')
      if (route === 'handler')
        expect(generateSAToken).toHaveBeenCalledWith('sa-1', {}, 'reader', null, scope)
      else expect(generateSAToken).not.toHaveBeenCalled()
      expect(document.body.innerHTML).not.toContain(tokenValue)
      expect(document.body.innerHTML).not.toContain('pss_service')
      expect(document.querySelector('[role="tab"]')).toBeNull()
      expect(document.body.textContent).toContain('ServiceAccount ••••')
      expect(copy).not.toHaveBeenCalled()
      expect(createUrl).not.toHaveBeenCalled()
      await click(document.querySelector('button[title="Copy token"]')!)
      expect(copy).toHaveBeenCalledWith(apiToken)
      await click(button('Done'))
      await click(button('Create token'))
      expect(radio('standard').checked).toBe(true)
      expect(document.querySelector('textarea')).toBeNull()
      expect(button('Download token')).toBeUndefined()
      expect(document.querySelector<HTMLInputElement>('#name')!.value).toBe('')
    }
  )

  test('downloads exactly the API credential and a single LF on demand without the clipboard', async () => {
    const link = jest.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => {})
    await open()
    await chooseScope()
    mutate.mockResolvedValueOnce(serverReply(true))
    await click(submit())
    expect(link).not.toHaveBeenCalled()
    expect(createUrl).not.toHaveBeenCalled()
    await click(button('Download token'))
    expect(copy).not.toHaveBeenCalled()
    expect(link).toHaveBeenCalledTimes(1)
    const anchor = link.mock.instances[0] as unknown as HTMLAnchorElement
    expect(anchor.download).toBe('phase-read-only-token.txt')
    expect(anchor.href).toBe('blob:local-file')
    const file: Blob = createUrl.mock.calls[0][0]
    expect(file.type).toBe('text/plain')
    const reader = new FileReader()
    const contents = await new Promise((resolve) => {
      reader.onload = () => resolve(reader.result)
      reader.readAsText(file)
    })
    expect(contents).toBe(apiToken + '\n')
    await new Promise((resolve) => setTimeout(resolve, 0))
    expect(revokeUrl).toHaveBeenCalledWith('blob:local-file')
    expect(document.body.innerHTML).not.toContain(tokenValue)
  })

  test('releases the local URL even when the browser refuses the download', async () => {
    jest.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => {
      throw new Error('download blocked')
    })
    await open()
    await chooseScope()
    mutate.mockResolvedValueOnce(serverReply(true))
    await click(submit())
    await click(button('Download token'))
    await new Promise((resolve) => setTimeout(resolve, 0))
    expect(revokeUrl).toHaveBeenCalledWith('blob:local-file')
    expect(copy).not.toHaveBeenCalled()
    expect(toast.error).toHaveBeenCalledWith(expect.stringContaining('Could not download'))
    expect(button('Download token')).toBeDefined()
  })

  test('blocks a second submit, access changes and dismissal during issuance', async () => {
    let finish!: (value: ReturnType<typeof serverReply>) => void
    mutate.mockReturnValueOnce(
      new Promise((resolve) => {
        finish = resolve
      })
    )
    await open()
    await chooseScope()
    await click(submit())
    expect(submit().disabled).toBe(true)
    await click(radio('standard'))
    await click(document.querySelector('button[title="Close"]')!)
    await submitAnyway()
    expect(radio('read-only').checked).toBe(true)
    expect(mutate).toHaveBeenCalledTimes(1)
    await act(async () => finish(serverReply(true)))
    expect(button('Download token')).toBeDefined()
  })

  test.each(['handler', 'server'])(
    '%s keeps full CLI and API access when the scope is turned off',
    async (route) => {
      await open(route)
      expect(radio('standard').checked).toBe(true)
      await chooseScope()
      await click(radio('standard'))
      mutate.mockResolvedValueOnce(
        route === 'handler' ? handlerReply(false) : serverReply(false, cliToken)
      )
      await click(submit())
      expect(mutate).toHaveBeenCalledTimes(1)
      expect(mutate.mock.calls[0][0].variables).toStrictEqual(
        route === 'handler' ? handlerVariables : serverVariables
      )
      expect(mutate.mock.calls[0][0].variables).not.toHaveProperty('secretReadScope')
      expect(document.body.textContent).toContain(cliToken)
      expect(button('Download token')).toBeUndefined()
      await click(document.querySelectorAll<HTMLElement>('[role="tab"]')[1])
      expect(document.body.textContent).toContain(apiToken)
    }
  )

  test.each([
    ['handler', handlerReply(false)],
    ['server', serverReply(false)],
    ['server', serverReply(undefined)],
    ['server', serverReply(true, cliToken)],
    ['server', serverReply(true, null)],
    ['server', serverReply(true, 'ServiceAccount ' + 'AF'.repeat(32))],
  ] as const)('%s hides and rolls back an unverified token', async (route, reply) => {
    await open(route)
    await chooseScope()
    mutate
      .mockResolvedValueOnce(reply)
      .mockResolvedValueOnce({ data: { deleteServiceAccountToken: { ok: true } } })
    await click(submit())
    expect(mutate).toHaveBeenCalledTimes(2)
    expect(mutate.mock.calls[1][0].mutation).toBe('delete')
    expect(mutate.mock.calls[1][0].variables).toStrictEqual({ id: 'made' })
    expect(document.body.textContent).toContain('The new token was deleted')
    expect(document.body.innerHTML).not.toContain(tokenValue)
    expect(button('Download token')).toBeUndefined()
    expect(toast.success).not.toHaveBeenCalled()
  })

  test('warns if the caller cannot revoke and never falls back to a broader token', async () => {
    jest
      .mocked(userHasPermission)
      .mockImplementation((_permissions, _resource, action) => action !== 'delete')
    await open()
    await chooseScope()
    mutate.mockResolvedValueOnce(serverReply(false, cliToken))
    await click(submit())
    expect(mutate).toHaveBeenCalledTimes(1)
    expect(document.body.textContent).toContain('Read-only access could not be confirmed')
    expect(document.body.innerHTML).not.toContain(tokenValue)
    expect(radio('read-only').checked).toBe(true)
  })

  test('a rejected handler mutation never retries with server keys or echoes the failure', async () => {
    await open('handler')
    await chooseScope()
    mutate.mockRejectedValueOnce(new Error(apiToken))
    await click(submit())
    expect(mutate).toHaveBeenCalledTimes(1)
    expect(mutate.mock.calls[0][0].mutation).toBe('handler')
    expect(document.body.innerHTML).not.toContain(tokenValue)
    expect(document.body.textContent).toContain('Read-only access could not be confirmed')
    expect(toast.success).not.toHaveBeenCalled()
    expect(toast.error).not.toHaveBeenCalled()
  })

  test('labels only read-only tokens and never renders their contents in the list', async () => {
    const tokens = [true, false].map((readOnly, index) => ({
      id: `id-${index}`,
      name: `name-${index}`,
      readOnly,
      createdAt: 1,
      expiresAt: null,
      tokenString: apiToken,
    }))
    ;(useQuery as jest.Mock).mockReturnValue({ data: { serviceAccounts: [{ tokens }] } })
    await render()
    expect(container.textContent?.match(/Read-only API/g)).toHaveLength(1)
    expect(container.textContent).toContain('name-0Read-only API')
    expect(container.innerHTML).not.toContain(tokenValue)
  })
})

test('accepts up to 64 ordered static key names with up to 64 characters each', () => {
  const names = ['A'.repeat(64), ...Array.from({ length: 63 }, (_, i) => `KEY_${i}`)]
  expect(parseKeyNames(names.join(',\r\n'))).toEqual({ keys: names })
  expect(parseKeyNames([...names, 'LAST'].join(',')).error).toBeDefined()
  for (const text of [' ,\n', '_A', '0A', 'A B', 'A-B', 'A.B', '/A', '${A}', 'ß']) {
    expect(parseKeyNames(text).error).toBeDefined()
  }
})

test('requires the exact lower-case API token format', () => {
  expect(isReadOnlyToken(apiToken)).toBe(true)
  for (const text of [
    tokenValue,
    cliToken,
    apiToken + '\n',
    apiToken + '0',
    apiToken.slice(0, -1),
    'ServiceAccount ' + 'AB'.repeat(32),
  ]) {
    expect(isReadOnlyToken(text)).toBe(false)
  }
})
