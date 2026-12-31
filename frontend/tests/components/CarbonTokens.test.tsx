import React, { act } from 'react'
import { createRoot, Root } from 'react-dom/client'
import { CarbonTokens } from '@/components/integrations/CarbonTokens'
import CarbonPage from '@/app/[team]/integrations/carbon/page'

jest.mock('@/contexts/organisationContext', () => ({
  organisationContext: require('react').createContext({
    activeOrganisation: { id: 'org', memberId: 'owner' },
  }),
}))
jest.mock('@/apollo/client', () => ({ getCsrfToken: async () => 'csrf' }))
jest.mock('@/components/account/useReauthState', () => ({
  useSessionFresh: () => ({ isFresh: () => true }),
}))
;(
  globalThis as typeof globalThis & { IS_REACT_ACT_ENVIRONMENT?: boolean }
).IS_REACT_ACT_ENVIRONMENT = true

const companies = [{ id: 'shop', name: 'Factory' }]
const personal = { account: 'employee@example.org', connections: [] }
const link = {
  id: 'mine',
  key: 'T3 Code',
  company: 'Factory',
  policy: {},
  readers: [],
  expiresAt: '2090-01-01T00:00:00Z',
  grantExpiresAt: '2090-02-01T00:00:00Z',
}
const linked = { ...personal, connections: [link] }
const client = { id: 'reader', name: 'Agent', lastUsedAt: null }
const withClient = { ...personal, connections: [{ ...link, readers: [client] }] }
const result = (body: object, status = 200) => ({
  ok: status === 200,
  status,
  json: async () => body,
})
const original = globalThis.fetch
const mockFetch = jest.fn()
let host: HTMLDivElement
let root: Root
const byName = (name: string) =>
  Array.from(host.querySelectorAll('button')).find((button) => button.textContent === name)!
const click = async (name: string) => act(async () => byName(name).click())
const input = (name: string) => host.querySelector<HTMLInputElement>(`[name="${name}"]`)!
const change = async (name: string, value: string) =>
  act(async () => {
    input(name).value = value
    input(name).dispatchEvent(new Event('change', { bubbles: true }))
  })
const last = () => JSON.parse(mockFetch.mock.calls.at(-1)[1].body)
beforeEach(() => {
  mockFetch.mockReset()
  globalThis.fetch = mockFetch
  host = document.createElement('div')
  document.body.appendChild(host)
  root = createRoot(host)
})
afterEach(async () => {
  await act(async () => root.unmount())
  host.remove()
  globalThis.fetch = original
})

it('keeps the personal portal independent of vault sessions, apps and service credentials', async () => {
  mockFetch
    .mockResolvedValueOnce(result(personal))
    .mockResolvedValueOnce(result({ companies }))
    .mockResolvedValueOnce(result(linked))
  await act(async () => root.render(<CarbonTokens />))
  expect(host.textContent).toContain(personal.account)
  expect(host.textContent).not.toContain('Service tokens')
  expect(host.textContent).not.toContain('App environments')
  await click('New personal token')
  expect(input('company').value).toBe('shop')
  expect(input('environment')).toBeNull()
  expect(input('rateLimit')).toBeNull()
  input('key').value = link.key
  await click('Issue PAT')
  expect(last()).toEqual({ action: 'issue', key: link.key, company: 'shop', days: 90 })
  expect(byName('Add client')).toBeDefined()
  for (const [url, init] of mockFetch.mock.calls) {
    expect(url).toMatch(/auth\/carbon\/personal\/$/)
    expect(init).toMatchObject({
      cache: 'no-store',
      redirect: 'error',
      method: 'POST',
      headers: { 'X-CSRFToken': 'csrf' },
    })
    expect(init.headers.Authorization).toBeUndefined()
  }
})

it('shows service token controls to the Owner and issues only explicitly selected grants', async () => {
  const page = {
    page: 'production.jobs',
    module: 'Production',
    label: 'Jobs',
    levels: ['View', 'Edit'],
  }
  const grants = [{ page: page.page, level: 'View' }]
  mockFetch
    .mockResolvedValueOnce(
      result({ direct: true, system: true, connections: [], environments: [] })
    )
    .mockResolvedValueOnce(result(personal))
    .mockResolvedValueOnce(result({ companies }))
    .mockResolvedValueOnce(result({ pages: [page], maxRateLimit: 20 }))
    .mockResolvedValueOnce(
      result({ ...personal, connections: [{ ...link, policy: { rateLimit: 16, grants } }] })
    )
  await act(async () => root.render(<CarbonPage />))
  expect(host.querySelector('a[href="/personal-tokens"]')).not.toBeNull()
  expect(byName('Service tokens').getAttribute('aria-pressed')).toBe('true')
  expect(host.textContent).toContain('Carbon system user')
  await click('New service token')
  expect(last()).toEqual({ action: 'options', org: 'org', company: 'shop' })
  expect(byName('Issue service token').disabled).toBe(true)
  input('key').value = 'ERP sync'
  input('rateLimit').value = '16'
  await change('page', page.page)
  await change('level', 'View')
  expect(byName('Issue service token').disabled).toBe(false)
  await click('Issue service token')
  expect(last()).toEqual({
    action: 'issue',
    org: 'org',
    company: 'shop',
    key: 'ERP sync',
    rateLimit: 16,
    grants,
    days: 90,
  })
  expect(mockFetch.mock.calls.at(-1)[0]).toMatch(/auth\/carbon\/system\/$/)
  expect(host.textContent).toContain('production.jobs · View')
  await click('App environments')
  expect(host.textContent).toContain('Create a private app')
})

it('clears selections when the owner changes companies and never defaults to broad rights', async () => {
  const pages = [{ page: 'parts.parts', module: 'Parts', label: 'Parts', levels: ['View'] }]
  mockFetch
    .mockResolvedValueOnce(result(personal))
    .mockResolvedValueOnce(result({ companies: [...companies, { id: 'other', name: 'Other' }] }))
    .mockResolvedValueOnce(result({ pages, maxRateLimit: 20 }))
    .mockResolvedValueOnce(result({ pages: [], maxRateLimit: 1 }))
  await act(async () => root.render(<CarbonTokens org="org" />))
  await click('New service token')
  expect(input('company').value).toBe('')
  await change('company', 'shop')
  await change('page', 'parts.parts')
  await change('level', 'View')
  expect(byName('Issue service token').disabled).toBe(false)
  await change('company', 'other')
  expect(byName('Issue service token').disabled).toBe(true)
  expect(host.textContent).not.toContain('parts.parts')
})

it('shows a client key once, keeps it out of subsequent requests and confirms client removal', async () => {
  const credential = 'synthetic client credential'
  mockFetch
    .mockResolvedValueOnce(result(linked))
    .mockResolvedValueOnce(result({ ...withClient, credential }))
    .mockResolvedValueOnce(result(linked))
  await act(async () => root.render(<CarbonTokens />))
  await click('Add client')
  input('name').value = 'Agent'
  await click('Create client key')
  expect(last()).toEqual({ action: 'addReader', id: 'mine', name: 'Agent' })
  const value = host.querySelector<HTMLInputElement>('[aria-label="Client key"]')!
  expect(value.type).toBe('password')
  expect(value.value === credential).toBe(true)
  expect(host.textContent).toContain('/v1/carbon/token/')
  await click('Done')
  expect(host.querySelector('[aria-label="Client key"]')).toBeNull()
  await click('Remove client')
  expect(mockFetch).toHaveBeenCalledTimes(2)
  await click('Confirm')
  expect(last()).toEqual({ action: 'removeReader', reader: 'reader', id: 'mine' })
  expect(JSON.stringify(mockFetch.mock.calls).includes(credential)).toBe(false)
  expect(byName('Remove client')).toBeUndefined()
})

it('requires an explicit reveal and drops the value on navigation', async () => {
  mockFetch
    .mockResolvedValueOnce(result(withClient))
    .mockResolvedValueOnce(result({ ...withClient, token: 'fixture' }))
  await act(async () => root.render(<CarbonTokens />))
  expect(host.querySelector('[aria-label="Carbon token"]')).toBeNull()
  await click('View token')
  expect(last()).toEqual({ action: 'reveal', id: 'mine' })
  expect(host.querySelector<HTMLInputElement>('[aria-label="Carbon token"]')!.type).toBe('password')
  await act(async () => {
    window.dispatchEvent(new Event('pagehide'))
  })
  expect(host.querySelector('[aria-label="Carbon token"]')).toBeNull()
})

it.each([
  ['owner_login', '/login?callbackUrl='],
  ['reauth_required', '/sso/reauth?rd=%2Fpersonal-tokens'],
])('directs %s to the correct login route', async (code, path) => {
  mockFetch.mockResolvedValueOnce(result({ code }, 401))
  await act(async () => root.render(<CarbonTokens />))
  expect(host.querySelector('a')?.getAttribute('href')).toContain(path)
  expect(byName('New personal token')).toBeUndefined()
})
