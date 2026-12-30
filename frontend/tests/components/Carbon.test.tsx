import React, { act } from 'react'
import { createRoot, Root } from 'react-dom/client'

jest.mock('@/contexts/organisationContext', () => ({
  organisationContext: require('react').createContext({
    activeOrganisation: { id: 'org', memberId: 'member' },
  }),
}))
jest.mock('@/apollo/client', () => ({ getCsrfToken: async () => 'fixture' }))
let mockFresh = true
jest.mock('@/components/account/useReauthState', () => ({
  useSessionFresh: () => ({ isFresh: () => mockFresh }),
}))

import CarbonPage from '@/app/[team]/integrations/carbon/page'
;(
  globalThis as typeof globalThis & { IS_REACT_ACT_ENVIRONMENT?: boolean }
).IS_REACT_ACT_ENVIRONMENT = true

const destination = { id: 'private', app: 'Assistant', environment: 'Alice' }
const connection = {
  id: 'link',
  environment: 'private',
  key: 'CARBON_PAT',
  automatic: true,
  waiting: false,
  grantExpiresAt: '2030-01-01T00:00:00Z',
  expiresAt: '2029-11-01T00:00:00Z',
}

describe('Carbon personal tokens', () => {
  const original = globalThis.fetch
  let host: HTMLDivElement
  let root: Root
  const fetch = jest.fn()
  function answer(connections: (typeof connection)[]) {
    return { ok: true, json: async () => ({ environments: [destination], connections }) }
  }
  const button = (name: string) =>
    Array.from(host.querySelectorAll('button')).find((item) => item.textContent === name)!
  const submit = async (name: string) => act(async () => button(name).click())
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
    globalThis.fetch = original
  })

  it('keeps the grant out of URLs and rendered results and sends it only for connection', async () => {
    fetch.mockResolvedValueOnce(answer([])).mockResolvedValueOnce(answer([connection]))
    await act(async () => root.render(<CarbonPage />))
    const grant = 'cvrot_' + 'A'.repeat(43)
    const input = host.querySelector<HTMLInputElement>('input[name=grant]')!
    expect(input.type).toBe('password')
    input.value = grant
    host.querySelector('select')!.value = destination.id
    await submit('Issue token')
    const [url, options] = fetch.mock.calls[1]
    expect(url).not.toContain(grant)
    expect(options.cache).toBe('no-store')
    expect(options.redirect).toBe('error')
    expect(options.headers['X-CSRFToken']).toBe('fixture')
    const body = JSON.parse(options.body)
    expect(body.grant === grant).toBe(true)
    expect(body).toMatchObject({
      action: 'connect',
      org: 'org',
      environment: 'private',
      key: 'CARBON_PAT',
      automatic: true,
    })
    expect(input.value).toBe('')
    expect(host.innerHTML).not.toContain(grant)
    fetch.mockResolvedValueOnce(answer([{ ...connection, waiting: true }]))
    await submit('Rotate now')
    expect(JSON.parse(fetch.mock.calls[2][1].body)).toEqual({
      action: 'rotate',
      org: 'org',
      id: 'link',
    })
    expect(button('Rotate now').disabled).toBe(true)
    expect(host.textContent).toContain('Waiting for client')
  })

  it('requires confirmation before revocation and does not repeat issuance after a failure', async () => {
    fetch.mockResolvedValueOnce(answer([connection]))
    await act(async () => root.render(<CarbonPage />))
    await submit('Revoke')
    expect(fetch).toHaveBeenCalledTimes(1)
    await submit('Cancel')
    expect(fetch).toHaveBeenCalledTimes(1)
    await submit('Revoke')
    fetch.mockRejectedValueOnce(new Error('network')).mockResolvedValueOnce(answer([connection]))
    await submit('Revoke access')
    expect(fetch.mock.calls.map(([, args]) => JSON.parse(args.body).action)).toEqual([
      'list',
      'revoke',
      'list',
    ])
    expect(host.querySelector('[role=alert]')?.textContent).toContain('Could not confirm')
  })

  it('asks for fresh authentication before accepting a grant', async () => {
    mockFresh = false
    fetch.mockResolvedValueOnce(answer([]))
    await act(async () => root.render(<CarbonPage />))
    expect(host.querySelector('input[name=grant]')).toBeNull()
    expect(host.querySelector('a')?.textContent).toContain('Sign in')
    expect(fetch).toHaveBeenCalledTimes(1)
  })

  it('offers a fresh sign-in if the server rejects a stale session', async () => {
    fetch.mockResolvedValueOnce(answer([connection]))
    await act(async () => root.render(<CarbonPage />))
    fetch
      .mockResolvedValueOnce({ ok: false, json: async () => ({ code: 'reauth_required' }) })
      .mockResolvedValueOnce(answer([connection]))
    await submit('Rotate now')
    const link = host.querySelector<HTMLAnchorElement>('a')!
    expect(link.pathname).toBe('/login')
    expect(link.search).toBe('?callbackUrl=%2F&reauth=1')
  })
})
