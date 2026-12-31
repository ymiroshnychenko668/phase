/** @jest-environment node */
import { NextRequest } from 'next/server'
import { proxy } from '@/proxy'

const original = process.env.ENABLE_GATEWAY_SSO
const origin = 'https://console.example.org'

afterEach(() => {
  if (original === undefined) delete process.env.ENABLE_GATEWAY_SSO
  else process.env.ENABLE_GATEWAY_SSO = original
})

const visit = (path: string, signedIn = true) => {
  const request = new NextRequest(origin + path)
  if (signedIn) request.cookies.set('sessionid', 'fixture')
  return proxy(request).headers.get('location')
}

test.each(['sso', 'sso/oidc', 'scim', 'scim/logs', 'scim/credentials'])(
  'redirects old %s setup links only behind the gateway',
  (page) => {
    const path = `/My%20Org/access/${page}?returnTo=https://example.org`
    process.env.ENABLE_GATEWAY_SSO = 'false'
    expect(visit(path)).toBeNull()
    process.env.ENABLE_GATEWAY_SSO = 'true'
    expect(visit(path)).toBe(origin + '/My%20Org/access/members')
    expect(new URL(visit(path, false)!).pathname).toBe('/login')
  }
)

test('keeps gateway session routes, personal tokens and other settings intact', () => {
  process.env.ENABLE_GATEWAY_SSO = 'true'
  expect(visit('/personal-tokens', false)).toBeNull()
  for (const path of [
    '/sso/logout',
    '/sso/reauth',
    '/org/access/authentication',
    '/org/apps/id/access/scim',
  ]) {
    expect(visit(path)).toBeNull()
  }
})
