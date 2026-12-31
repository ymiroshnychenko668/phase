import { NextResponse } from 'next/server'
import type { NextRequest } from 'next/server'

/**
 * Proxy that protects routes by checking for the Django session cookie.
 * Replaces NextAuth's middleware — the Django session is now the single
 * source of truth for authentication state.
 */
export function proxy(request: NextRequest) {
  const gatewaySso = process.env.ENABLE_GATEWAY_SSO === 'true'
  // The personal portal uses a signed gateway access token and no vault session.
  if (request.nextUrl.pathname === '/personal-tokens' && gatewaySso) {
    return NextResponse.next()
  }
  const sessionCookie = request.cookies.get('sessionid')

  if (!sessionCookie) {
    const loginUrl = new URL('/login', request.url)
    const pathname = request.nextUrl.pathname

    // Only add callbackUrl for actual deep links, not the root
    if (pathname !== '/') {
      const fullPath = request.nextUrl.search ? `${pathname}${request.nextUrl.search}` : pathname
      loginUrl.searchParams.set('callbackUrl', fullPath)
    }

    return NextResponse.redirect(loginUrl)
  }

  // Old organisation setup bookmarks should open Access without a second IdP setup.
  if (gatewaySso && (request.method === 'GET' || request.method === 'HEAD')) {
    const [, team, section, page] = request.nextUrl.pathname.split('/')
    if (team && section === 'access' && (page === 'sso' || page === 'scim')) {
      return NextResponse.redirect(new URL(`/${team}/access/members`, request.url))
    }
  }

  return NextResponse.next()
}

export const config = {
  matcher: [
    /*
     * Match all request paths except for the ones starting with:
     * - api (API routes)
     * - _next/static (static files)
     * - _next/image (image optimization files)
     * - favicon.ico (favicon file)
     * - login (login page)
     * - register (registration page)
     * - lockbox (public lockbox viewer)
     */
    '/((?!api|_next/static|_next/image|favicon.ico|favicon.svg|assets|login|signup|register|lockbox|api/health).*)',
  ],
}
