'use client'

import { ThemeProvider } from '@/contexts/themeContext'
import { GatewaySsoContext } from '@/contexts/gatewaySsoContext'
import { UserProvider } from '@/contexts/userContext'
import { ApolloProvider } from '@apollo/client'
import { graphQlClient } from '@/apollo/client'
import { KeyringProvider } from '@/contexts/keyringContext'
import { SidebarProvider } from '@/contexts/sidebarContext'
import { OrganisationProvider } from '@/contexts/organisationContext'
import posthog from 'posthog-js'
import { PostHogProvider } from 'posthog-js/react'
import { initializePostHog } from '@/utils/posthog'
import { isCloudHosted } from '@/utils/appConfig'
import { printConsoleBranding } from '@/utils/console'
import { installPopStateGuard } from '@/utils/navigationGuard'
import { Theme } from '@/utils/theme'
import { useEffect } from 'react'
import { usePathname } from 'next/navigation'

// At load, ahead of the router's own back/forward listener, so a page can hold a step back
installPopStateGuard()

export default function Providers({
  savedTheme,
  gatewaySso,
  children,
}: {
  savedTheme: Theme | null
  gatewaySso: boolean
  children: React.ReactNode
}) {
  const pathname = usePathname()
  useEffect(() => {
    if (isCloudHosted()) {
      initializePostHog()
    }

    printConsoleBranding()
  }, [])

  // Avoid /auth/me, GraphQL and all keyring providers on the PAT-only route.
  if (pathname === '/personal-tokens') {
    return <ThemeProvider savedTheme={savedTheme}>{children}</ThemeProvider>
  }

  return (
    <ThemeProvider savedTheme={savedTheme}>
      <SidebarProvider>
        <UserProvider>
          <ApolloProvider client={graphQlClient}>
            <OrganisationProvider>
              <KeyringProvider>
                <PostHogProvider client={posthog}>
                  <GatewaySsoContext.Provider value={gatewaySso}>
                    {children}
                  </GatewaySsoContext.Provider>
                </PostHogProvider>
              </KeyringProvider>
            </OrganisationProvider>
          </ApolloProvider>
        </UserProvider>
      </SidebarProvider>
    </ThemeProvider>
  )
}
