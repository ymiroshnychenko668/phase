import { notFound } from 'next/navigation'
import { CarbonTokens, PortalSignOut } from '@/components/integrations/CarbonTokens'

export default function PersonalTokens() {
  if (process.env.ENABLE_GATEWAY_SSO !== 'true') notFound()
  return (
    <main className="mx-auto max-w-3xl space-y-8 px-5 py-8 text-sm text-zinc-900 dark:text-zinc-100">
      <header className="flex items-center justify-between border-b border-neutral-500/20 pb-4">
        <div className="flex items-center gap-3">
          <span className="font-semibold">Phase</span>
          <span className="text-neutral-500">/</span>
          <span>Carbon</span>
        </div>
        <PortalSignOut />
      </header>
      <CarbonTokens />
    </main>
  )
}
