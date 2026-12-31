import { act } from 'react'
import { createRoot } from 'react-dom/client'
import { PermissionSection } from '@/components/access/PermissionSection'
import { GatewaySsoContext } from '@/contexts/gatewaySsoContext'
;(
  globalThis as typeof globalThis & { IS_REACT_ACT_ENVIRONMENT?: boolean }
).IS_REACT_ACT_ENVIRONMENT = true

test.each([true, false])(
  'filters only the displayed role rows with gateway SSO %s',
  async (gateway) => {
    const container = document.createElement('div')
    document.body.appendChild(container)
    const root = createRoot(container)
    const permissions = { Members: ['read'], SSO: ['read'], SCIM: ['read'] }
    const role = { permissions, app_permissions: {}, agent_permissions: {}, global_access: false }
    const update = jest.fn()
    try {
      await act(async () =>
        root.render(
          <GatewaySsoContext.Provider value={gateway}>
            <PermissionSection
              title="Organisation permissions"
              description="Organisation resources"
              availablePermissions={permissions}
              rolePolicy={role}
              setRolePolicy={update}
              actorPolicy={role}
            />
          </GatewaySsoContext.Provider>
        )
      )
      await act(async () => container.querySelector('button')!.click())
      const rows = container.querySelectorAll('tbody tr')
      expect(rows).toHaveLength(gateway ? 1 : 3)
      expect(rows[0].querySelector('th')?.textContent).toBe('Members')
      expect(Object.keys(permissions)).toEqual(['Members', 'SSO', 'SCIM'])
      expect(update).not.toHaveBeenCalled()
    } finally {
      await act(async () => root.unmount())
      container.remove()
    }
  }
)
