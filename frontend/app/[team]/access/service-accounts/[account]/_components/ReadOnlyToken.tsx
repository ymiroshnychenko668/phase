import { FaDownload } from 'react-icons/fa'
import { toast } from 'react-toastify'
import { Alert } from '@/components/common/Alert'
import { Button } from '@/components/common/Button'
import CopyButton from '@/components/common/CopyButton'

export const parseKeyNames = (input: string) => {
  const keys = input
    .split(/[,\r\n]/)
    .map((name) => name.trim())
    .filter(Boolean)

  if (keys.length < 1 || keys.length > 64) return { error: 'Enter 1 to 64 key names.' }
  if (keys.some((key) => !/^[A-Z][A-Z0-9_]{0,63}$/.test(key))) {
    return {
      error: 'Start each name with A–Z. Use only A–Z, 0–9 and _ (up to 64 characters).',
    }
  }
  if (new Set(keys).size !== keys.length) return { error: 'Remove duplicate key names.' }
  return { keys }
}

export type ReadScopeDraft = { environmentId: string; keyNames: string }

export const TokenAccessFields = ({
  draft,
  environments,
  keyError,
  onChange,
}: {
  draft: ReadScopeDraft | null
  environments: Map<string, string>
  keyError?: string
  onChange: (draft: ReadScopeDraft | null) => void
}) => {
  const readOnly = draft !== null
  const { environmentId = '', keyNames = '' } = draft ?? {}
  return (
    <>
      <fieldset>
        <legend className="text-neutral-500 text-xs mb-2">Token access</legend>
        <div className="flex flex-wrap gap-x-5 gap-y-2 text-sm">
          <label className="inline-flex items-center gap-2 cursor-pointer">
            <input
              className="custom accent-emerald-600 focus-visible:ring-2"
              type="radio"
              name="tokenAccess"
              value="standard"
              checked={!readOnly}
              onChange={() => onChange(null)}
            />
            Full account access
          </label>
          <label className="inline-flex items-center gap-2 cursor-pointer">
            <input
              className="custom accent-emerald-600 focus-visible:ring-2"
              type="radio"
              name="tokenAccess"
              value="read-only"
              checked={readOnly}
              onChange={() => onChange({ environmentId: '', keyNames: '' })}
            />
            Read-only API
          </label>
        </div>
        <p className="mt-2 text-xs text-neutral-500">
          {readOnly
            ? 'Read static secrets at the root (/) of one SSE environment. No references or dynamic secrets.'
            : 'Use the CLI, SDK, Kubernetes or API with all permissions of this service account.'}
        </p>
      </fieldset>

      {readOnly &&
        (environments.size === 0 ? (
          <Alert variant="warning" size="sm">
            No SSE environments are available for read-only tokens on this service account.
          </Alert>
        ) : (
          <div className="space-y-4 ph-no-capture">
            <div>
              <label className="block text-neutral-500 text-xs mb-2" htmlFor="token-environment">
                Environment (SSE)
              </label>
              <select
                id="token-environment"
                className="w-full"
                required
                value={environments.has(environmentId) ? environmentId : ''}
                onChange={(event) => onChange({ environmentId: event.target.value, keyNames })}
              >
                <option value="" disabled>
                  Choose an environment
                </option>
                {Array.from(environments, ([id, label]) => (
                  <option key={id} value={id}>
                    {label}
                  </option>
                ))}
              </select>
            </div>
            <div>
              <label className="block text-neutral-500 text-xs mb-2" htmlFor="token-key-names">
                Static key names
              </label>
              <textarea
                id="token-key-names"
                className="block w-full font-mono ph-no-capture"
                rows={3}
                required
                spellCheck={false}
                autoComplete="off"
                autoCapitalize="none"
                autoCorrect="off"
                aria-describedby={
                  keyNames && keyError ? 'token-key-help token-key-error' : 'token-key-help'
                }
                aria-invalid={!!keyNames && !!keyError}
                value={keyNames}
                placeholder="API_KEY, DATABASE_URL"
                onChange={(event) => onChange({ environmentId, keyNames: event.target.value })}
              />
              <p id="token-key-help" className="mt-1 text-xs text-neutral-500">
                Enter 1–64 unique names, separated by commas or new lines.
              </p>
              {keyNames && keyError && (
                <p
                  id="token-key-error"
                  role="alert"
                  className="mt-1 text-xs text-red-600 dark:text-red-400"
                >
                  {keyError}
                </p>
              )}
            </div>
          </div>
        ))}
    </>
  )
}

export const isReadOnlyToken = (value: unknown): value is string =>
  typeof value === 'string' && /^ServiceAccount [0-9a-f]{64}$/.test(value)

const downloadToken = (token: string) => {
  try {
    const file = new Blob([token, '\n'], { type: 'text/plain' })
    const url = URL.createObjectURL(file)
    try {
      const link = document.createElement('a')
      link.href = url
      link.download = 'phase-read-only-token.txt'
      link.click()
    } finally {
      // Let the browser start reading the file before releasing it.
      window.setTimeout(() => URL.revokeObjectURL(url), 0)
    }
  } catch {
    toast.error('Could not download the token. Try again before closing this dialog.')
  }
}

export const ReadOnlyToken = ({ token, onClose }: { token: string; onClose: () => void }) => (
  <div className="space-y-4 pt-4 ph-no-capture">
    <Alert variant="warning" size="sm">
      Copy or download this token now. You won&apos;t be able to retrieve it after closing this
      dialog. Store the plain-text file securely.
    </Alert>
    <div className="space-y-3 rounded-lg bg-zinc-300/50 dark:bg-zinc-800/50 p-3">
      <div className="text-sm font-medium">Read-only API token</div>
      <div className="flex flex-wrap items-center justify-between gap-3">
        <code className="text-xs text-emerald-700 dark:text-emerald-400">
          ServiceAccount ••••••••
        </code>
        <div className="flex flex-wrap items-center gap-2">
          <CopyButton value={token} title="Copy token" />
          <Button type="button" icon={FaDownload} onClick={() => downloadToken(token)}>
            Download token
          </Button>
        </div>
      </div>
    </div>
    <div className="flex justify-end">
      <Button variant="secondary" type="button" onClick={onClose}>
        Done
      </Button>
    </div>
  </div>
)
