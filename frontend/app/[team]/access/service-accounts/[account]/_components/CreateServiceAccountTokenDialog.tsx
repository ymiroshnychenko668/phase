import type {
  CreateSaTokenMutation,
  CreateSaTokenMutationVariables,
  CreateServerSideSaTokenMutation,
  CreateServerSideSaTokenMutationVariables,
  DeleteServiceAccountTokenOpMutation,
  ServiceAccountTokenType,
  ServiceAccountType,
} from '@/apollo/graphql'
import { Button } from '@/components/common/Button'
import GenericDialog from '@/components/common/GenericDialog'
import {
  compareExpiryOptions,
  ExpiryOptionT,
  humanReadableExpiry,
  tokenExpiryOptions,
} from '@/utils/tokens'
import {
  FormEvent,
  forwardRef,
  Fragment,
  useContext,
  useImperativeHandle,
  useRef,
  useState,
} from 'react'
import { FaCheckCircle, FaCircle, FaExternalLinkSquareAlt } from 'react-icons/fa'
import { GetServiceAccountTokens } from '@/graphql/queries/service-accounts/getServiceAccountTokens.gql'
import { CreateSAToken } from '@/graphql/mutations/service-accounts/createServiceAccountToken.gql'
import { CreateServerSideSAToken } from '@/graphql/mutations/service-accounts/createServerSideServiceAccountToken.gql'
import { DeleteServiceAccountTokenOp } from '@/graphql/mutations/service-accounts/deleteServiceAccountToken.gql'
import { organisationContext } from '@/contexts/organisationContext'
import {
  getUserKxPublicKey,
  getUserKxPrivateKey,
  decryptAsymmetric,
  OrganisationKeyring,
} from '@/utils/crypto'
import { useApolloClient } from '@apollo/client'
import { toast } from 'react-toastify'
import { KeyringContext } from '@/contexts/keyringContext'
import { generateSAToken } from '@/utils/crypto/service-accounts'
import { Alert } from '@/components/common/Alert'
import CopyButton from '@/components/common/CopyButton'
import { CliCommand } from '@/components/dashboard/CliCommand'
import { getApiHost } from '@/utils/appConfig'
import { Tab, RadioGroup } from '@headlessui/react'
import clsx from 'clsx'
import Link from 'next/link'
import { userHasPermission } from '@/utils/access/permissions'
import {
  isReadOnlyToken,
  parseKeyNames,
  ReadOnlyToken,
  type ReadScopeDraft,
  TokenAccessFields,
} from './ReadOnlyToken'

type CreatedToken = { readOnly: true; api: string } | { readOnly: false; cli: string; api: string }

const CreateServiceAccountTokenDialog = forwardRef(
  (
    {
      serviceAccount,
      effectivePermissions,
    }: {
      serviceAccount: ServiceAccountType
      effectivePermissions?: string | null
    },
    ref
  ) => {
    const { activeOrganisation: organisation } = useContext(organisationContext)
    const { keyring } = useContext(KeyringContext)

    const perms = effectivePermissions ?? organisation?.role?.permissions
    const userCanCreateTokens = userHasPermission(perms, 'ServiceAccountTokens', 'create')

    const serviceAccountHandler = serviceAccount.handlers?.find(
      (handler) => handler?.user.self === true
    )

    const dialogRef = useRef<{ openModal: () => void; closeModal: () => void }>(null)

    const [name, setName] = useState<string>('')
    const [expiry, setExpiry] = useState<ExpiryOptionT>(tokenExpiryOptions[0])

    const [readDraft, setReadDraft] = useState<ReadScopeDraft | null>(null)
    const readOnly = readDraft !== null
    const [created, setCreated] = useState<CreatedToken>()
    const [createPending, setCreatePending] = useState(false)
    const [creationError, setCreationError] = useState('')
    const client = useApolloClient()

    // Only the server's list includes eligible team grants and excludes ineligible direct grants.
    const environments = new Map<string, string>()
    for (const env of serviceAccount.readTokenEnvironments ?? []) {
      if (env?.id) environments.set(env.id, `${env.appName} / ${env.name}`)
    }
    const { keys, error: keyError } = parseKeyNames(readDraft?.keyNames ?? '')
    const secretReadScope =
      readDraft && environments.has(readDraft.environmentId) && keys
        ? { environmentId: readDraft.environmentId, keys }
        : undefined
    const canSubmit = !!name.trim() && (!readOnly || !!secretReadScope)

    const reset = () => {
      setName('')
      setExpiry(tokenExpiryOptions[0])
      setReadDraft(null)
      setCreated(undefined)
      setCreationError('')
    }

    const closeModal = () => dialogRef.current?.closeModal()

    const openModal = () => dialogRef.current?.openModal()

    useImperativeHandle(ref, () => ({
      closeModal,
      openModal,
    }))

    const handleCreateNewSAToken = async (event: FormEvent<HTMLFormElement>) => {
      event.preventDefault()
      if (createPending || !organisation || !canSubmit) return

      // A mutation result can contain a credential. Keep it out of Apollo's cache and hook state.
      const options = {
        fetchPolicy: 'no-cache' as const,
        context: { sensitive: true },
        refetchQueries: [
          {
            query: GetServiceAccountTokens,
            variables: { orgId: organisation.id, id: serviceAccount.id },
          },
        ],
      }

      setCreatePending(true)
      setCreationError('')
      try {
        let token: Pick<ServiceAccountTokenType, 'id' | 'readOnly'> | null | undefined
        let tokenString: string | null | undefined

        if (serviceAccountHandler && keyring) {
          const publicKey = await getUserKxPublicKey(keyring.publicKey)
          const privateKey = await getUserKxPrivateKey(keyring.privateKey)
          const serviceAccountKeys = JSON.parse(
            await decryptAsymmetric(serviceAccountHandler.wrappedKeyring, privateKey, publicKey)
          ) as OrganisationKeyring

          const { pssService, mutationPayload } = await generateSAToken(
            serviceAccount.id,
            serviceAccountKeys,
            name,
            expiry.getExpiry(),
            secretReadScope
          )
          const { data } = await client.mutate<
            CreateSaTokenMutation,
            CreateSaTokenMutationVariables
          >({
            ...options,
            mutation: CreateSAToken,
            variables: mutationPayload,
          })
          token = data?.createServiceAccountToken?.token
          tokenString = readOnly ? `ServiceAccount ${mutationPayload.token}` : pssService
        } else if (serviceAccount.serverSideKeyManagementEnabled === true) {
          const { data } = await client.mutate<
            CreateServerSideSaTokenMutation,
            CreateServerSideSaTokenMutationVariables
          >({
            ...options,
            mutation: CreateServerSideSAToken,
            variables: {
              serviceAccountId: serviceAccount.id,
              name,
              expiry: expiry.getExpiry(),
              ...(secretReadScope && { secretReadScope }),
            },
          })
          token = data?.createServerSideServiceAccountToken?.token
          tokenString = data?.createServerSideServiceAccountToken?.tokenString
        } else {
          toast.error(
            'You need to be a handler with an unlocked keyring or use a service account with server-side key management.'
          )
          return
        }

        if (readOnly) {
          if (!token?.id || token.readOnly !== true || !isReadOnlyToken(tokenString)) {
            // Roll back only the token identified by this creation response. Never retry unscoped.
            if (token?.id && userHasPermission(perms, 'ServiceAccountTokens', 'delete')) {
              const { data } = await client.mutate<DeleteServiceAccountTokenOpMutation>({
                ...options,
                mutation: DeleteServiceAccountTokenOp,
                variables: { id: token.id },
              })
              if (data?.deleteServiceAccountToken?.ok) {
                setCreationError('Could not verify the read-only token. The new token was deleted.')
                return
              }
            }
            throw new Error()
          }
          setCreated({ readOnly: true, api: tokenString })
        } else {
          const value = tokenString?.split(':')[2]
          if (!token?.id || token.readOnly !== false || !tokenString || !value) throw new Error()
          setCreated({ readOnly: false, cli: tokenString, api: `ServiceAccount ${value}` })
        }
        toast.success('Created new service account token!')
      } catch {
        setCreationError(
          readOnly
            ? 'Read-only access could not be confirmed. Check the token list and delete any new token before retrying.'
            : 'Failed to create token.'
        )
      } finally {
        setCreatePending(false)
      }
    }

    if (!userCanCreateTokens) return <></>

    return (
      <GenericDialog
        title={`Create token for ${serviceAccount.name}`}
        ref={dialogRef}
        onClose={reset}
        canClose={() => !createPending}
      >
        <div className="space-y-4 divide-y divide-neutral-500/40">
          {created ? (
            <div className="space-y-1 py-2">
              <div className="font-semibold text-black dark:text-white text-xl break-all">
                {name}
              </div>
              <div className="text-neutral-500 text-sm">{humanReadableExpiry(expiry)}</div>
            </div>
          ) : (
            <div className="text-neutral-500 text-sm py-1">
              Create a new token for this service account
            </div>
          )}

          {created?.readOnly ? (
            <ReadOnlyToken token={created.api} onClose={closeModal} />
          ) : created ? (
            <div className="space-y-6">
              <Alert variant="warning" size="sm">
                Copy this token. You won&apos;t see it again!
              </Alert>

              <Tab.Group>
                <Tab.List className="flex gap-2 w-full border-b border-neutral-500/20">
                  <Tab as={Fragment}>
                    {({ selected }) => (
                      <div
                        className={clsx(
                          'p-2 text-xs font-medium border-b focus:outline-none text-black dark:text-white',
                          selected
                            ? 'border-emerald-500 font-semibold text-emerald-500'
                            : ' border-transparent cursor-pointer'
                        )}
                      >
                        CLI / SDK / Kubernetes
                      </div>
                    )}
                  </Tab>
                  <Tab as={Fragment}>
                    {({ selected }) => (
                      <div
                        className={clsx(
                          'p-2 text-xs font-medium border-b focus:outline-none text-black dark:text-white',
                          selected
                            ? 'border-emerald-500 font-semibold'
                            : ' border-transparent cursor-pointer'
                        )}
                      >
                        API
                      </div>
                    )}
                  </Tab>
                </Tab.List>
                <Tab.Panels>
                  <Tab.Panel>
                    <div className="py-4">
                      <div className="bg-zinc-300/50 dark:bg-zinc-800/50 shadow-inner p-3 rounded-lg group relative">
                        <div className="w-full flex items-center justify-between pb-4">
                          <span className="uppercase text-xs tracking-widest text-gray-500">
                            Service token
                          </span>
                          <CopyButton value={created.cli} />
                        </div>
                        <code className="text-xs break-all text-emerald-500 ph-no-capture">
                          {created.cli}
                        </code>
                      </div>
                    </div>
                  </Tab.Panel>
                  <Tab.Panel>
                    <div className="space-y-6">
                      <Alert variant="info" size="sm">
                        <div>
                          You will need to enable server-side encryption (SSE) for any Apps that you
                          want to manage secrets with via the Public API.
                          <Link
                            href="https://docs.phase.dev/console/apps#settings"
                            target="_blank"
                            rel="noreferrer"
                          >
                            <div className="flex items-center gap-1 underline">
                              Docs <FaExternalLinkSquareAlt />
                            </div>
                          </Link>
                        </div>
                      </Alert>

                      <div className="bg-zinc-300/50 dark:bg-zinc-800/50 shadow-inner p-3 rounded-lg group relative">
                        <div className="w-full flex items-center justify-between pb-4">
                          <span className="uppercase text-xs tracking-widest text-gray-500">
                            API token
                          </span>
                          <CopyButton value={created.api} />
                        </div>
                        <code className="text-xs break-all text-emerald-500 ph-no-capture">
                          {created.api}
                        </code>
                      </div>

                      <div className="pt-4 border-t border-neutral-500/20 space-y-2">
                        <div className="flex items-center justify-between">
                          <div className="text-neutral-500 text-sm">
                            Example with <code>curl</code>
                          </div>
                          <Link
                            href="https://docs.phase.dev/public-api"
                            target="_blank"
                            rel="noreferrer"
                          >
                            <Button variant="secondary">View Docs</Button>
                          </Link>
                        </div>
                        <div className="ph-no-capture">
                          <CliCommand
                            prefix="curl"
                            command={`--request GET --url '${getApiHost()}/v1/secrets/?app_id=\${appId}&env=development' --header 'Authorization: Bearer ${created.api}'`}
                          />
                        </div>
                      </div>
                    </div>
                  </Tab.Panel>
                </Tab.Panels>
              </Tab.Group>
            </div>
          ) : (
            <form className="pt-4" onSubmit={handleCreateNewSAToken}>
              <fieldset className="space-y-4" disabled={createPending}>
                <div className="w-full">
                  <label className="block text-neutral-500 text-xs mb-2" htmlFor="name">
                    Token name
                  </label>
                  <input
                    required
                    className="w-full"
                    id="name"
                    value={name}
                    onChange={(e) => setName(e.target.value)}
                  />
                </div>

                <TokenAccessFields
                  draft={readDraft}
                  environments={environments}
                  keyError={keyError}
                  onChange={setReadDraft}
                />

                <div>
                  <RadioGroup
                    disabled={createPending}
                    value={expiry}
                    by={compareExpiryOptions}
                    onChange={setExpiry}
                  >
                    <RadioGroup.Label as={Fragment}>
                      <label className="block text-neutral-500 text-xs mb-2">Expiry</label>
                    </RadioGroup.Label>
                    <div className="flex flex-wrap items-center gap-2">
                      {tokenExpiryOptions.map((option) => (
                        <RadioGroup.Option key={option.name} value={option} as={Fragment}>
                          {({ checked }) => (
                            <div>
                              <Button type="button" variant={checked ? 'primary' : 'secondary'}>
                                {checked ? (
                                  <FaCheckCircle className="text-emerald-500" />
                                ) : (
                                  <FaCircle />
                                )}
                                <span>{option.name}</span>
                              </Button>
                            </div>
                          )}
                        </RadioGroup.Option>
                      ))}
                    </div>
                  </RadioGroup>
                  <span className="text-xs text-neutral-500">{humanReadableExpiry(expiry)}</span>
                </div>

                {creationError && (
                  <div role="alert">
                    <Alert variant="danger" size="sm">
                      {creationError}
                    </Alert>
                  </div>
                )}
                <div className="flex items-center justify-between gap-4">
                  <Button variant="secondary" type="button" onClick={closeModal}>
                    Cancel
                  </Button>
                  <Button
                    variant="primary"
                    type="submit"
                    isLoading={createPending}
                    disabled={!canSubmit}
                  >
                    {readOnly ? 'Create read-only token' : 'Create'}
                  </Button>
                </div>
              </fieldset>
            </form>
          )}
        </div>
      </GenericDialog>
    )
  }
)

CreateServiceAccountTokenDialog.displayName = 'CreateServiceAccountTokenDialog'

export default CreateServiceAccountTokenDialog
