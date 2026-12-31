/**
 * @jest-environment node
 */

import _sodium from 'libsodium-wrappers-sumo'

jest.mock('@/apollo/client', () => ({ graphQlClient: {} }))
jest.mock('@/graphql/queries/service-accounts/getServiceAccounts.gql', () => ({}))
jest.mock('@/graphql/queries/service-accounts/getServiceAccountHandlers.gql', () => ({}))
jest.mock('@/graphql/mutations/service-accounts/updateHandlerKeys.gql', () => ({}))
jest.mock('@/graphql/queries/syncing/getServerKey.gql', () => ({}))

import { generateSAToken, signSATokenMaterial } from '@/utils/crypto/service-accounts'
import { getUserKxPublicKey } from '@/utils/crypto'

const newSigningKeyring = async () => {
  await _sodium.ready
  const keyPair = _sodium.crypto_sign_keypair()
  return {
    publicKey: _sodium.to_hex(keyPair.publicKey),
    privateKey: _sodium.to_hex(keyPair.privateKey),
  }
}

const verifies = async (
  signatureHex: string,
  material: { token: string; identityKey: string; wrappedKeyShare: string },
  publicKeyHex: string
) => {
  await _sodium.ready
  const message = `${material.token}:${material.identityKey}:${material.wrappedKeyShare}`
  return _sodium.crypto_sign_verify_detached(
    _sodium.from_hex(signatureHex),
    _sodium.from_string(message),
    _sodium.from_hex(publicKeyHex)
  )
}

describe('signSATokenMaterial', () => {
  const material = {
    token: 'ab'.repeat(32),
    identityKey: 'cd'.repeat(32),
    wrappedKeyShare: 'ef'.repeat(56),
  }

  test('produces a detached signature the SA public key verifies', async () => {
    const keyring = await newSigningKeyring()

    const signature = await signSATokenMaterial(material, keyring.privateKey)

    expect(signature).toMatch(/^[a-f0-9]{128}$/)
    expect(await verifies(signature, material, keyring.publicKey)).toBe(true)
  })

  // Python Ed25519 over json.dumps(..., ensure_ascii=False, separators=(',', ':')).encode('utf-8')
  test.each([
    {
      expiry: null,
      signature:
        'fc93d07aeed3251318da8110ea4966c117c46f3bd5aa30b9a72d27a5f31505f2c671cdfb062ae2b4bc9dc1dc718e940c1d3342ee1c814c1678248dade83b240d',
    },
    {
      expiry: 1893456000123,
      signature:
        'f930c117abffec8ca3728243c698bafc94237a6ae1aa2b5d4420a361ca8ff1814b71bdc0faf260567dab0eed32d4e71c946f15203372781f0b9b4deb878e0109',
    },
  ])(
    'matches the read-only Python signature with expiry $expiry',
    async ({ expiry, signature }) => {
      await _sodium.ready
      const pair = _sodium.crypto_sign_seed_keypair(new Uint8Array(32))
      const scope = { environmentId: 'env-λ', keys: ['Z_SECOND', 'A_1'], expiry }
      expect(await signSATokenMaterial(material, _sodium.to_hex(pair.privateKey), scope)).toBe(
        signature
      )
    }
  )

  test('signature does not verify for tampered material or another key', async () => {
    const keyring = await newSigningKeyring()
    const otherKeyring = await newSigningKeyring()

    const signature = await signSATokenMaterial(material, keyring.privateKey)

    expect(
      await verifies(signature, { ...material, token: 'ff'.repeat(32) }, keyring.publicKey)
    ).toBe(false)
    expect(await verifies(signature, material, otherKeyring.publicKey)).toBe(false)
  })
})

describe('generateSAToken', () => {
  test('binds the payload to the SA kx identity key and signs it with the SA signing key', async () => {
    const keyring = await newSigningKeyring()

    const { pssService, mutationPayload } = await generateSAToken('sa-1', keyring, 'deploy', null)

    const expectedIdentityKey = await getUserKxPublicKey(keyring.publicKey)
    expect(mutationPayload.identityKey).toBe(expectedIdentityKey)
    expect(mutationPayload.serviceAccountId).toBe('sa-1')
    expect(mutationPayload.name).toBe('deploy')
    expect(mutationPayload.expiry).toBeNull()
    expect(mutationPayload).not.toHaveProperty('secretReadScope')
    expect(pssService.split(':')[3]).toBe(expectedIdentityKey)
    expect(pssService.split(':')[2]).toBe(mutationPayload.token)
    expect(await verifies(mutationPayload.signature, mutationPayload, keyring.publicKey)).toBe(true)
  })

  test.each([null, 1893456000123])(
    'binds the environment, ordered keys and expiry %s',
    async (expiry) => {
      const keyring = await newSigningKeyring()
      const scope = { environmentId: 'env-1', keys: ['Z_LAST', 'A_FIRST'] }
      const { pssService, mutationPayload } = await generateSAToken(
        'sa-1',
        keyring,
        'reader',
        expiry,
        scope
      )
      expect(pssService).toBe('')
      expect(mutationPayload.secretReadScope).toEqual(scope)
      expect(mutationPayload.expiry).toBe(expiry)
      const { token, identityKey, wrappedKeyShare, signature } = mutationPayload
      const verifyScope = (env: string, keys: string[], end: number | null) => {
        const message = JSON.stringify([
          'phase:secret-read:v1',
          token,
          identityKey,
          wrappedKeyShare,
          env,
          keys,
          end,
        ])
        return _sodium.crypto_sign_verify_detached(
          _sodium.from_hex(signature),
          _sodium.from_string(message),
          _sodium.from_hex(keyring.publicKey)
        )
      }
      expect(verifyScope(scope.environmentId, scope.keys, expiry)).toBe(true)
      expect(verifyScope('env-2', scope.keys, expiry)).toBe(false)
      expect(verifyScope(scope.environmentId, [...scope.keys].reverse(), expiry)).toBe(false)
      expect(verifyScope(scope.environmentId, scope.keys, 1234)).toBe(false)
      expect(await verifies(signature, mutationPayload, keyring.publicKey)).toBe(false)
    }
  )
})
