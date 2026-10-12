import { describe, expect, it } from 'vitest'
import { publicJwk, sign, verify, type PrivateJwk } from '../src/jwt'
import { verifyLoginToken } from '../client/verify'

async function key(kid = 'k1'): Promise<PrivateJwk> {
  const { privateKey } = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify'])
  return { ...(await crypto.subtle.exportKey('jwk', privateKey)), kid } as PrivateJwk
}

const ISS = 'https://login.finereli.com'
const now = () => Math.floor(Date.now() / 1000)
const claims = (over = {}) => ({
  iss: ISS, sub: '123', aud: 'https://100shots.finereli.com', iat: now(), exp: now() + 60,
  email: 'a@b.c', email_verified: true, name: 'A', picture: '', ...over,
})

describe('jwt', () => {
  it('round-trips', async () => {
    const k = await key()
    const t = await sign(claims(), k)
    expect((await verify(t, [publicJwk(k)], ISS))?.sub).toBe('123')
  })
  it('rejects a different key, issuer, expiry or tampering', async () => {
    const k = await key(), other = await key()
    const t = await sign(claims(), k)
    expect(await verify(t, [publicJwk({ ...other, kid: 'k1' })], ISS)).toBeNull()
    expect(await verify(t, [publicJwk(k)], 'https://evil')).toBeNull()
    expect(await verify(await sign(claims({ exp: now() - 1 }), k), [publicJwk(k)], ISS)).toBeNull()
    const [h, , s] = t.split('.')
    const forged = btoa(JSON.stringify(claims({ sub: '999' }))).replace(/=+$/, '')
    expect(await verify(`${h}.${forged}.${s}`, [publicJwk(k)], ISS)).toBeNull()
  })
  it('the app verifier checks audience against the published keys', async () => {
    const k = await key()
    const t = await sign(claims(), k)
    const realFetch = globalThis.fetch
    globalThis.fetch = (async () => new Response(JSON.stringify({ keys: [publicJwk(k)] }))) as typeof fetch
    try {
      expect((await verifyLoginToken(t, { audience: 'https://100shots.finereli.com' }))?.sub).toBe('123')
      expect(await verifyLoginToken(t, { audience: 'https://notime.finereli.com' })).toBeNull()
    } finally {
      globalThis.fetch = realFetch
    }
  })
})
