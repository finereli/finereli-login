import { beforeAll, describe, expect, it } from 'vitest'
import { KeyApi, type Env } from '../src/index'
import { appKey, keyFor, parseShares } from '../src/keys'
import { sign, type PrivateJwk } from '../src/jwt'

const READER = 'https://read.finereli.com'
const PYRAMID = 'https://pyramid.finereli.com'
const ISSUER = 'https://login.finereli.com'
let env: Env
let jwk: PrivateJwk

const secret = () => btoa(String.fromCharCode(...crypto.getRandomValues(new Uint8Array(32))))
const now = () => Math.floor(Date.now() / 1000)
const token = (aud: string, over: Record<string, unknown> = {}, key = jwk) =>
  sign({ iss: ISSUER, aud, iat: now(), exp: now() + 3600, sub: 'g-1', email: 'e@x.com', ...over } as never, key)

beforeAll(async () => {
  const { privateKey } = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign'])
  jwk = { ...(await crypto.subtle.exportKey('jwk', privateKey)), kid: 'test' } as PrivateJwk
  env = {
    CODES: {} as KVNamespace,
    ISSUER,
    ALLOWED_ORIGINS: 'https://*.finereli.com,http://localhost:*',
    GOOGLE_CLIENT_ID: 'cid',
    GOOGLE_CLIENT_SECRET: 'secret',
    SIGNING_KEY: JSON.stringify(jwk),
    KEY_SECRET: secret(),
    KEY_SECRET_2: secret(),
    KEY_SHARES: `${READER}>${PYRAMID}`,
  }
})

describe('keys for app servers', () => {
  it("gives a server its own app's key, version 2, the same key /exchange derives", async () => {
    const r = await keyFor(env, await token(READER))
    expect(r).toMatchObject({ ok: true, sub: 'g-1', app: READER, keyVersion: 2 })
    if (r.ok) expect(r.key).toBe(await appKey(env.KEY_SECRET_2!, READER, 'g-1', 2))
  })

  it('gives a paired app its key only in the direction KEY_SHARES names', async () => {
    const r = await keyFor(env, await token(READER), PYRAMID)
    expect(r).toMatchObject({ ok: true, app: PYRAMID })
    if (r.ok) expect(r.key).toBe(await appKey(env.KEY_SECRET_2!, PYRAMID, 'g-1', 2))
    expect(await keyFor(env, await token(PYRAMID), READER)).toEqual({ ok: false, error: 'not_shared' })
    expect(await keyFor(env, await token('https://notime.finereli.com'), PYRAMID)).toEqual({ ok: false, error: 'not_shared' })
  })

  it('refuses expired, forged, session and foreign tokens', async () => {
    expect(await keyFor(env, await token(READER, { exp: now() - 10 }))).toEqual({ ok: false, error: 'invalid_token' })
    const { privateKey } = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign'])
    const other = { ...(await crypto.subtle.exportKey('jwk', privateKey)), kid: 'test' } as PrivateJwk
    expect(await keyFor(env, await token(READER, {}, other))).toEqual({ ok: false, error: 'invalid_token' })
    expect(await keyFor(env, await token(ISSUER))).toEqual({ ok: false, error: 'invalid_token' })
    expect(await keyFor(env, await token('https://evil.com'))).toEqual({ ok: false, error: 'invalid_token' })
    expect(await keyFor(env, 'garbage')).toEqual({ ok: false, error: 'invalid_token' })
  })

  it('says so when the secret for the asked version is missing', async () => {
    expect(await keyFor({ ...env, KEY_SECRET: undefined }, await token(READER), undefined, 1)).toEqual({ ok: false, error: 'keys_not_set_up' })
  })

  it('parses pairs loosely and answers through the entrypoint', async () => {
    expect([...parseShares(' https://a.x/ > https://b.x ,, junk,https://c.x>')]).toEqual(['https://a.x>https://b.x'])
    const api = new KeyApi({} as never, env)
    expect(await api.key(await token(READER), PYRAMID)).toMatchObject({ ok: true, app: PYRAMID })
  })
})
