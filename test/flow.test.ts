import { beforeAll, describe, expect, it, vi } from 'vitest'
import worker, { type Env } from '../src/index'

const APP = 'https://100shots.finereli.com'
let env: Env

function kv(): KVNamespace {
  const m = new Map<string, string>()
  return {
    get: async (k: string) => m.get(k) ?? null,
    put: async (k: string, v: string) => void m.set(k, v),
    delete: async (k: string) => void m.delete(k),
  } as unknown as KVNamespace
}

const call = (path: string, init: RequestInit = {}) => worker.fetch(new Request(`https://login.finereli.com${path}`, init), env)

beforeAll(async () => {
  const { privateKey } = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign'])
  env = {
    CODES: kv(),
    ISSUER: 'https://login.finereli.com',
    ALLOWED_ORIGINS: 'https://*.finereli.com,http://localhost:*',
    GOOGLE_CLIENT_ID: 'cid',
    GOOGLE_CLIENT_SECRET: 'secret',
    KEY_SECRET_2: btoa(String.fromCharCode(...crypto.getRandomValues(new Uint8Array(32)))),
    KEY_SECRET: btoa(String.fromCharCode(...crypto.getRandomValues(new Uint8Array(32)))),
    SIGNING_KEY: JSON.stringify({ ...(await crypto.subtle.exportKey('jwk', privateKey)), kid: 'test' }),
  }
})

describe('sign-in flow', () => {
  let cookie = ''
  let token = ''

  it('refuses a return URL that is not an allowed app', async () => {
    expect((await call('/start?return=https://evil.com/')).status).toBe(400)
  })

  it('sends a new browser to Google, and the callback lands on the app with a code', async () => {
    const start = await call(`/start?return=${encodeURIComponent(`${APP}/#/h/x`)}`)
    const google = new URL(start.headers.get('Location')!)
    expect(google.origin).toBe('https://accounts.google.com')
    expect(google.searchParams.get('redirect_uri')).toBe('https://login.finereli.com/callback/google')

    const idPayload = btoa(JSON.stringify({ sub: 'g-1', aud: 'cid', email: 'e@x.com', email_verified: true, name: 'Eli' })).replace(/=+$/, '')
    vi.stubGlobal('fetch', async () => new Response(JSON.stringify({ id_token: `h.${idPayload}.s` })))
    const cb = await call(`/callback/google?code=abc&state=${google.searchParams.get('state')}`)
    vi.unstubAllGlobals()

    const back = new URL(cb.headers.get('Location')!)
    expect(back.origin + back.pathname + back.hash).toBe(`${APP}/#/h/x`)
    cookie = cb.headers.get('Set-Cookie')!.split(';')[0]
    expect(cookie).toMatch(/^__Host-finereli-session=/)

    const ex = await call('/exchange', { method: 'POST', headers: { Origin: APP }, body: JSON.stringify({ code: back.searchParams.get('finereli_code') }) })
    const body = (await ex.json()) as { token: string; user: { sub: string } }
    expect(ex.status).toBe(200)
    expect(ex.headers.get('Access-Control-Allow-Origin')).toBe(APP)
    expect(body.user.sub).toBe('g-1')
    token = body.token
    expect(JSON.parse(atob(token.split('.')[1])).aud).toBe(APP)
  })

  it('a code works once', async () => {
    const start = await call(`/start?return=${encodeURIComponent(`${APP}/`)}`, { headers: { Cookie: cookie } })
    const code = new URL(start.headers.get('Location')!).searchParams.get('finereli_code')
    const first = await call('/exchange', { method: 'POST', body: JSON.stringify({ code }) })
    const again = await call('/exchange', { method: 'POST', body: JSON.stringify({ code }) })
    expect([first.status, again.status]).toEqual([200, 400])
  })

  it('a second app signs in from the cookie without Google, and its code is useless to another app', async () => {
    const other = 'https://notime.finereli.com'
    const start = await call(`/start?return=${encodeURIComponent(`${other}/`)}`, { headers: { Cookie: cookie } })
    const loc = new URL(start.headers.get('Location')!)
    expect(loc.origin).toBe(other)
    const stolen = await call('/exchange', { method: 'POST', headers: { Origin: APP }, body: JSON.stringify({ code: loc.searchParams.get('finereli_code') }) })
    expect(stolen.status).toBe(400)
  })

  it('choosing an account skips the cookie', async () => {
    const start = await call(`/start?prompt=select_account&return=${encodeURIComponent(`${APP}/`)}`, { headers: { Cookie: cookie } })
    const loc = new URL(start.headers.get('Location')!)
    expect(loc.origin).toBe('https://accounts.google.com')
    expect(loc.searchParams.get('prompt')).toBe('select_account')
  })

  it('refreshes a token for its own app only, and never hands out the session cookie as a token', async () => {
    const ok = await call('/refresh', { method: 'POST', headers: { Authorization: `Bearer ${token}`, Origin: APP } })
    expect(ok.status).toBe(200)
    const wrong = await call('/refresh', { method: 'POST', headers: { Authorization: `Bearer ${token}`, Origin: 'https://notime.finereli.com' } })
    expect(wrong.status).toBe(401)
    const session = cookie.split('=')[1]
    const sess = await call('/refresh', { method: 'POST', headers: { Authorization: `Bearer ${session}` } })
    expect(sess.status).toBe(401)
  })

  it('gives an app server a stable data key for this person, different per app and never to a browser', async () => {
    const redeem = async (app: string, init: RequestInit) => {
      const start = await call(`/start?return=${encodeURIComponent(`${app}/`)}`, { headers: { Cookie: cookie } })
      const code = new URL(start.headers.get('Location')!).searchParams.get('finereli_code')
      return call('/exchange', { method: 'POST', ...init, body: JSON.stringify({ code, key: true }) })
    }
    const a = (await (await redeem(APP, {})).json()) as { key: string }
    const b = (await (await redeem(APP, {})).json()) as { key: string }
    const c = (await (await redeem('https://notime.finereli.com', {})).json()) as { key: string }
    expect(a.key).toMatch(/^[A-Za-z0-9_-]{43}$/)
    expect(b.key).toBe(a.key)
    expect(c.key).not.toBe(a.key)
    expect((await redeem(APP, { headers: { Origin: APP } })).status).toBe(400)
    const plain = await call('/exchange', { method: 'POST', body: JSON.stringify({ code: 'x' }) })
    expect(plain.status).toBe(400)
  })

  it('derives version 2 keys from the second secret', async () => {
    const redeem = async (body: Record<string, unknown>) => {
      const start = await call(`/start?return=${encodeURIComponent(`${APP}/`)}`, { headers: { Cookie: cookie } })
      const code = new URL(start.headers.get('Location')!).searchParams.get('finereli_code')
      return (await call('/exchange', { method: 'POST', body: JSON.stringify({ code, ...body }) })).json() as Promise<{ key: string; keyVersion?: number }>
    }
    const v1 = await redeem({ key: true })
    const v2 = await redeem({ key: true, keyVersion: 2 })
    const again = await redeem({ key: true, keyVersion: 2 })
    expect(v1.keyVersion).toBeUndefined()
    expect(v2.keyVersion).toBe(2)
    expect(v2.key).toMatch(/^[A-Za-z0-9_-]{43}$/)
    expect(v2.key).not.toBe(v1.key)
    expect(again.key).toBe(v2.key)
  })

  it('serves the public key without the private part', async () => {
    const { keys } = (await (await call('/jwks.json')).json()) as { keys: Record<string, string>[] }
    expect(keys[0].kid).toBe('test')
    expect(keys[0].d).toBeUndefined()
  })
})
