// login.finereli.com: one Google sign-in for every app.
//
//   GET  /start?return=<url>[&prompt=select_account]
//        An app sends the user here. If this browser already signed in here
//        (the session cookie), it goes straight back; otherwise via Google.
//        Either way it lands on <url>?finereli_code=<one-time code>.
//   GET  /callback/google   Google's redirect. The only URI Google knows.
//   POST /exchange {code}   The app trades the code for a token scoped to it.
//        With "key": true (server to server only) the reply also carries a
//        data key for this person in this app. See appKey().
//   POST /refresh           Bearer <token>: a fresh token, same app.
//   GET  /logout?return=    Forget this browser's session here.
//   GET  /jwks.json         The public key apps verify tokens with.
//
// Tokens are ES256 JWTs with aud = the app's origin. An app accepts only its
// own audience, so a token from one app is useless in another.

import { type Claims, type PrivateJwk, publicJwk, randomId, sign, verify } from './jwt'
import { parseOrigins, originAllowed, returnOrigin } from './origins'
import { exchangeGoogleCode, googleAuthUrl } from './google'

export interface Env {
  CODES: KVNamespace
  ISSUER: string
  ALLOWED_ORIGINS: string
  GOOGLE_CLIENT_ID: string
  GOOGLE_CLIENT_SECRET: string
  SIGNING_KEY: string
  /** Master secret for appKey(). 32+ random bytes, base64. Losing it loses every key derived from it. */
  KEY_SECRET?: string
  /** A second master secret, for apps that ask for key version 2. KEY_SECRET leaked into a transcript on
   *  2026-11-10; new apps start here so they never depend on it, and old ones can move over. */
  KEY_SECRET_2?: string
}

const SESSION_COOKIE = '__Host-finereli-session'
const SESSION_DAYS = 365
const TOKEN_DAYS = 90
const CODE_TTL = 60
const STATE_TTL = 600

type User = Pick<Claims, 'sub' | 'email' | 'email_verified' | 'name' | 'picture'>

export default {
  async fetch(req: Request, env: Env): Promise<Response> {
    const url = new URL(req.url)
    try {
      switch (url.pathname) {
        case '/': return page('finereli login', '<p>One Google sign-in for the finereli apps. Nothing to see here.</p>')
        case '/start': return await start(req, env, url)
        case '/callback/google': return await callback(req, env, url)
        case '/exchange': return await exchange(req, env)
        case '/refresh': return await refresh(req, env)
        case '/logout': return logout(env, url)
        case '/jwks.json':
        case '/.well-known/jwks.json': return jwks(env)
      }
      return new Response('Not found', { status: 404 })
    } catch (e) {
      console.error('login:error', url.pathname, e)
      return page('Sign-in failed', '<p>Something went wrong. Go back and try again.</p>', 500)
    }
  },
} satisfies ExportedHandler<Env>

async function start(req: Request, env: Env, url: URL): Promise<Response> {
  const ret = url.searchParams.get('return')
  const aud = returnOrigin(ret, parseOrigins(env.ALLOWED_ORIGINS))
  if (!ret || !aud) return page('Not allowed', '<p>That app is not on the list.</p>', 400)
  if (!env.GOOGLE_CLIENT_ID) return page('Not set up yet', '<p>Sign-in is not switched on yet. Try again later.</p>', 503)

  const chooseAccount = url.searchParams.get('prompt') === 'select_account'
  if (!chooseAccount) {
    const session = await readSession(req, env)
    if (session) return redirectWithCode(env, ret, aud, session)
  }

  const state = randomId()
  await env.CODES.put(`state:${state}`, JSON.stringify({ ret, aud }), { expirationTtl: STATE_TTL })
  return Response.redirect(googleAuthUrl(env, callbackUrl(env), state, chooseAccount), 302)
}

async function callback(req: Request, env: Env, url: URL): Promise<Response> {
  const state = url.searchParams.get('state') ?? ''
  const saved = state && (await env.CODES.get(`state:${state}`))
  if (!saved) return page('Sign-in expired', '<p>That sign-in took too long. Go back and try again.</p>', 400)
  await env.CODES.delete(`state:${state}`)
  const { ret, aud } = JSON.parse(saved) as { ret: string; aud: string }

  const code = url.searchParams.get('code')
  if (!code) return Response.redirect(withParam(ret, 'finereli_error', url.searchParams.get('error') ?? 'cancelled'), 302)

  const user = await exchangeGoogleCode(env, code, callbackUrl(env))
  const res = await redirectWithCode(env, ret, aud, user)
  const session = await mint(env, user, env.ISSUER, SESSION_DAYS)
  res.headers.append('Set-Cookie', `${SESSION_COOKIE}=${session}; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=${SESSION_DAYS * 86400}`)
  return res
}

async function exchange(req: Request, env: Env): Promise<Response> {
  const cors = corsHeaders(req, env)
  if (req.method === 'OPTIONS') return new Response(null, { status: 204, headers: cors })
  if (req.method !== 'POST') return json({ error: 'method' }, 405, cors)
  const { code, key, keyVersion } = (await req.json().catch(() => ({}))) as { code?: string; key?: boolean; keyVersion?: number }
  const saved = code && (await env.CODES.get(`code:${code}`))
  if (!saved) return json({ error: 'invalid_code' }, 400, cors)
  await env.CODES.delete(`code:${code}`)
  const { aud, user } = JSON.parse(saved) as { aud: string; user: User }
  // A browser redeeming the code must be the app it was issued to. A server
  // (no Origin header) is trusted to know which app it is.
  const origin = req.headers.get('Origin')
  if (origin && origin !== aud) return json({ error: 'wrong_app' }, 400, cors)
  const reply = await tokenResponse(env, user, aud)
  if (!key) return json(reply, 200, cors)
  // A data key goes to an app's server, never to a browser.
  if (origin) return json({ error: 'key_needs_server' }, 400, cors)
  if (keyVersion === 2) {
    if (!env.KEY_SECRET_2) return json({ error: 'keys_not_set_up' }, 503, cors)
    return json({ ...reply, key: await appKey(env.KEY_SECRET_2, aud, user.sub, 2), keyVersion: 2 }, 200, cors)
  }
  if (!env.KEY_SECRET) return json({ error: 'keys_not_set_up' }, 503, cors)
  return json({ ...reply, key: await appKey(env.KEY_SECRET, aud, user.sub) }, 200, cors)
}

async function refresh(req: Request, env: Env): Promise<Response> {
  const cors = corsHeaders(req, env)
  if (req.method === 'OPTIONS') return new Response(null, { status: 204, headers: cors })
  if (req.method !== 'POST') return json({ error: 'method' }, 405, cors)
  const token = req.headers.get('Authorization')?.replace(/^Bearer /, '') ?? ''
  const claims = await verify(token, [publicJwk(signingKey(env))], env.ISSUER)
  const origin = req.headers.get('Origin')
  if (!claims || claims.aud === env.ISSUER || !originAllowed(claims.aud, parseOrigins(env.ALLOWED_ORIGINS)) || (origin && origin !== claims.aud))
    return json({ error: 'invalid_token' }, 401, cors)
  return json(await tokenResponse(env, claims, claims.aud), 200, cors)
}

function logout(env: Env, url: URL): Response {
  const ret = url.searchParams.get('return')
  const ok = returnOrigin(ret, parseOrigins(env.ALLOWED_ORIGINS))
  const res = ok && ret
    ? new Response(null, { status: 302, headers: { Location: ret } })
    : page('Signed out', '<p>You are signed out of finereli login on this browser.</p>')
  res.headers.append('Set-Cookie', `${SESSION_COOKIE}=; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=0`)
  return res
}

function jwks(env: Env): Response {
  return json({ keys: [publicJwk(signingKey(env))] }, 200, {
    'Access-Control-Allow-Origin': '*',
    'Cache-Control': 'public, max-age=3600',
  })
}

// --- helpers

async function redirectWithCode(env: Env, ret: string, aud: string, user: User): Promise<Response> {
  const code = randomId()
  const { sub, email, email_verified, name, picture } = user
  await env.CODES.put(`code:${code}`, JSON.stringify({ aud, user: { sub, email, email_verified, name, picture } }), { expirationTtl: CODE_TTL })
  return new Response(null, { status: 302, headers: { Location: withParam(ret, 'finereli_code', code) } })
}

async function readSession(req: Request, env: Env): Promise<Claims | null> {
  const cookie = req.headers.get('Cookie') ?? ''
  const m = new RegExp(`(?:^|;\\s*)${SESSION_COOKIE}=([^;]+)`).exec(cookie)
  if (!m) return null
  const claims = await verify(m[1], [publicJwk(signingKey(env))], env.ISSUER)
  return claims && claims.aud === env.ISSUER ? claims : null
}

async function mint(env: Env, user: User, aud: string, days: number): Promise<string> {
  const now = Math.floor(Date.now() / 1000)
  return sign({
    iss: env.ISSUER, aud, iat: now, exp: now + days * 86400,
    sub: user.sub, email: user.email, email_verified: user.email_verified, name: user.name, picture: user.picture,
  }, signingKey(env))
}

async function tokenResponse(env: Env, user: User, aud: string) {
  const token = await mint(env, user, aud, TOKEN_DAYS)
  const { sub, email, name, picture } = user
  return { token, expiresAt: Date.now() + TOKEN_DAYS * 86400_000, user: { sub, email, name, picture } }
}

// A data key for one person in one app: HKDF(master secret, salt = the app's
// origin, info = their Google sub). Nothing is stored, so the same person gets
// the same key on every device and every visit, and each app gets a different
// key for the same person. Whoever holds KEY_SECRET can derive any of them, so
// it is a master key, and the apps that use it should say so.
export async function appKey(secret: string, aud: string, sub: string, version = 1): Promise<string> {
  const raw = Uint8Array.from(atob(secret), (c) => c.charCodeAt(0))
  const base = await crypto.subtle.importKey('raw', raw, 'HKDF', false, ['deriveBits'])
  const bits = await crypto.subtle.deriveBits(
    { name: 'HKDF', hash: 'SHA-256', salt: new TextEncoder().encode(aud), info: new TextEncoder().encode(`finereli-login:key:v${version}:${sub}`) },
    base, 256)
  return btoa(String.fromCharCode(...new Uint8Array(bits))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')
}

let cachedKey: { raw: string; jwk: PrivateJwk } | null = null
function signingKey(env: Env): PrivateJwk {
  if (cachedKey?.raw !== env.SIGNING_KEY) cachedKey = { raw: env.SIGNING_KEY, jwk: JSON.parse(env.SIGNING_KEY) }
  return cachedKey.jwk
}

function callbackUrl(env: Env) {
  return `${env.ISSUER}/callback/google`
}

// Query, not fragment: hash routers own the fragment, and the code is
// one-time and dies in a minute.
function withParam(ret: string, key: string, value: string): string {
  const u = new URL(ret)
  u.searchParams.set(key, value)
  return u.toString()
}

function corsHeaders(req: Request, env: Env): Record<string, string> {
  const origin = req.headers.get('Origin')
  if (!origin || !originAllowed(origin, parseOrigins(env.ALLOWED_ORIGINS))) return {}
  return {
    'Access-Control-Allow-Origin': origin,
    'Access-Control-Allow-Methods': 'POST, OPTIONS',
    'Access-Control-Allow-Headers': 'Authorization, Content-Type',
    'Access-Control-Max-Age': '86400',
    Vary: 'Origin',
  }
}

function json(body: unknown, status: number, headers: Record<string, string> = {}): Response {
  return new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json', ...headers } })
}

function page(title: string, body: string, status = 200): Response {
  const html = `<!doctype html><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>${title}</title><style>body{font:16px/1.5 system-ui,sans-serif;max-width:32rem;margin:15vh auto;padding:0 16px;color:#222;background:#faf6f0}h1{font-size:1.3rem}@media(prefers-color-scheme:dark){body{color:#ddd;background:#1e1e2e}}</style>
<h1>${title}</h1>${body}`
  return new Response(html, { status, headers: { 'Content-Type': 'text/html; charset=utf-8' } })
}
