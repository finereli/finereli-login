// Data keys for an app's server, over a Cloudflare service binding.
//
// /exchange hands a server a key at sign-in, but only when that server
// redeems the code itself. Apps whose browser redeems the code (the pwa kit's
// popup flow) never get one there. This is the other way in: a server that
// holds a person's token for its app asks for that person's key.
//
// It is reachable only as the KeyApi entrypoint through a service binding,
// never from the internet, so the caller is one of the Workers on this
// Cloudflare account. That is what stands in for a client secret: a token
// stolen from a browser is no use without one of those Workers.
//
// A server gets the key for its own app (the token's audience), or the key for
// another app when KEY_SHARES pairs the two: Slow Reader's server, holding a
// reader's token, may ask for that reader's Pyramid key, because it already
// reads and writes their Pyramid on their behalf.

import { type Claims, type PrivateJwk, publicJwk, verify } from './jwt'
import { parseOrigins, originAllowed } from './origins'

export interface KeyEnv {
  ISSUER: string
  ALLOWED_ORIGINS: string
  SIGNING_KEY: string
  KEY_SECRET?: string
  KEY_SECRET_2?: string
  /** Comma-separated "from>to" origin pairs: a server for `from` may ask for keys for `to`. */
  KEY_SHARES?: string
}

export type KeyReply =
  | { ok: true; sub: string; app: string; key: string; keyVersion: number }
  | { ok: false; error: 'invalid_token' | 'not_shared' | 'keys_not_set_up' }

/** The pairs in KEY_SHARES, as a set of "from>to". */
export function parseShares(raw: string | undefined): Set<string> {
  const out = new Set<string>()
  for (const pair of (raw ?? '').split(',')) {
    const [from, to] = pair.split('>').map((s) => s.trim().replace(/\/+$/, ''))
    if (from && to) out.add(`${from}>${to}`)
  }
  return out
}

/**
 * The key for the token's person in `app` (default: the token's own app).
 * Version 2 unless asked otherwise: KEY_SECRET leaked, so new users of this
 * path never depend on it.
 */
export async function keyFor(env: KeyEnv, token: string, app?: string, version = 2): Promise<KeyReply> {
  const claims: Claims | null = await verify(token, [publicJwk(signingJwk(env))], env.ISSUER)
  if (!claims || claims.aud === env.ISSUER || !originAllowed(claims.aud, parseOrigins(env.ALLOWED_ORIGINS))) return { ok: false, error: 'invalid_token' }
  const target = (app ?? claims.aud).replace(/\/+$/, '')
  if (target !== claims.aud && !parseShares(env.KEY_SHARES).has(`${claims.aud}>${target}`)) return { ok: false, error: 'not_shared' }
  const secret = version === 2 ? env.KEY_SECRET_2 : env.KEY_SECRET
  if (!secret) return { ok: false, error: 'keys_not_set_up' }
  return { ok: true, sub: claims.sub, app: target, key: await appKey(secret, target, claims.sub, version), keyVersion: version }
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

let cached: { raw: string; jwk: PrivateJwk } | null = null
export function signingJwk(env: { SIGNING_KEY: string }): PrivateJwk {
  if (cached?.raw !== env.SIGNING_KEY) cached = { raw: env.SIGNING_KEY, jwk: JSON.parse(env.SIGNING_KEY) }
  return cached.jwk
}
