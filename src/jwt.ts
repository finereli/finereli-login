// ES256 JWTs on WebCrypto, no dependencies. The login service holds the
// private key; apps hold nothing but the public half, fetched from /jwks.json.
// WebCrypto's ECDSA signature is already the raw r||s form JWS wants.

const enc = new TextEncoder()
const dec = new TextDecoder()

export function b64u(bytes: ArrayBuffer | Uint8Array): string {
  const arr = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes)
  let bin = ''
  for (const b of arr) bin += String.fromCharCode(b)
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')
}

export function unb64u(s: string): Uint8Array<ArrayBuffer> {
  const bin = atob(s.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - (s.length % 4)) % 4))
  const out = new Uint8Array(bin.length)
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i)
  return out
}

export function randomId(bytes = 24): string {
  return b64u(crypto.getRandomValues(new Uint8Array(bytes)))
}

export interface Claims {
  iss: string
  sub: string
  aud: string
  iat: number
  exp: number
  email: string
  email_verified: boolean
  name: string
  picture: string
}

export type PrivateJwk = JsonWebKey & { kid: string }

export function publicJwk(priv: PrivateJwk): JsonWebKey & { kid: string } {
  const { kty, crv, x, y, kid } = priv
  return { kty, crv, x, y, kid, alg: 'ES256', use: 'sig' } as JsonWebKey & { kid: string }
}

const ALG = { name: 'ECDSA', namedCurve: 'P-256' }
const SIG = { name: 'ECDSA', hash: 'SHA-256' }

export async function sign(claims: Claims, priv: PrivateJwk): Promise<string> {
  const key = await crypto.subtle.importKey('jwk', priv, ALG, false, ['sign'])
  const head = b64u(enc.encode(JSON.stringify({ alg: 'ES256', typ: 'JWT', kid: priv.kid })))
  const body = b64u(enc.encode(JSON.stringify(claims)))
  const sig = await crypto.subtle.sign(SIG, key, enc.encode(`${head}.${body}`))
  return `${head}.${body}.${b64u(sig)}`
}

// Checks signature, issuer and expiry. Audience is the caller's business:
// the service accepts any allowed origin, an app accepts only its own.
export async function verify(token: string, keys: JsonWebKey[], issuer: string): Promise<Claims | null> {
  try {
    const [head, body, sig] = token.split('.')
    if (!sig) return null
    const header = JSON.parse(dec.decode(unb64u(head))) as { alg: string; kid: string }
    if (header.alg !== 'ES256') return null
    const jwk = keys.find((k) => (k as { kid?: string }).kid === header.kid)
    if (!jwk) return null
    const key = await crypto.subtle.importKey('jwk', jwk, ALG, false, ['verify'])
    const ok = await crypto.subtle.verify(SIG, key, unb64u(sig), enc.encode(`${head}.${body}`))
    if (!ok) return null
    const claims = JSON.parse(dec.decode(unb64u(body))) as Claims
    if (claims.iss !== issuer) return null
    if (typeof claims.exp !== 'number' || claims.exp * 1000 < Date.now()) return null
    return claims
  } catch {
    return null
  }
}
