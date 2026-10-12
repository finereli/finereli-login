// The Google side: the authorization code flow with the one OAuth client.
// The ID token arrives straight from Google's token endpoint over TLS, so its
// payload can be read without checking the signature (OIDC Core 3.1.3.7).

import type { Env } from './index'
import { unb64u } from './jwt'

const AUTH = 'https://accounts.google.com/o/oauth2/v2/auth'
const TOKEN = 'https://oauth2.googleapis.com/token'

export function googleAuthUrl(env: Env, redirectUri: string, state: string, chooseAccount: boolean): string {
  const u = new URL(AUTH)
  u.searchParams.set('client_id', env.GOOGLE_CLIENT_ID)
  u.searchParams.set('redirect_uri', redirectUri)
  u.searchParams.set('response_type', 'code')
  u.searchParams.set('scope', 'openid email profile')
  u.searchParams.set('state', state)
  if (chooseAccount) u.searchParams.set('prompt', 'select_account')
  return u.toString()
}

export async function exchangeGoogleCode(env: Env, code: string, redirectUri: string) {
  const res = await fetch(TOKEN, {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({
      code,
      client_id: env.GOOGLE_CLIENT_ID,
      client_secret: env.GOOGLE_CLIENT_SECRET,
      redirect_uri: redirectUri,
      grant_type: 'authorization_code',
    }),
  })
  if (!res.ok) throw new Error(`google token exchange ${res.status}: ${await res.text()}`)
  const { id_token } = (await res.json()) as { id_token: string }
  const p = JSON.parse(new TextDecoder().decode(unb64u(id_token.split('.')[1]))) as {
    sub: string; aud: string; email: string; email_verified?: boolean; name?: string; picture?: string
  }
  if (p.aud !== env.GOOGLE_CLIENT_ID) throw new Error('google id_token audience mismatch')
  return { sub: p.sub, email: p.email, email_verified: !!p.email_verified, name: p.name ?? p.email, picture: p.picture ?? '' }
}
