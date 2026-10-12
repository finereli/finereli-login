# finereli login

One Google sign-in for every finereli app, at https://login.finereli.com.

Google knows a single OAuth client with a single redirect URI
(`https://login.finereli.com/callback/google`). Apps never talk to Google.
They send the user here, get back a one-time code, and trade it for a token
scoped to that app. A new app needs no Google Console visit, no client id and
no secret.

## How an app signs someone in

1. The app opens `https://login.finereli.com/start?return=<a URL in the app>`,
   in a popup or as a full redirect.
2. If this browser has signed in here before (a `__Host-` session cookie,
   one year), it goes straight back. Otherwise it goes through Google first.
3. It lands on the return URL with `?finereli_code=<code>` (one use, 60 s).
4. The app POSTs `{code}` to `/exchange` and gets
   `{ token, expiresAt, user: { sub, email, name, picture } }`.
5. The app sends `Authorization: Bearer <token>` to its own API, which checks
   it with the public key from `/jwks.json`.

Tokens are ES256 JWTs, 90 days, `aud` = the app's origin, so every other app
refuses a token from this one. `POST /refresh` with the token gets a fresh one
for the same app (the client does this once a day while in use). `sub` is the
Google account id, the same one any Google client sees, so an app moving here
from its own Google client keeps its users.

`?prompt=select_account` on `/start` skips the cookie and shows Google's
account chooser. `/logout?return=` forgets the session cookie.

## Which apps

`ALLOWED_ORIGINS` in `wrangler.jsonc`: `https://*.finereli.com`,
`https://finereli.com`, and localhost on any port. An app on another domain is
one more entry there. Anything else is refused, which is what keeps `/start`
and `/logout` from being open redirects.

The service only says who someone is. What they may do (notime: only Eli) is
each app's own business.

## Using it in an app

Use the pwa kit's `login/` item (`~/.claude/skills/pwa/kit/login/`), the
source of the two files in `client/`:

- `client/login.ts` (browser): `new FinereliLogin({ storageKey })`, then
  `handleRedirect()` once at startup, `signIn()`, `signOut()`, `token`, `user`,
  `onChange()`, `handleUnauthorized()` on a 401.
- `client/verify.ts` (Worker): `verifyLogin(request, { audience: [prod origin,
  'http://localhost:5173'] })` returns the claims or null.

100 Shots (finereli/100habits) is the first app on it: see its `worker/` and
`src/lib/account.svelte.ts`.

## Setup and deploy

- Google Cloud project "finereli", one Web OAuth client. Redirect URI
  `https://login.finereli.com/callback/google`, JavaScript origin
  `https://login.finereli.com` (unused), scopes openid/email/profile,
  published (not Testing).
- `GOOGLE_CLIENT_ID` is a var in `wrangler.jsonc`.
- Secrets: `GOOGLE_CLIENT_SECRET` (also in Eli's 1Password and the cloud
  environment, with the client id), and `SIGNING_KEY`
  (`npm run key | npx wrangler secret put SIGNING_KEY`). The key exists only
  in the secret. Replacing it signs everyone out of every app once; their
  next sign-in is a tap.
- KV `CODES` holds one-time codes and sign-in states, nothing else.
- `npm test`, `npm run check`, `npm run deploy`.
