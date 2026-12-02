# finereli-login

One Google sign-in for all my apps, at [login.finereli.com](https://login.finereli.com). It's a single Cloudflare Worker, and it's open source because the apps that use it make promises about encryption, and you should be able to check how the keys behind those promises are made.

Built by [@finereli](https://x.com/finereli).

It does two things:

- **It says who you are.** An app sends you here, you sign in with Google once, and the app gets back a token that only works for that app. Apps never talk to Google and hold no Google secrets. Adding a new app takes one line of config.
- **It hands an app's server a key for you.** Apps like [WhatsApp MCP](https://github.com/finereli/whatsapp-mcp) and [Pyramid](https://github.com/finereli/pyramid-mcp) use it to encrypt what they store about you. The same person always gets the same key in the same app, and a different key in every other app. The key is never stored anywhere: it's worked out fresh, from a master secret, the app's address and your Google account id, each time it's needed.

## What it guarantees, and what it doesn't

- **A leaked database is noise.** The apps store only data sealed with keys that come from here, and this service stores no keys, no users and no passwords. Its only storage holds one-time sign-in codes for 60 seconds.
- **A token from one app is useless in another.** Every token names the app it was made for, and apps refuse the rest.
- **Keys go to servers, never to browsers.** A browser that asks for one is refused.
- **The operator could derive your keys.** Whoever holds the master secret (me) can work out any person's key for any app. So the encryption protects you from leaks, stolen backups and anyone looking inside Cloudflare, but not from the person running this. The apps that use it say so, and the code here lets you check what that means. If that's not good enough, run the apps on your own Cloudflare account: WhatsApp MCP has a password mode built in, and Pyramid's sign-in is small enough to swap for your own in a few minutes. Or run your own copy of this service, and the whole set of apps with it.

## Run your own

Most people running one app for themselves don't need this: give the app its own sign-in instead. Run your own copy when you want several apps sharing one sign-in and per-app keys. You need a Cloudflare account and a Google Cloud OAuth client (see "Setup" below), and the apps point their `LOGIN_URL` at your copy.

---

# For agents, and people adapting this

## Shape of the thing

One Worker (`src/index.ts`), no database. Google knows a single OAuth client with a single redirect URI (`https://login.finereli.com/callback/google`). Apps never see it.

```
app → /start?return=<url in app>        → Google (or straight back, with the session cookie)
Google → /callback/google               → <url in app>?finereli_code=<one-time code, 60 s>
app → POST /exchange {code}             → { token, expiresAt, user: { sub, email, name, picture } }
app server → POST /exchange {code, key: true, keyVersion: 2}   → the same, plus key
app server → KeyApi.key(token, app?)    → { ok, sub, app, key, keyVersion }   (service binding only)
```

## Endpoints

- `GET /start?return=<url>[&prompt=select_account]`: sign in, land on `<url>?finereli_code=...`. A browser that signed in here before (the `__Host-finereli-session` cookie, one year) goes straight back. `prompt=select_account` skips the cookie and shows Google's account chooser. A return URL outside `ALLOWED_ORIGINS` is refused, which keeps this from being an open redirect.
- `GET /callback/google`: Google's redirect. Nothing else calls it.
- `POST /exchange {code}`: trade the code for a token. A browser redeeming it must be on the app it was issued to (`Origin` must equal the code's app). A server (no `Origin`) is trusted to know which app it is.
- `POST /refresh` with `Authorization: Bearer <token>`: a fresh token for the same app. The client does this once a day while in use.
- `GET /logout?return=<url>`: forget this browser's session cookie.
- `GET /jwks.json` (also `/.well-known/jwks.json`): the public key apps verify tokens with.

## Tokens

ES256 JWTs, 90 days, `iss` = `https://login.finereli.com`, `aud` = the app's origin. An app accepts only its own audience. `sub` is the Google account id, the same one any Google client sees, so an app moving here from its own Google client keeps its users. Verify with `client/verify.ts`, which caches the JWKS per isolate for an hour and refetches when a token names an unknown key (that's how a key rotation reaches apps).

## Data keys

`appKey(secret, aud, sub, version)` in `src/keys.ts`:

```
key = HKDF-SHA256(ikm = master secret, salt = app origin, info = "finereli-login:key:v<version>:<sub>"), 32 bytes, base64url
```

Nothing is stored, so the key is the same on every device and visit, and different per app. Apps should use it to wrap a random data key of their own rather than encrypt with it directly, so a change of master secret means rewrapping, not re-encrypting.

**Versions.** Version 1 derives from `KEY_SECRET`, version 2 from `KEY_SECRET_2`. `KEY_SECRET` leaked into an AI transcript in November 2026, so new apps start on version 2. An app moving from 1 to 2 asks for both keys during a window and rewraps each account at its owner's next sign-in.

**Two ways to get one:**

1. **At sign-in, from `/exchange`.** The app's server redeems the code itself with `{code, key: true, keyVersion: 2}`. Use this when the server handles the redirect (OAuth servers like Pyramid and WhatsApp MCP do).
2. **Later, from `KeyApi`.** Apps whose browser redeems the code (the pwa kit's popup flow) never see a key at `/exchange`. Their servers trade a person's token for the key through a Cloudflare service binding:

   ```jsonc
   "services": [{ "binding": "LOGIN", "service": "finereli-login", "entrypoint": "KeyApi" }]
   ```
   ```ts
   const r = await env.LOGIN.key(token)                                  // this app's key, version 2
   const p = await env.LOGIN.key(token, 'https://pyramid.finereli.com')  // a paired app's key
   ```

   A service binding reaches only Workers on the same Cloudflare account, so a token stolen from a browser is no use without one of them. A server may ask for another app's key only when `KEY_SHARES` pairs them (`from>to`, one way). Slow Reader's server already reads and writes a reader's Pyramid on their behalf, so `https://read.finereli.com>https://pyramid.finereli.com` lets Pyramid open it with the reader's token.

## Which apps

`ALLOWED_ORIGINS` in `wrangler.jsonc`, comma separated, with `*` wildcards: `https://finereli.com`, `https://*.finereli.com`, localhost on any port, and one workers.dev beta. An app on another domain is one more entry. The service only says who someone is. What they may do is each app's business.

## Using it in an app

The [pwa kit](https://github.com/finereli/pwa-kit)'s `kit/login/` item is the source of the two files in `client/` (kept here for the tests):

- `client/login.ts` (browser): `new FinereliLogin({ storageKey })`, then `handleRedirect()` once at startup, `signIn()`, `signOut()`, `token`, `user`, `onChange()`, `handleUnauthorized()` on a 401. Opens the sign-in in a popup and falls back to a full redirect.
- `client/verify.ts` (Worker): `verifyLogin(request, { audience: [prod origin, 'http://localhost:5173'] })` returns the claims or null.

Change a client file in the kit first, then copy it here and into the apps.

## Files

- `src/index.ts`: routes, the sign-in flow, sessions, `/exchange`, `/refresh`, and the `KeyApi` entrypoint.
- `src/keys.ts`: `appKey`, `keyFor` (what `KeyApi.key` runs), `KEY_SHARES` parsing.
- `src/jwt.ts`: ES256 sign and verify, JWKS.
- `src/google.ts`: Google's auth URL and code exchange.
- `src/origins.ts`: `ALLOWED_ORIGINS` matching.
- `client/`: the browser and Worker halves for apps.
- `scripts/make-key.mjs`: makes a signing key.

## Setup

1. **Google OAuth client** (Web application). Redirect URI `https://<your domain>/callback/google`, scopes openid, email, profile, published (not Testing). Put the client id in `wrangler.jsonc` (`GOOGLE_CLIENT_ID`).
2. **KV namespace** `CODES` for one-time codes and sign-in states: `wrangler kv namespace create CODES`, id into `wrangler.jsonc`.
3. **Secrets** (`wrangler secret put`):
   - `GOOGLE_CLIENT_SECRET`.
   - `SIGNING_KEY`: `npm run key | npx wrangler secret put SIGNING_KEY`. Replacing it signs everyone out of every app once; their next sign-in is a tap.
   - `KEY_SECRET_2` (and `KEY_SECRET` only for apps still on version 1): `npm run key-secret | npx wrangler secret put KEY_SECRET_2`. **Keep a copy somewhere safe and never rotate it.** Every key every app holds data under is derived from it. Lose it and all of that data is unreadable for good.
4. Set `ISSUER`, `ALLOWED_ORIGINS` and `KEY_SHARES` in `wrangler.jsonc`, then `npm run deploy` (it runs `npm run check` and `npm test` first).

## What to know before changing things

- **Never change `appKey`'s inputs.** The salt, the info string and the output encoding define every key in use. Changing any of them locks everyone out of every app's data. A new scheme is a new version.
- **Apps bind to `KeyApi` by name.** Renaming the entrypoint or the Worker breaks their deploys (a service binding must point at something that exists) and their key lookups.
- **`KEY_SHARES` widens access.** A pair lets one app's server open another app's data with a token. Add one only when the first app already acts on that data for the person.
- **Tests:** `npm test` (vitest, plain Node, with `cloudflare:workers` stubbed in `test/cloudflare-workers.ts`) and `npm run check`.
