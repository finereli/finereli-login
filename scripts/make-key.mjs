// Make a new ES256 signing key and print it as the JSON the SIGNING_KEY
// secret holds. Usage: node scripts/make-key.mjs | npx wrangler secret put SIGNING_KEY
const { privateKey } = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify'])
const jwk = await crypto.subtle.exportKey('jwk', privateKey)
const kid = new Date().toISOString().slice(0, 10)
process.stdout.write(JSON.stringify({ kty: jwk.kty, crv: jwk.crv, x: jwk.x, y: jwk.y, d: jwk.d, kid }))
