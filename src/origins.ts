// Which apps may receive a login. A pattern is an origin, with `*` allowed as
// the leftmost subdomain label ("https://*.finereli.com") or as the port
// ("http://localhost:*"). Anything else is refused, which is what keeps
// /start from being an open redirect.

export function parseOrigins(list: string): string[] {
  return list.split(',').map((s) => s.trim()).filter(Boolean)
}

export function originAllowed(origin: string, patterns: string[]): boolean {
  let u: URL
  try { u = new URL(origin) } catch { return false }
  if (u.origin !== origin) return false
  return patterns.some((p) => matches(u, p))
}

function matches(u: URL, pattern: string): boolean {
  const m = /^(https?):\/\/(\*\.)?([^:/*]+)(?::(\*|\d+))?$/.exec(pattern)
  if (!m) return false
  const [, scheme, wild, host, port] = m
  if (u.protocol !== `${scheme}:`) return false
  if (wild ? !u.hostname.endsWith(`.${host}`) : u.hostname !== host) return false
  if (port === '*') return true
  return u.port === (port ?? '')
}

// The origin of a return URL, or null when it isn't an absolute http(s) URL
// from an allowed app.
export function returnOrigin(returnUrl: string | null, patterns: string[]): string | null {
  if (!returnUrl) return null
  try {
    const u = new URL(returnUrl)
    return originAllowed(u.origin, patterns) ? u.origin : null
  } catch {
    return null
  }
}
