import { describe, expect, it } from 'vitest'
import { originAllowed, parseOrigins, returnOrigin } from '../src/origins'

const list = parseOrigins('https://finereli.com, https://*.finereli.com, http://localhost:*, https://app.yaelfiner.com')

describe('originAllowed', () => {
  it.each([
    'https://finereli.com',
    'https://100shots.finereli.com',
    'https://a.b.finereli.com',
    'http://localhost:5173',
    'http://localhost',
    'https://app.yaelfiner.com',
  ])('allows %s', (o) => expect(originAllowed(o, list)).toBe(true))

  it.each([
    'http://100shots.finereli.com',
    'https://evilfinereli.com',
    'https://finereli.com.evil.com',
    'https://yaelfiner.com',
    'https://localhost:5173',
    'https://100shots.finereli.com/path',
    'javascript:alert(1)',
  ])('refuses %s', (o) => expect(originAllowed(o, list)).toBe(false))
})

describe('returnOrigin', () => {
  it('keeps paths and hashes, returns the origin', () => {
    expect(returnOrigin('https://100shots.finereli.com/#/h/abc', list)).toBe('https://100shots.finereli.com')
  })
  it('refuses relative and foreign URLs', () => {
    expect(returnOrigin('/foo', list)).toBeNull()
    expect(returnOrigin('https://evil.com/?x=https://finereli.com', list)).toBeNull()
    expect(returnOrigin(null, list)).toBeNull()
  })
})
