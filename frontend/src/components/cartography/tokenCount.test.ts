import { describe, expect, it } from 'vitest'
import { formatTokenCount } from './tokenCount'

describe('exact token presentation', () => {
  it.each(['en', 'fr', 'zh-CN'])('preserves integer boundaries in %s', locale => {
    for (const value of [0n, 9007199254740991n, 9007199254740992n, 9223372036854775807n, (1n << 128n) - 1n]) {
      const wire = value <= BigInt(Number.MAX_SAFE_INTEGER) ? Number(value) : value.toString()
      expect(formatTokenCount(wire, locale, 'unknown')).toBe(new Intl.NumberFormat(locale).format(value))
    }
    expect(formatTokenCount(null, locale, 'unknown')).toBe('unknown')
  })
  it.each(['-1', '1e20', ' 123', '01', '', '1.5', '340282366920938463463374607431768211456', Number.MAX_SAFE_INTEGER + 1, NaN, Infinity])('declines imprecise or noncanonical %s', value => {
    expect(formatTokenCount(value, 'en', 'unknown')).toBe('unknown')
  })
})
