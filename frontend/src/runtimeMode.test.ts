import { describe, expect, it } from 'vitest'
import { isDemoOnlyRuntime } from './runtimeMode'

describe('standalone demo opt-in', () => {
  it.each([undefined, null, false, 'true', 'false', 0, 1, {}, []])('keeps an unknown runtime flag %j in normal mode', flag => {
    expect(isDemoOnlyRuntime(flag, 'production')).toBe(false)
  })
  it('accepts only the boolean runtime flag or the dedicated build mode', () => {
    expect(isDemoOnlyRuntime(true, 'production')).toBe(true)
    expect(isDemoOnlyRuntime(false, 'demo')).toBe(true)
    expect(isDemoOnlyRuntime(undefined, 'demonstration')).toBe(false)
    expect(isDemoOnlyRuntime(undefined, 'development')).toBe(false)
    expect(isDemoOnlyRuntime(undefined, 'test')).toBe(false)
  })
})
