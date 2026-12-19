import type { EvidenceTokens } from '@/api/evidence'

const MAX_TOKENS = (1n << 128n) - 1n

/** Preserve exact source token integers, including sums that exceed signed 64-bit. */
export function formatTokenCount(value: EvidenceTokens, locale: string, unknown: string): string {
  if (typeof value === 'number') {
    return Number.isSafeInteger(value) && value >= 0 ? new Intl.NumberFormat(locale).format(value) : unknown
  }
  if (typeof value !== 'string' || value.length > 39 || !/^(?:0|[1-9][0-9]*)$/.test(value)) return unknown
  const integer = BigInt(value)
  return integer <= MAX_TOKENS ? new Intl.NumberFormat(locale).format(integer) : unknown
}
