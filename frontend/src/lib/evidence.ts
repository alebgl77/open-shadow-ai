/** Keep typed observations distinct from display samples and catalog identifiers. */
export function observedValues(evidence: unknown, field: 'extension_id' | 'local_port'): string[] {
  if (!evidence || typeof evidence !== 'object' || !('sample_observations' in evidence)) return []
  const samples = evidence.sample_observations
  if (!Array.isArray(samples)) return []
  const values = new Set<string>()
  for (const sample of samples) {
    if (sample?.field === field && typeof sample.value === 'string' && sample.value.trim()) values.add(sample.value)
  }
  return [...values]
}
