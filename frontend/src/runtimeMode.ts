/// <reference types="vite/client" />

declare global {
  interface Window {
    __SHADAI_DEMO_ONLY__?: unknown
  }
}

/** Runtime configuration is opt-in: strings and other truthy values never enable it. */
export function isDemoOnlyRuntime(flag: unknown, buildMode: string): boolean {
  return flag === true || buildMode === 'demo'
}

// Capture the deployment choice once, before the auth store or any page is initialized.
export const DEMO_ONLY = isDemoOnlyRuntime(
  typeof window === 'undefined' ? undefined : window.__SHADAI_DEMO_ONLY__,
  import.meta.env.MODE,
)
