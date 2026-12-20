// After npm run build, or SHADAI_DEMO_ORIGIN=http://127.0.0.1:<demo-port>:
// node tooling/community-demo-smoke.mjs [temporary-screenshot-directory]
process.env.SHADAI_DEMO_ONLY = '1'
await import('./demo-smoke.mjs')
