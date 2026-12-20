import { lazy, Suspense, useEffect } from 'react'
import { Navigate, Outlet, Route, Routes, useLocation } from 'react-router-dom'
import { useI18n } from '@/i18n'
import { useAuthStore } from '@/stores/auth'
import { restoreSession } from '@/api/auth'
import ErrorBoundary from '@/components/ui/ErrorBoundary'
import AppShell from '@/components/layout/AppShell'
import Login from '@/pages/Login'
import SsoCallback from '@/pages/SsoCallback'
import DemoEntry from '@/pages/DemoEntry'
import { DEMO_ONLY } from '@/runtimeMode'

const Dashboard = lazy(() => import('@/pages/Dashboard'))
const DiscoveryList = lazy(() => import('@/pages/DiscoveryList'))
const DetectionDetail = lazy(() => import('@/pages/DetectionDetail'))
const OAuthApps = lazy(() => import('@/pages/OAuthApps'))
const Extensions = lazy(() => import('@/pages/Extensions'))
const LocalAI = lazy(() => import('@/pages/LocalAI'))
const Governance = lazy(() => import('@/pages/Governance'))
const Catalog = lazy(() => import('@/pages/Catalog'))
const Sources = lazy(() => import('@/pages/Sources'))
const Network = lazy(() => import('@/pages/Network'))
const Settings = lazy(() => import('@/pages/Settings'))
const Cartography = lazy(() => import('@/pages/Cartography'))

function Workspace() {
  const { tr } = useI18n()
  const { pathname } = useLocation()
  const isAuthenticated = useAuthStore(s => s.isAuthenticated)
  const restoring = useAuthStore(s => s.restoring)
  if (restoring) return <p className="p-8 text-slate-400" role="status">{tr('Restoring your session…')}</p>
  if (!isAuthenticated) return <Navigate to="/login" replace />

  // Keep navigation and source polling mounted if a page chunk is slow or unavailable.
  return (
    <AppShell>
      <ErrorBoundary key={pathname}>
        <Suspense fallback={<p role="status" className="text-sm text-slate-400">{tr('Loading page…')}</p>}>
          <Outlet />
        </Suspense>
      </ErrorBoundary>
    </AppShell>
  )
}

export default function App() {
  // A reload keeps the HttpOnly session cookie. Recover the profile and CSRF token from it.
  useEffect(() => { if (!DEMO_ONLY) void restoreSession() }, [])
  return (
    <ErrorBoundary>
      <Routes>
        <Route path="/login" element={DEMO_ONLY ? <Navigate to="/dashboard" replace /> : <Login />} />
        <Route path="/auth/callback" element={DEMO_ONLY ? <Navigate to="/dashboard" replace /> : <SsoCallback />} />
        <Route path="/demo" element={<DemoEntry />} />
        <Route element={<Workspace />}>
          <Route path="/dashboard" element={<Dashboard />} />
          <Route path="/discoveries" element={<DiscoveryList />} />
          <Route path="/discoveries/:id" element={<DetectionDetail />} />
          <Route path="/oauth-apps" element={<OAuthApps />} />
          <Route path="/extensions" element={<Extensions />} />
          <Route path="/local-ai" element={<LocalAI />} />
          <Route path="/network" element={<Network />} />
          <Route path="/cartography" element={<Cartography />} />
          <Route path="/governance" element={<Governance />} />
          <Route path="/catalog" element={<Catalog />} />
          <Route path="/sources" element={<Sources />} />
          <Route path="/settings" element={<Settings />} />
          <Route path="*" element={<Navigate to="/dashboard" replace />} />
        </Route>
      </Routes>
    </ErrorBoundary>
  )
}
