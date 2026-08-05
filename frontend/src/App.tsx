import { useState, useEffect, lazy, Suspense, type ReactNode } from 'react'
import { BrowserRouter, Navigate, Route, Routes } from 'react-router-dom'
import { Toaster } from 'react-hot-toast'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { Loader2 } from 'lucide-react'
import AppLayout from '@/components/layout/AppLayout'
import { CommandPalette } from '@/components/ui/command-palette'
import { ErrorBoundary } from '@/components/ui/error-boundary'
import { PublicOnlyRoute, RequireAdmin, RequireAuth } from '@/components/auth/RouteGuards'
import { useAuthStore } from '@/store/authStore'

// ── Route-level code splitting ───────────────────────────────────────────────
// Each page is loaded on demand, keeping the initial bundle small.
const LandingPage = lazy(() => import('./pages/LandingPage'))
const DashboardPage = lazy(() => import('./pages/DashboardPage'))
const AnalysisPage = lazy(() => import('./pages/AnalysisPage'))
const LoginPage = lazy(() => import('./pages/LoginPage'))
const RegisterPage = lazy(() => import('./pages/RegisterPage'))
const ForgotPasswordPage = lazy(() => import('./pages/ForgotPasswordPage'))
const HistoryPage = lazy(() => import('./pages/HistoryPage'))
const ProfilePage = lazy(() => import('./pages/ProfilePage'))
const SettingsPage = lazy(() => import('./pages/SettingsPage'))
const AdminPage = lazy(() => import('./pages/AdminPage'))
const SOCDashboardPage = lazy(() => import('./pages/soc/SOCDashboard'))
const AlertsPage = lazy(() => import('./pages/soc/Alerts'))
const CasesPage = lazy(() => import('./pages/soc/Cases'))
const ThreatHuntingPage = lazy(() => import('./pages/soc/ThreatHunting'))
const IOCExplorerPage = lazy(() => import('./pages/soc/IOCExplorer'))
const GraphExplorerPage = lazy(() => import('./pages/soc/GraphExplorer'))
const TimelinePage = lazy(() => import('./pages/soc/Timeline'))
const ReportsPage = lazy(() => import('./pages/soc/Reports'))
const AIAssistantPage = lazy(() => import('./pages/soc/AIAssistant'))
const SOCBrainPage = lazy(() => import('./pages/soc/SOCBrain'))

const queryClient = new QueryClient({
  defaultOptions: {
    queries: {
      staleTime: 60_000,
      gcTime: 10 * 60_000,
      retry: 1,
      refetchOnWindowFocus: false,
      refetchOnReconnect: true,
    },
  },
})

/** Suspense fallback shown while a lazy route chunk is loading. */
function PageLoader() {
  return (
    <div className="flex min-h-[50vh] w-full flex-col items-center justify-center gap-3" role="status" aria-live="polite">
      <div className="relative flex h-12 w-12 items-center justify-center">
        <div className="absolute inset-0 rounded-xl bg-primary-500/15 animate-ping-slow" />
        <div className="relative flex h-10 w-10 items-center justify-center rounded-xl bg-gradient-to-br from-primary-500 to-ai-500 shadow-lg shadow-primary-500/25">
          <Loader2 className="h-5 w-5 animate-spin text-white" />
        </div>
      </div>
      <p className="text-xs font-semibold uppercase tracking-widest text-text-muted">Loading module…</p>
    </div>
  )
}

/** Send authenticated users to the console, everyone else to the landing page. */
function HomeRedirect() {
  const isAuthenticated = useAuthStore(s => s.isAuthenticated)
  return <Navigate to={isAuthenticated ? '/dashboard' : '/landing'} replace />
}

function AuthBootstrap({ children }: { children: ReactNode }) {
  const bootstrap = useAuthStore(state => state.bootstrap)
  const hasBootstrapped = useAuthStore(state => state.hasBootstrapped)

  useEffect(() => {
    bootstrap()
  }, [bootstrap])

  // Gate rendering until the session is restored (or confirmed absent) so
  // route guards never flash a redirect for cookie-authenticated users.
  if (!hasBootstrapped) {
    return <PageLoader />
  }

  return <>{children}</>
}

function App() {
  const [cmdPaletteOpen, setCmdPaletteOpen] = useState(false)

  // Global Ctrl+K / Cmd+K listener
  useEffect(() => {
    const handleKeyDown = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key === 'k') {
        e.preventDefault()
        setCmdPaletteOpen(true)
      }
    }
    window.addEventListener('keydown', handleKeyDown)
    return () => window.removeEventListener('keydown', handleKeyDown)
  }, [])

  return (
    <QueryClientProvider client={queryClient}>
      <BrowserRouter>
        <AuthBootstrap>
          <Toaster
            position="top-right"
            toastOptions={{
              style: {
                background: '#111827',
                color: '#F9FAFB',
                border: '1px solid rgba(255,255,255,0.1)',
                borderRadius: '12px',
                fontSize: '14px',
              },
              success: { iconTheme: { primary: '#10B981', secondary: '#F9FAFB' } },
              error: { iconTheme: { primary: '#EF4444', secondary: '#F9FAFB' } },
            }}
          />
          <CommandPalette open={cmdPaletteOpen} onClose={() => setCmdPaletteOpen(false)} />
          <ErrorBoundary>
            <Suspense fallback={<PageLoader />}>
              <Routes>
                <Route path="/" element={<HomeRedirect />} />
                <Route path="/landing" element={<LandingPage />} />

                <Route element={<PublicOnlyRoute />}>
                  <Route path="/login" element={<LoginPage />} />
                  <Route path="/register" element={<RegisterPage />} />
                  <Route path="/forgot-password" element={<ForgotPasswordPage />} />
                </Route>

                <Route element={<RequireAuth />}>
                  <Route element={<AppLayout />}>
                    <Route path="/dashboard" element={<DashboardPage />} />
                    <Route path="/analyze" element={<AnalysisPage />} />
                    <Route path="/history" element={<HistoryPage />} />
                    <Route path="/profile" element={<ProfilePage />} />
                    <Route path="/settings" element={<SettingsPage />} />
                    {/* SOC Routes */}
                    <Route path="/soc/dashboard" element={<SOCDashboardPage />} />
                    <Route path="/soc/alerts" element={<AlertsPage />} />
                    <Route path="/soc/cases" element={<CasesPage />} />
                    <Route path="/soc/hunting" element={<ThreatHuntingPage />} />
                    <Route path="/soc/iocs" element={<IOCExplorerPage />} />
                    <Route path="/soc/graph" element={<GraphExplorerPage />} />
                    <Route path="/soc/timeline" element={<TimelinePage />} />
                    <Route path="/soc/reports" element={<ReportsPage />} />
                    <Route path="/soc/assistant" element={<AIAssistantPage />} />
                    <Route path="/soc/brain" element={<SOCBrainPage />} />
                  </Route>
                </Route>

                <Route element={<RequireAdmin />}>
                  <Route element={<AppLayout />}>
                    <Route path="/admin" element={<AdminPage />} />
                  </Route>
                </Route>

                <Route path="*" element={<Navigate to="/dashboard" replace />} />
              </Routes>
            </Suspense>
          </ErrorBoundary>
        </AuthBootstrap>
      </BrowserRouter>
    </QueryClientProvider>
  )
}

export default App
