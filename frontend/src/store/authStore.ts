import { create } from 'zustand'
import { persist } from 'zustand/middleware'
import type { CurrentUser } from '@/types'
import { authService } from '@/services'
import { tokenStore } from '@/services/tokenStore'

interface AuthState {
  user: CurrentUser | null
  isAuthenticated: boolean
  isLoading: boolean
  /** True once the initial session-restore (cookie refresh + /auth/me) settles. */
  hasBootstrapped: boolean
  setUser: (user: CurrentUser | null) => void
  login: (email: string, password: string) => Promise<void>
  register: (payload: { email: string; password: string; confirm_password: string; full_name?: string }) => Promise<void>
  logout: () => Promise<void>
  fetchMe: () => Promise<void>
  bootstrap: () => Promise<void>
  isAdmin: () => boolean
}

export const useAuthStore = create<AuthState>()(
  persist(
    (set, get) => ({
      user: null,
      // Access token is memory-only, so after a reload this is false until
      // bootstrap() restores the session via the HttpOnly refresh cookie.
      isAuthenticated: authService.isAuthenticated(),
      isLoading: true,
      hasBootstrapped: false,

      setUser: (user) => set({ user, isAuthenticated: !!user }),

      login: async (email, password) => {
        set({ isLoading: true })
        try {
          // The login response carries the tokens (access in body, refresh in
          // the HttpOnly cookie) but NOT the profile — fetch it explicitly so
          // the UI is populated without requiring a reload.
          await authService.login({ email, password })
          const user = await authService.getMe()
          set({ user, isAuthenticated: true, isLoading: false })
        } catch (err) {
          set({ isLoading: false })
          throw err
        }
      },

      register: async (payload) => {
        set({ isLoading: true })
        try {
          // Registration returns the user only (no tokens). The caller
          // redirects to /login for the cookie session.
          const user = await authService.register(payload)
          set({ user, isAuthenticated: false, isLoading: false })
        } catch (err) {
          set({ isLoading: false })
          throw err
        }
      },

      logout: async () => {
        await authService.logout()
        set({ user: null, isAuthenticated: false })
      },

      fetchMe: async () => {
        if (!authService.isAuthenticated()) {
          set({ user: null, isAuthenticated: false })
          return
        }
        try {
          const user = await authService.getMe()
          set({ user, isAuthenticated: true })
        } catch {
          set({ user: null, isAuthenticated: false })
        }
      },

      // Restore the session on app load: if no in-memory access token (fresh
      // page load), exchange the HttpOnly refresh cookie for a new access
      // token, then fetch the profile. Never blocks on the network longer
      // than the backend refresh TTL; on any failure the user is logged out.
      bootstrap: async () => {
        if (!authService.isAuthenticated()) {
          try {
            const { access_token } = await authService.refreshToken()
            tokenStore.set(access_token)
            // Mirror the header set in authService.refreshToken's axios call.
            // (api.ts response interceptor handles subsequent 401s.)
          } catch {
            tokenStore.clear()
          }
        }
        await get().fetchMe()
        set({ isLoading: false, hasBootstrapped: true })
      },

      isAdmin: () => {
        const user = get().user
        return user?.role === 'ADMIN' || user?.roles?.includes('ADMIN') || false
      },
    }),
    {
      name: 'phishguard-auth',
      // Only the profile (non-sensitive) is persisted — never tokens.
      partialize: (state) => ({ user: state.user }),
    }
  )
)
