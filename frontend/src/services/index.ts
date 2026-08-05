import api from './api'
import { tokenStore } from './tokenStore'
import type {
  AuthResponse, ChangePasswordRequest, CurrentUser, LoginRequest, ProfileUpdateRequest, RegisterRequest, TokenResponse, User,
  AnalyzeURLRequest, AnalysisResult, AnalysisSummary, PaginatedResponse,
  DashboardStats, DashboardTrends, SHAPAnalysis, SystemHealth,
  ModelVersion, AdminUserUpdate,
} from '@/types'

// ─── Auth Service ─────────────────────────────────────────────────────────────
// Access token: held in memory ONLY (tokenStore) — never persisted.
// Refresh token: HttpOnly Secure cookie set by the backend — never read here.

// Single-flight guard for refresh: React StrictMode (dev) double-mounts
// AuthBootstrap, which fires two concurrent bootstrap() → refreshToken()
// calls. The backend ROTATES the refresh token on first use, so the second
// concurrent request would send an already-revoked token → 401 → logout.
// Sharing one in-flight promise makes the outcome deterministic.
let refreshInFlight: Promise<TokenResponse> | null = null

export const authService = {
  async login(data: LoginRequest): Promise<AuthResponse> {
    const res = await api.post<AuthResponse>('/auth/login', data)
    const { access_token, user } = res.data
    // The backend sets the refresh token as an HttpOnly cookie; only the
    // short-lived access token is kept in memory.
    tokenStore.set(access_token)
    api.defaults.headers.common.Authorization = `Bearer ${access_token}`
    return res.data
  },

  async register(data: RegisterRequest): Promise<CurrentUser> {
    // Registration returns the created user (no tokens). The UI redirects to
    // /login so the user signs in and obtains the cookie session.
    const res = await api.post<CurrentUser>('/auth/register', data)
    return res.data
  },

  async logout(): Promise<void> {
    // The backend revokes the refresh token from the HttpOnly cookie and
    // clears it; nothing sensitive is stored client-side to clean up.
    await api.post('/auth/logout', undefined).catch(() => { })
    tokenStore.clear()
    delete api.defaults.headers.common.Authorization
  },

  async getMe(): Promise<CurrentUser> {
    const res = await api.get<CurrentUser>('/auth/me')
    return res.data
  },

  async updateProfile(data: ProfileUpdateRequest): Promise<CurrentUser> {
    const res = await api.put<CurrentUser>('/auth/profile', data)
    return res.data
  },

  async changePassword(data: ChangePasswordRequest): Promise<void> {
    await api.put('/auth/change-password', data)
  },

  async refreshToken(): Promise<TokenResponse> {
    // No body: the refresh token travels in the HttpOnly cookie. If a refresh
    // is already in flight (StrictMode double-effect, concurrent 401s), reuse
    // it instead of firing a second request against a rotated token.
    if (!refreshInFlight) {
      refreshInFlight = api
        .post<TokenResponse>('/auth/refresh', undefined)
        .then(res => res.data)
        .finally(() => {
          refreshInFlight = null
        })
    }
    return refreshInFlight
  },

  async requestPasswordReset(email: string): Promise<void> {
    await api.post('/auth/password-reset', { email })
  },

  async confirmPasswordReset(token: string, new_password: string): Promise<void> {
    await api.post('/auth/password-reset/confirm', { token, new_password })
  },

  isAuthenticated(): boolean {
    return !!tokenStore.get()
  },
}

// ─── Analysis Service ─────────────────────────────────────────────────────────

export const analysisService = {
  async analyzeUrl(data: AnalyzeURLRequest, signal?: AbortSignal): Promise<AnalysisResult> {
    const res = await api.post<AnalysisResult>(
      "/analysis",
      data,
      { signal }
    )
    console.log("API RESPONSE:", res.data)

    return res.data
  },

  async getAnalysis(id: string): Promise<AnalysisResult> {
    const res = await api.get<AnalysisResult>(`/analysis/${id}`)
    return res.data
  },

  async deleteAnalysis(id: string): Promise<void> {
    await api.delete(`/analysis/${id}`)
  },

  async getHistory(params?: {
    page?: number
    page_size?: number
    verdict?: string
    min_risk_score?: number
    max_risk_score?: number
  }): Promise<PaginatedResponse<AnalysisSummary>> {
    const res = await api.get<PaginatedResponse<AnalysisSummary>>('/predictions/', { params })
    return res.data
  },

  async getPredictionStats(): Promise<{
    total_scans: number
    verdict_distribution: Record<string, number>
    average_confidence: number
    average_risk_score: number
    detection_rate: number
  }> {
    const res = await api.get('/predictions/stats')
    return res.data
  },

  async getThreatIntelDetail(analysisId: string) {
    const res = await api.get(`/analysis/${analysisId}/threat-intel`)
    return res.data
  },

  async getFeatures(analysisId: string) {
    const res = await api.get(`/analysis/${analysisId}/features`)
    return res.data
  },
}

// ─── Dashboard Service ────────────────────────────────────────────────────────

export const dashboardService = {
  async getStats(): Promise<DashboardStats> {
    const res = await api.get<DashboardStats>('/dashboard/stats')
    return res.data
  },

  async getTrends(days: number = 30): Promise<DashboardTrends> {
    const res = await api.get<DashboardTrends>('/dashboard/trends', { params: { days } })
    return res.data
  },
}

// ─── SHAP Service ─────────────────────────────────────────────────────────────

export const shapService = {
  async getLocalExplanation(analysisId: string): Promise<SHAPAnalysis> {
    const res = await api.get<SHAPAnalysis>(`/shap/${analysisId}`)
    return res.data
  },

  async getGlobalExplanation(modelName: string = 'xgb') {
    const res = await api.get(`/shap/global/${modelName}`)
    return res.data
  },
}

// ─── Admin Service ────────────────────────────────────────────────────────────

export const adminService = {
  async getUsers(page = 1, page_size = 20) {
    const res = await api.get('/admin/users', { params: { page, page_size } })
    return res.data
  },

  async updateUser(userId: string, data: AdminUserUpdate) {
    const res = await api.patch<User>(`/admin/users/${userId}`, data)
    return res.data
  },

  async deleteUser(userId: string): Promise<void> {
    await api.delete(`/admin/users/${userId}`)
  },

  async getSystemHealth(): Promise<SystemHealth> {
    const res = await api.get<SystemHealth>('/admin/system/health')
    return res.data
  },

  async getModelVersions(): Promise<ModelVersion[]> {
    const res = await api.get<ModelVersion[]>('/admin/models')
    return res.data
  },

  async setActiveModel(modelType: string, version: string): Promise<void> {
    await api.post(`/admin/models/${modelType}/activate`, { version })
  },

  async getAuditLogs(page = 1) {
    const res = await api.get('/admin/audit-logs', { params: { page } })
    return res.data
  },
}