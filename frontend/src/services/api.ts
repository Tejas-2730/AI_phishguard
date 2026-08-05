import axios, { AxiosError, AxiosInstance, InternalAxiosRequestConfig } from 'axios'
import toast from 'react-hot-toast'
import { tokenStore } from './tokenStore'

// Same-origin base URL: the Vite dev proxy (/api → backend) and the nginx
// production proxy keep the API same-origin, which is REQUIRED for the
// HttpOnly refresh cookie (SameSite=Lax) to be sent on /auth/refresh.
const BASE_URL =
  import.meta.env.VITE_API_URL ?? '/api/v1'

export const api: AxiosInstance = axios.create({
  baseURL: BASE_URL,
  timeout: 180_000,
  headers: { 'Content-Type': 'application/json' },
  // Send + receive the HttpOnly refresh cookie on every request.
  withCredentials: true,
})
// ── Request interceptor: inject JWT from memory ─────────────────────────────

api.interceptors.request.use((config: InternalAxiosRequestConfig) => {
  const token = tokenStore.get()
  if (token && config.headers) {
    config.headers.Authorization = `Bearer ${token}`
  }
  return config
})

// ── Response interceptor: handle auth errors and cookie-based refresh ────────

let isRefreshing = false
let failedQueue: Array<{ resolve: (v: string) => void; reject: (e: unknown) => void }> = []

const processQueue = (error: unknown, token: string | null) => {
  failedQueue.forEach(prom => (error ? prom.reject(error) : prom.resolve(token!)))
  failedQueue = []
}

api.interceptors.response.use(
  response => response,
  async (error: AxiosError) => {
    const originalRequest = error.config as InternalAxiosRequestConfig & { _retry?: boolean }
    const requestUrl = originalRequest?.url ?? ''

    if (
      requestUrl.includes('/auth/login') ||
      requestUrl.includes('/auth/register') ||
      requestUrl.includes('/auth/logout') ||
      // Never retry the refresh call itself: a 401 here means the cookie is
      // missing/expired. Retrying would fire a second refresh and then a hard
      // redirect, which would bounce unauthenticated users off public pages.
      requestUrl.includes('/auth/refresh')
    ) {
      return Promise.reject(error)
    }

    if (error.response?.status === 401 && !originalRequest._retry) {
      // The refresh token is carried by the HttpOnly cookie; no body is sent.
      if (isRefreshing) {
        return new Promise((resolve, reject) => {
          failedQueue.push({ resolve, reject })
        }).then(token => {
          originalRequest.headers.Authorization = `Bearer ${token}`
          return api(originalRequest)
        })
      }

      originalRequest._retry = true
      isRefreshing = true

      try {
        const { data } = await axios.post(`${BASE_URL}/auth/refresh`, undefined, {
          withCredentials: true,
          headers: { 'Content-Type': 'application/json' },
        })
        const { access_token } = data
        tokenStore.set(access_token)
        api.defaults.headers.common.Authorization = `Bearer ${access_token}`
        processQueue(null, access_token)
        originalRequest.headers.Authorization = `Bearer ${access_token}`
        return api(originalRequest)
      } catch (refreshError) {
        processQueue(refreshError, null)
        clearAuthAndRedirect()
        return Promise.reject(refreshError)
      } finally {
        isRefreshing = false
      }
    }

    // Show toast for non-auth errors
    if (error.response?.status !== 401) {
      if (error.code === 'ECONNABORTED' || error.message?.includes('timeout')) {
        toast.error("Request timed out. The server is taking too long to respond.")
      } else if (error.response?.status === 500) {
        if (requestUrl.includes('/shap/')) {
          toast.error("Unable to generate explanation. Backend returned no SHAP data.")
        } else {
          toast.error("Backend Internal Server Error (500). Please try again later.")
        }
      } else {
        const detail = (error.response?.data as { detail?: string })?.detail
        const shouldSkipToast = error.response?.status === 404 && (requestUrl.includes('/shap/') || requestUrl.includes('/ask') || requestUrl.includes('/assistant/'))
        if (detail && error.response?.status !== 422 && !shouldSkipToast) {
          toast.error(detail)
        } else if (!error.response) {
          toast.error("Network error. Please check your connection or backend server status.")
        } else if (!error.response.data && !shouldSkipToast) {
          toast.error("Received empty response from the server.")
        }
      }
    } else {
      // 401 that could not be recovered via refresh (refresh itself failed).
      if (requestUrl.includes('/auth/refresh')) {
        toast.error("Session expired. Please log in again.")
      }
    }

    return Promise.reject(error)
  }
)

function clearAuthAndRedirect() {
  tokenStore.clear()
  delete api.defaults.headers.common.Authorization
  window.location.href = '/login'
}

export default api
