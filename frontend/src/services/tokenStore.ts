/**
 * In-memory access-token store.
 *
 * The access token is deliberately NEVER persisted (no localStorage / sessionStorage).
 * It lives for the lifetime of the browser tab only, so XSS cannot exfiltrate a
 * long-lived credential and tokens are wiped on every page load. The session is
 * restored on boot via the HttpOnly refresh cookie (see authStore.bootstrap).
 */
let accessToken: string | null = null

export const tokenStore = {
  get: (): string | null => accessToken,
  set: (token: string | null): void => {
    accessToken = token
  },
  clear: (): void => {
    accessToken = null
  },
}
