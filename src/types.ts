/**
 * Configuration for the SSR SDK. Held by the framework adapter (the
 * Next.js middleware factory, server client factory) so app code
 * doesn't have to repeat the API URL and key on every call.
 */
export interface SendoraSsrConfig {
  /**
   * Sendora API base URL. Default: https://api.sendoracloud.com.
   * Override for self-hosted or non-prod environments.
   */
  apiUrl?: string;
  /**
   * Public API key (`pk_live_…` / `pk_test_…`). Required — the SDK
   * refuses sk_ keys outright since this code runs in a request-handling
   * context that an attacker could probe via misconfigured CSP /
   * leaked logs.
   */
  publicKey: string;
  /**
   * Cookie domain. Defaults to the Set-Cookie attribute issued by the
   * backend (so apex-spanning cookies "just work"). Override only if
   * the SSR app is on a domain that doesn't match the cookies'
   * scope — eg. a different apex behind a proxy.
   */
  cookieDomain?: string;
  /**
   * Path the user is redirected to when middleware finds no valid
   * session. Default: "/login".
   */
  loginPath?: string;
  /**
   * If true, the verifier accepts an expired access token as long as
   * the refresh cookie is present and the middleware will trigger
   * silent rotation. Default: true. Set to false for stricter zero-grace
   * postures (eg. financial dashboards) where any expired token is
   * an immediate redirect to /login.
   */
  rotateOnExpiry?: boolean;
}
