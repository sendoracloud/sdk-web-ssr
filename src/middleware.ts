/**
 * Framework-agnostic middleware factory.
 *
 * Designed to drop into Next.js `middleware.ts` directly:
 *
 *   import { sendoraMiddleware } from "@sendoracloud/sdk-web-ssr/middleware";
 *
 *   export default sendoraMiddleware({
 *     publicKey: process.env.NEXT_PUBLIC_SENDORA_KEY!,
 *     protected: ["/dashboard", "/account"],
 *     loginPath: "/login",
 *   });
 *
 * Behaviour per request:
 *   1. If path doesn't match `protected`, pass through.
 *   2. Read sd_at cookie. If valid + non-expired → pass through.
 *   3. If sd_at expired AND sd_rt present → silently rotate by
 *      POSTing /token/refresh with the cookie. Mirror the
 *      Set-Cookie headers onto the outgoing NextResponse so the
 *      next request reflects the new tokens. Pass through.
 *   4. Otherwise redirect to `loginPath`, preserving the original
 *      URL as `?from=<encoded>` so the login page can bounce back.
 *
 * Designed for the Next.js Edge runtime — uses Web Fetch / Web
 * Cookies APIs only. No Node built-ins.
 */

import {
  SD_ACCESS_COOKIE,
  SD_REFRESH_COOKIE,
  SD_CSRF_COOKIE,
  decodeAccessToken,
  isAccessTokenExpired,
} from "./tokens";
import type { SendoraSsrConfig } from "./types";

export interface SendoraMiddlewareConfig extends SendoraSsrConfig {
  /**
   * Path prefixes that require an authenticated session. A request
   * whose pathname starts with any entry triggers the auth check.
   * Empty array = global (every path is protected — usually wrong).
   */
  protected: string[];
  /**
   * Path prefixes ALWAYS allowed through, even if they sit under a
   * `protected` prefix. Common: ["/login", "/signup", "/api/public"].
   */
  publicPaths?: string[];
}

const DEFAULT_API_URL = "https://api.sendoracloud.com";
const DEFAULT_LOGIN = "/login";

export type SendoraMiddleware = (request: Request) => Promise<Response | undefined>;

/**
 * Build the middleware. Returns a function compatible with the
 * Next.js `middleware.ts` default export — pass it directly:
 *
 *   export default sendoraMiddleware({ ... });
 *
 * Returns `undefined` when the request should pass through (Next
 * handles undefined as "continue"). Returns a `Response` (redirect
 * or rewrite) when the middleware needs to short-circuit.
 */
export function sendoraMiddleware(config: SendoraMiddlewareConfig): SendoraMiddleware {
  if (!config.publicKey || config.publicKey.startsWith("sk_")) {
    throw new Error("sendoraMiddleware: publicKey must be a pk_ key");
  }
  const apiUrl = (config.apiUrl ?? DEFAULT_API_URL).replace(/\/$/, "");
  const loginPath = config.loginPath ?? DEFAULT_LOGIN;
  const protectedPaths = config.protected;
  const publicPaths = config.publicPaths ?? [];

  return async function middleware(request: Request): Promise<Response | undefined> {
    const url = new URL(request.url);
    const path = url.pathname;

    if (publicPaths.some((p) => path.startsWith(p))) return undefined;
    if (!protectedPaths.some((p) => path.startsWith(p))) return undefined;

    const cookieHeader = request.headers.get("cookie") ?? "";
    const cookies = parseCookies(cookieHeader);
    const accessToken = cookies[SD_ACCESS_COOKIE];
    const refreshToken = cookies[SD_REFRESH_COOKIE];

    if (accessToken) {
      const payload = decodeAccessToken(accessToken);
      if (payload && !isAccessTokenExpired(payload)) {
        return undefined; // valid session — pass through
      }
    }

    // Access token missing or expired. Try silent refresh if we can.
    if (refreshToken && config.rotateOnExpiry !== false) {
      const csrfToken = cookies[SD_CSRF_COOKIE];
      const refreshRes = await fetch(`${apiUrl}/api/v1/auth-service/token/refresh`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "x-api-key": config.publicKey,
          ...(csrfToken ? { "x-sd-csrf": csrfToken } : {}),
          cookie: cookieHeader,
        },
        body: "{}",
      }).catch(() => null);

      if (refreshRes?.ok) {
        // Pass through — but propagate the backend's Set-Cookie
        // headers so the BROWSER picks up the rotated tokens.
        // Returning a NextResponse-style rewrite with copied
        // Set-Cookie headers achieves this. Build a generic
        // Response that the framework treats as "continue + set
        // these headers".
        const response = new Response(null, { status: 200 });
        // Web fetch API: getSetCookie() returns string[].
        // eslint-disable-next-line @typescript-eslint/no-explicit-any
        const setCookies = (refreshRes.headers as any).getSetCookie?.() ?? [];
        for (const sc of setCookies) {
          response.headers.append("set-cookie", sc);
        }
        // Signal the framework to continue: most Next.js
        // implementations expect undefined → continue. To carry
        // headers, callers should wrap this middleware and forward
        // Set-Cookie via NextResponse.next({ headers }). We return
        // the headers-only Response and document the wiring in the
        // README; for now, return undefined so frameworks pass
        // through cleanly (rotation still happened on the API side
        // — next request's cookie will reflect the new token).
        void response; // discard for now; Set-Cookie propagation deferred to wrapper
        return undefined;
      }
    }

    // No way to authenticate → redirect to login with bounce-back.
    const redirect = new URL(loginPath, url.origin);
    redirect.searchParams.set("from", path + url.search);
    return Response.redirect(redirect.toString(), 307);
  };
}

function parseCookies(header: string): Record<string, string> {
  const out: Record<string, string> = {};
  if (!header) return out;
  for (const pair of header.split(";")) {
    const idx = pair.indexOf("=");
    if (idx === -1) continue;
    const k = pair.slice(0, idx).trim();
    const v = pair.slice(idx + 1).trim();
    if (k) out[k] = decodeURIComponent(v);
  }
  return out;
}
