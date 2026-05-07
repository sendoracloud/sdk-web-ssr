/**
 * Server-side client for RSC + route handlers + server actions.
 *
 * Framework-agnostic shape: caller passes a `cookieStore` adapter
 * exposing `get(name): { value: string } | undefined`. Next.js
 * `cookies()` and Remix `parseCookies()` both satisfy this. Same
 * for SvelteKit's `cookies` object on `event.cookies`.
 *
 * The client surfaces three primitives:
 *   - `getSession()` — synchronous read of the access cookie. Returns
 *     a typed SendoraSession or null. Stale tokens (past exp) are
 *     filtered out — call `refresh()` if you need to keep them.
 *   - `refresh()` — async POST to /auth-service/token/refresh using
 *     the path-scoped sd_rt cookie. Returns the new tokens.
 *   - `signOut()` — async POST to /auth-service/token/revoke + cookie
 *     clear. Caller is responsible for the client-side redirect.
 *
 * Lifetime: instantiate once per request. Don't share across
 * requests — different users will collide in the cookie state.
 */

import type { SendoraSsrConfig } from "./types";
import {
  SD_ACCESS_COOKIE,
  SD_REFRESH_COOKIE,
  SD_CSRF_COOKIE,
  decodeAccessToken,
  isAccessTokenExpired,
  type SendoraSession,
} from "./tokens";

export interface CookieAdapter {
  /** Read a cookie value by name. Mirrors Next.js `cookies().get(name)`. */
  get(name: string): { value: string } | undefined;
  /**
   * Optional setter — required only if you want refresh + signOut
   * to mutate cookies in-place (Next.js Server Actions support this;
   * RSC reads do not). When omitted, refresh/signOut still complete
   * the server-side rotation but the framework must propagate the
   * Set-Cookie headers from the API response itself.
   */
  set?(name: string, value: string, opts?: CookieSetOptions): void;
  /** Delete a cookie. */
  delete?(name: string, opts?: CookieSetOptions): void;
}

export interface CookieSetOptions {
  domain?: string;
  path?: string;
  maxAge?: number;
  httpOnly?: boolean;
  secure?: boolean;
  sameSite?: "lax" | "strict" | "none";
}

const DEFAULT_API_URL = "https://api.sendoracloud.com";

export interface SendoraServerClient {
  getSession(): SendoraSession | null;
  refresh(): Promise<SendoraSession | null>;
  signOut(): Promise<void>;
}

export function createSendoraServerClient(
  cookieStore: CookieAdapter,
  config: SendoraSsrConfig,
): SendoraServerClient {
  if (!config.publicKey) {
    throw new Error("createSendoraServerClient: publicKey required");
  }
  if (config.publicKey.startsWith("sk_")) {
    throw new Error("createSendoraServerClient: refusing sk_ key — use a pk_ public key");
  }
  const apiUrl = (config.apiUrl ?? DEFAULT_API_URL).replace(/\/$/, "");

  function readSession(): SendoraSession | null {
    const cookie = cookieStore.get(SD_ACCESS_COOKIE);
    if (!cookie?.value) return null;
    const payload = decodeAccessToken(cookie.value);
    if (!payload) return null;
    if (isAccessTokenExpired(payload) && config.rotateOnExpiry !== false) {
      // Caller can call refresh() to attempt rotation. Surface the
      // expired state by returning null so route guards default to
      // unauthenticated unless they opt into rotation.
      return null;
    }
    return {
      userId: payload.sub,
      orgId: payload.org,
      email: payload.email,
      isAnonymous: payload.is_anonymous === true,
      expiresAt: payload.exp,
      payload,
    };
  }

  async function refresh(): Promise<SendoraSession | null> {
    const refreshCookie = cookieStore.get(SD_REFRESH_COOKIE);
    if (!refreshCookie?.value) return null;
    const csrfCookie = cookieStore.get(SD_CSRF_COOKIE);
    const res = await fetch(`${apiUrl}/api/v1/auth-service/token/refresh`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "x-api-key": config.publicKey,
        // /token/refresh is exempt from CSRF (path-scoped cookie +
        // SameSite=Strict is the primary defence) but echo the
        // CSRF token anyway so the same call works on routes that
        // do enforce it.
        ...(csrfCookie?.value ? { "x-sd-csrf": csrfCookie.value } : {}),
        cookie: serializeCookieHeader([
          [SD_REFRESH_COOKIE, refreshCookie.value],
          ...(csrfCookie?.value ? [[SD_CSRF_COOKIE, csrfCookie.value]] as const : []),
        ]),
      },
      // Empty body — refresh route reads the cookie when body is empty.
      body: "{}",
    });
    if (!res.ok) {
      // Reuse-detection or expiry: backend already wiped its cookies
      // on the response. Mirror that locally if the adapter supports
      // mutation.
      if (cookieStore.delete) {
        cookieStore.delete(SD_ACCESS_COOKIE, { path: "/" });
        cookieStore.delete(SD_REFRESH_COOKIE, { path: "/api/v1/auth-service/token" });
        cookieStore.delete(SD_CSRF_COOKIE, { path: "/" });
      }
      return null;
    }
    const body = await res.json() as {
      success: boolean;
      data?: { accessToken: string; refreshToken: string; expiresIn: number; csrfToken?: string };
    };
    if (!body.success || !body.data) return null;
    // The Set-Cookie headers from the response are the source of
    // truth. If the adapter supports mutation, mirror them so the
    // CURRENT request handler (which reads cookieStore) sees the
    // fresh values. Otherwise frameworks like Next.js will pick up
    // the Set-Cookie via the upstream response automatically.
    if (cookieStore.set) {
      const baseOpts: CookieSetOptions = {
        secure: true,
        sameSite: "lax",
        ...(config.cookieDomain ? { domain: config.cookieDomain } : {}),
      };
      cookieStore.set(SD_ACCESS_COOKIE, body.data.accessToken, {
        ...baseOpts,
        httpOnly: true,
        path: "/",
        maxAge: body.data.expiresIn,
      });
      cookieStore.set(SD_REFRESH_COOKIE, body.data.refreshToken, {
        ...baseOpts,
        httpOnly: true,
        sameSite: "strict",
        path: "/api/v1/auth-service/token",
        maxAge: 30 * 24 * 60 * 60,
      });
      if (body.data.csrfToken) {
        cookieStore.set(SD_CSRF_COOKIE, body.data.csrfToken, {
          ...baseOpts,
          httpOnly: false,
          path: "/",
          maxAge: 30 * 24 * 60 * 60,
        });
      }
    }
    const payload = decodeAccessToken(body.data.accessToken);
    if (!payload) return null;
    return {
      userId: payload.sub,
      orgId: payload.org,
      email: payload.email,
      isAnonymous: payload.is_anonymous === true,
      expiresAt: payload.exp,
      payload,
    };
  }

  async function signOut(): Promise<void> {
    const refreshCookie = cookieStore.get(SD_REFRESH_COOKIE);
    const csrfCookie = cookieStore.get(SD_CSRF_COOKIE);
    if (refreshCookie?.value) {
      await fetch(`${apiUrl}/api/v1/auth-service/token/revoke`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "x-api-key": config.publicKey,
          ...(csrfCookie?.value ? { "x-sd-csrf": csrfCookie.value } : {}),
          cookie: serializeCookieHeader([
            [SD_REFRESH_COOKIE, refreshCookie.value],
            ...(csrfCookie?.value ? [[SD_CSRF_COOKIE, csrfCookie.value]] as const : []),
          ]),
        },
        body: "{}",
      }).catch(() => {
        // Network failure on signout — still wipe local cookies so
        // the user is locally signed out. Server cleanup happens on
        // the row's natural expiry.
      });
    }
    if (cookieStore.delete) {
      cookieStore.delete(SD_ACCESS_COOKIE, { path: "/" });
      cookieStore.delete(SD_REFRESH_COOKIE, { path: "/api/v1/auth-service/token" });
      cookieStore.delete(SD_CSRF_COOKIE, { path: "/" });
    }
  }

  return { getSession: readSession, refresh, signOut };
}

function serializeCookieHeader(pairs: ReadonlyArray<readonly [string, string]>): string {
  return pairs.map(([k, v]) => `${k}=${v}`).join("; ");
}
