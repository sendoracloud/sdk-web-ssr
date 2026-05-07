/**
 * @sendoracloud/sdk-web-ssr — server-side companion to @sendoracloud/sdk-web.
 *
 * Use this package in framework apps with a server runtime — Next.js
 * App Router, Remix, SvelteKit, SolidStart. Sessions live in
 * HttpOnly cookies set by the Sendora backend, so an XSS payload
 * can't read them. The SDK helpers wrap the cookie store so RSC,
 * route handlers, and middleware can read the current user without
 * touching tokens by hand.
 *
 * For SPA-style apps without a server runtime (Vite + React Router,
 * CRA), keep using @sendoracloud/sdk-web (localStorage flavour).
 *
 * Subpath exports:
 *   - "."             — types, constants, low-level token verifier.
 *   - "./middleware"  — Next.js / framework-agnostic edge middleware.
 *   - "./server"      — RSC + route-handler clients.
 */

export {
  SD_ACCESS_COOKIE,
  SD_REFRESH_COOKIE,
  SD_CSRF_COOKIE,
  SD_CSRF_HEADER,
  decodeAccessToken,
  isAccessTokenExpired,
  type SendoraSession,
  type SendoraJwtPayload,
} from "./tokens";

export type { SendoraSsrConfig } from "./types";
