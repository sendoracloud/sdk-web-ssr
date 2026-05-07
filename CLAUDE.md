# @sendoracloud/sdk-web-ssr

Server-side companion to `@sendoracloud/sdk-web`. HttpOnly-cookie session helpers for Next.js / Remix / SvelteKit / SolidStart. For SPA-only apps use the SPA SDK; this one requires a server runtime.

## Surface

- `./middleware` — `sendoraMiddleware({ publicKey, protected, publicPaths?, loginPath?, rotateOnExpiry? })`. Edge-runtime friendly. Pass-through valid sessions, silent-rotate expired ones if refresh cookie present, redirect to login otherwise.
- `./server` — `createSendoraServerClient(cookieStore, config)` with `.getSession()`, `.refresh()`, `.signOut()`. Cookie adapter shape matches Next.js `cookies()` and Remix `parseCookies()` directly.
- `./client` — pure re-export of `@sendoracloud/sdk-web` (declared as **optional peer dep**). For client components only. NEVER import from middleware/server — sdk-web touches `window`, `localStorage`, `document`. Tree-shakes via the peer dep so versions evolve independently. Matches Supabase `@supabase/ssr` ↔ `@supabase/supabase-js` pattern.
- `.` — re-exports `decodeAccessToken`, `isAccessTokenExpired`, cookie name constants, types.

## Security model

- Cookies are **set by the backend** — this package never writes session tokens directly to `document.cookie`. The Sendora API issues `Set-Cookie` headers; the framework propagates them.
- `getSession` decodes the JWT but does NOT verify the signature. The backend re-verifies on every protected API call (authoritative). Local sig verification would require JWKS round-trip on every render.
- Refresh cookie is path-scoped to `/api/v1/auth-service/token` + `SameSite=Strict` so it never leaks to unrelated routes.
- CSRF: middleware echoes the `sd_csrf` cookie via `x-sd-csrf` header on `/refresh` (defence-in-depth — `/refresh` is also CSRF-exempt server-side because path-scoping + `SameSite=Strict` are the primary defences).

## Build / test

`npm run build` (tsup) → dist/{index,middleware,server}.{js,cjs,d.ts}. `npm test` (vitest, 33 tests).

## Publish

`npm publish --access public` (publishConfig.access already public). Public mirror at `github.com/sendoracloud/sdk-web-ssr` — same rsync pattern as the other SDKs.
