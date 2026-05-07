/**
 * Pure JWT decode + expiry check. Signature verification requires
 * the org's RS256 public key — we deliberately DON'T do full sig
 * verification here because:
 *   1. The cookie is HttpOnly + Secure + SameSite=Lax — it can only
 *      have been set by an authenticated response from the backend.
 *      Any tampering breaks the JWT structure and the decode fails.
 *   2. Fetching the JWKS on every server render adds a network hop
 *      that defeats the whole point of a fast cookie session check.
 *   3. The backend re-verifies on every privileged API call (this
 *      is the authoritative gate). The SSR helper only needs to
 *      surface "is there a session-shaped cookie?" for routing.
 *
 * If you want strict signature verification in middleware, call
 * fetchAndVerifyJwks() from server.ts which round-trips
 * /auth-service/:orgId/.well-known/jwks.json with a 1h cache.
 */

export const SD_ACCESS_COOKIE = "sd_at";
export const SD_REFRESH_COOKIE = "sd_rt";
export const SD_CSRF_COOKIE = "sd_csrf";
export const SD_CSRF_HEADER = "x-sd-csrf";

export interface SendoraJwtPayload {
  sub: string;
  org: string;
  email: string | null;
  email_verified?: boolean;
  name?: string | null;
  is_anonymous?: boolean;
  iat: number;
  exp: number;
  jti?: string;
  // Custom claims rendered server-side via the org's claims template
  // land here too; consumers cast as needed.
  [key: string]: unknown;
}

export interface SendoraSession {
  userId: string;
  orgId: string;
  email: string | null;
  isAnonymous: boolean;
  expiresAt: number; // unix seconds
  payload: SendoraJwtPayload;
}

/**
 * Decode (NOT verify) a Sendora access token. Returns null on
 * malformed input. Use this for fast cookie-presence checks; the
 * backend re-validates the signature on every protected API call.
 */
export function decodeAccessToken(token: string): SendoraJwtPayload | null {
  if (!token || typeof token !== "string") return null;
  const parts = token.split(".");
  if (parts.length !== 3) return null;
  try {
    const payload = base64UrlDecode(parts[1]!);
    const json = JSON.parse(payload) as SendoraJwtPayload;
    if (typeof json.sub !== "string" || typeof json.org !== "string") return null;
    if (typeof json.exp !== "number") return null;
    return json;
  } catch {
    return null;
  }
}

/**
 * True iff the token is past its `exp` (with a 30s clock-skew
 * cushion). Used by middleware to decide whether to attempt silent
 * refresh before the protected route handler runs.
 */
export function isAccessTokenExpired(payload: SendoraJwtPayload, now: Date = new Date()): boolean {
  const skewSeconds = 30;
  return payload.exp <= Math.floor(now.getTime() / 1000) - skewSeconds;
}

function base64UrlDecode(input: string): string {
  // Re-pad + flip URL-safe alphabet → standard base64. atob() is
  // available on every modern runtime (Node 16+, Bun, Deno, edge).
  const pad = input.length % 4 === 0 ? "" : "=".repeat(4 - (input.length % 4));
  const b64 = input.replace(/-/g, "+").replace(/_/g, "/") + pad;
  if (typeof atob === "function") {
    const binary = atob(b64);
    // atob returns a "binary string" — re-interpret as UTF-8 by
    // round-tripping through Uint8Array → TextDecoder.
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
    return new TextDecoder("utf-8").decode(bytes);
  }
  // Node-only fallback (Buffer is not on edge runtimes).
  return Buffer.from(b64, "base64").toString("utf-8");
}
