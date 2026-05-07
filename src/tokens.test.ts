import { describe, it, expect } from "vitest";
import { decodeAccessToken, isAccessTokenExpired } from "./tokens";

// Helper: hand-craft a JWT structurally so tests don't need a real
// signing key. Signature is meaningless — decoder doesn't verify it.
function makeJwt(payload: Record<string, unknown>): string {
  const header = base64url(JSON.stringify({ alg: "RS256", typ: "JWT" }));
  const body = base64url(JSON.stringify(payload));
  const sig = base64url("fake-signature");
  return `${header}.${body}.${sig}`;
}

function base64url(s: string): string {
  return Buffer.from(s, "utf-8").toString("base64").replace(/=/g, "").replace(/\+/g, "-").replace(/\//g, "_");
}

describe("decodeAccessToken", () => {
  it("decodes a well-formed Sendora JWT", () => {
    const tok = makeJwt({
      sub: "user-uuid",
      org: "org-uuid",
      email: "u@example.com",
      email_verified: true,
      is_anonymous: false,
      iat: 1_700_000_000,
      exp: 1_700_003_600,
    });
    const out = decodeAccessToken(tok);
    expect(out).not.toBeNull();
    expect(out!.sub).toBe("user-uuid");
    expect(out!.org).toBe("org-uuid");
    expect(out!.email).toBe("u@example.com");
    expect(out!.is_anonymous).toBe(false);
  });

  it("preserves arbitrary custom claims (claims template output)", () => {
    const tok = makeJwt({
      sub: "u", org: "o", email: null, iat: 0, exp: 1_999_999_999,
      tenant_tier: "enterprise",
      roles: ["admin", "billing"],
    });
    const out = decodeAccessToken(tok);
    expect(out).not.toBeNull();
    expect((out as Record<string, unknown>).tenant_tier).toBe("enterprise");
    expect((out as Record<string, unknown>).roles).toEqual(["admin", "billing"]);
  });

  it("returns null on empty / non-string input", () => {
    expect(decodeAccessToken("")).toBeNull();
    // @ts-expect-error testing runtime defensiveness
    expect(decodeAccessToken(null)).toBeNull();
    // @ts-expect-error testing runtime defensiveness
    expect(decodeAccessToken(undefined)).toBeNull();
  });

  it("returns null on a malformed JWT (wrong number of parts)", () => {
    expect(decodeAccessToken("not.a.jwt.at.all")).toBeNull();
    expect(decodeAccessToken("only.two")).toBeNull();
  });

  it("returns null when the payload is unparseable JSON", () => {
    const bad = `${base64url('{"alg":"RS256"}')}.${base64url("{not json")}.${base64url("sig")}`;
    expect(decodeAccessToken(bad)).toBeNull();
  });

  it("returns null when required claims are missing", () => {
    // Missing `sub`
    const tok = makeJwt({ org: "o", exp: 1_999_999_999 });
    expect(decodeAccessToken(tok)).toBeNull();
  });

  it("returns null when exp is missing or not a number", () => {
    const tok = makeJwt({ sub: "u", org: "o", exp: "not-a-number" });
    expect(decodeAccessToken(tok)).toBeNull();
  });
});

describe("isAccessTokenExpired", () => {
  it("returns false for a token whose exp is in the future", () => {
    const future = Math.floor(Date.now() / 1000) + 3600;
    expect(isAccessTokenExpired({ sub: "u", org: "o", email: null, iat: 0, exp: future })).toBe(false);
  });

  it("returns true for a token whose exp is well in the past", () => {
    expect(isAccessTokenExpired({ sub: "u", org: "o", email: null, iat: 0, exp: 1_000 })).toBe(true);
  });

  it("applies a 30s clock-skew cushion (token within skew window is still valid)", () => {
    // Token expires 10s ago — should still be considered valid
    // because 10s < 30s skew cushion.
    const tenSecondsAgo = Math.floor(Date.now() / 1000) - 10;
    expect(isAccessTokenExpired({ sub: "u", org: "o", email: null, iat: 0, exp: tenSecondsAgo })).toBe(false);
  });

  it("treats tokens past the skew window as expired", () => {
    const sixtySecondsAgo = Math.floor(Date.now() / 1000) - 60;
    expect(isAccessTokenExpired({ sub: "u", org: "o", email: null, iat: 0, exp: sixtySecondsAgo })).toBe(true);
  });
});
