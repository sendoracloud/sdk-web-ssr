import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import { sendoraMiddleware } from "./middleware";
import { SD_ACCESS_COOKIE, SD_REFRESH_COOKIE } from "./tokens";

function base64url(s: string): string {
  return Buffer.from(s, "utf-8").toString("base64").replace(/=/g, "").replace(/\+/g, "-").replace(/\//g, "_");
}
function makeJwt(payload: Record<string, unknown>): string {
  return `${base64url(JSON.stringify({ alg: "RS256", typ: "JWT" }))}.${base64url(JSON.stringify(payload))}.sig`;
}
function makeRequest(path: string, cookies: Record<string, string> = {}): Request {
  const cookieHeader = Object.entries(cookies).map(([k, v]) => `${k}=${v}`).join("; ");
  return new Request(`https://app.example.com${path}`, {
    headers: cookieHeader ? { cookie: cookieHeader } : {},
  });
}

describe("sendoraMiddleware — config guardrails", () => {
  it("throws when publicKey is missing", () => {
    expect(() => sendoraMiddleware({ publicKey: "", protected: ["/dashboard"] })).toThrow(/pk_/);
  });

  it("throws when given an sk_ key (server-side secret never goes in middleware)", () => {
    expect(() => sendoraMiddleware({ publicKey: "sk_live_xxx", protected: ["/dashboard"] })).toThrow(/pk_/);
  });
});

describe("sendoraMiddleware — pass-through paths", () => {
  it("passes through unprotected paths without checking cookies", async () => {
    const mw = sendoraMiddleware({ publicKey: "pk_test", protected: ["/dashboard"] });
    const res = await mw(makeRequest("/about"));
    expect(res).toBeUndefined();
  });

  it("passes through publicPaths even when nested under a protected prefix", async () => {
    const mw = sendoraMiddleware({
      publicKey: "pk_test",
      protected: ["/"],
      publicPaths: ["/login", "/api/public"],
    });
    expect(await mw(makeRequest("/login"))).toBeUndefined();
    expect(await mw(makeRequest("/api/public/health"))).toBeUndefined();
  });
});

describe("sendoraMiddleware — protected paths", () => {
  let originalFetch: typeof globalThis.fetch;
  beforeEach(() => { originalFetch = globalThis.fetch; });
  afterEach(() => { globalThis.fetch = originalFetch; });

  it("passes through when sd_at cookie is valid + non-expired", async () => {
    const future = Math.floor(Date.now() / 1000) + 600;
    const tok = makeJwt({ sub: "u", org: "o", email: null, iat: 0, exp: future });
    const mw = sendoraMiddleware({ publicKey: "pk_test", protected: ["/dashboard"] });
    expect(await mw(makeRequest("/dashboard", { [SD_ACCESS_COOKIE]: tok }))).toBeUndefined();
  });

  it("redirects to loginPath with bounce-back when no cookies present", async () => {
    const mw = sendoraMiddleware({ publicKey: "pk_test", protected: ["/dashboard"], loginPath: "/signin" });
    const res = await mw(makeRequest("/dashboard/billing?tab=invoices"));
    expect(res).toBeDefined();
    expect(res!.status).toBe(307);
    const location = res!.headers.get("location")!;
    const target = new URL(location);
    expect(target.pathname).toBe("/signin");
    expect(target.searchParams.get("from")).toBe("/dashboard/billing?tab=invoices");
  });

  it("attempts silent refresh when access expired AND refresh cookie present", async () => {
    const past = Math.floor(Date.now() / 1000) - 3600;
    const expiredTok = makeJwt({ sub: "u", org: "o", email: null, iat: 0, exp: past });
    const calls: { url?: string }[] = [];
    globalThis.fetch = vi.fn(async (url: string) => {
      calls.push({ url });
      return new Response(JSON.stringify({
        success: true,
        data: { accessToken: makeJwt({ sub: "u", org: "o", email: null, iat: 0, exp: Date.now() / 1000 + 600 }), refreshToken: "rt-new", expiresIn: 600 },
      }), { status: 200 });
    }) as unknown as typeof globalThis.fetch;

    const mw = sendoraMiddleware({ publicKey: "pk_test", protected: ["/dashboard"] });
    const res = await mw(makeRequest("/dashboard", {
      [SD_ACCESS_COOKIE]: expiredTok,
      [SD_REFRESH_COOKIE]: "rt-old",
    }));
    expect(res).toBeUndefined(); // pass-through after successful rotation
    expect(calls).toHaveLength(1);
    expect(calls[0]!.url).toMatch(/\/api\/v1\/auth-service\/token\/refresh$/);
  });

  it("redirects to login when refresh fails (eg. reuse-detection)", async () => {
    const past = Math.floor(Date.now() / 1000) - 3600;
    const expiredTok = makeJwt({ sub: "u", org: "o", email: null, iat: 0, exp: past });
    globalThis.fetch = vi.fn(async () => new Response(JSON.stringify({ success: false }), { status: 401 })) as unknown as typeof globalThis.fetch;

    const mw = sendoraMiddleware({ publicKey: "pk_test", protected: ["/dashboard"] });
    const res = await mw(makeRequest("/dashboard", {
      [SD_ACCESS_COOKIE]: expiredTok,
      [SD_REFRESH_COOKIE]: "rt-stolen",
    }));
    expect(res).toBeDefined();
    expect(res!.status).toBe(307);
    expect(res!.headers.get("location")).toContain("/login");
  });

  it("respects rotateOnExpiry: false — expired token redirects without refresh attempt", async () => {
    const past = Math.floor(Date.now() / 1000) - 3600;
    const expiredTok = makeJwt({ sub: "u", org: "o", email: null, iat: 0, exp: past });
    const fetchSpy = vi.fn();
    globalThis.fetch = fetchSpy as unknown as typeof globalThis.fetch;

    const mw = sendoraMiddleware({
      publicKey: "pk_test",
      protected: ["/dashboard"],
      rotateOnExpiry: false,
    });
    const res = await mw(makeRequest("/dashboard", {
      [SD_ACCESS_COOKIE]: expiredTok,
      [SD_REFRESH_COOKIE]: "rt-here",
    }));
    expect(res).toBeDefined();
    expect(res!.status).toBe(307);
    expect(fetchSpy).not.toHaveBeenCalled();
  });
});
