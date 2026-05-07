import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import { createSendoraServerClient, type CookieAdapter } from "./server";
import { SD_ACCESS_COOKIE, SD_REFRESH_COOKIE, SD_CSRF_COOKIE } from "./tokens";

function base64url(s: string): string {
  return Buffer.from(s, "utf-8").toString("base64").replace(/=/g, "").replace(/\+/g, "-").replace(/\//g, "_");
}
function makeJwt(payload: Record<string, unknown>): string {
  return `${base64url(JSON.stringify({ alg: "RS256", typ: "JWT" }))}.${base64url(JSON.stringify(payload))}.sig`;
}
function inMemoryCookieStore(initial: Record<string, string> = {}): CookieAdapter & { _values: Record<string, string> } {
  const values = { ...initial };
  return {
    _values: values,
    get: (name) => (name in values ? { value: values[name]! } : undefined),
    set: (name, value) => { values[name] = value; },
    delete: (name) => { delete values[name]; },
  };
}

describe("createSendoraServerClient — guardrails", () => {
  it("throws when publicKey is missing", () => {
    expect(() => createSendoraServerClient(inMemoryCookieStore(), { publicKey: "" })).toThrow(/publicKey required/);
  });

  it("refuses sk_ keys outright", () => {
    expect(() => createSendoraServerClient(inMemoryCookieStore(), { publicKey: "sk_live_secret" }))
      .toThrow(/refusing sk_/);
  });
});

describe("getSession", () => {
  it("returns null when sd_at cookie is absent", () => {
    const c = createSendoraServerClient(inMemoryCookieStore(), { publicKey: "pk_test_123" });
    expect(c.getSession()).toBeNull();
  });

  it("returns null when sd_at cookie holds a malformed token", () => {
    const c = createSendoraServerClient(
      inMemoryCookieStore({ [SD_ACCESS_COOKIE]: "garbage.token" }),
      { publicKey: "pk_test_123" },
    );
    expect(c.getSession()).toBeNull();
  });

  it("returns the typed session for a valid non-expired token", () => {
    const future = Math.floor(Date.now() / 1000) + 600;
    const tok = makeJwt({
      sub: "user-1", org: "org-1", email: "a@b.com",
      is_anonymous: false, iat: 0, exp: future,
    });
    const c = createSendoraServerClient(
      inMemoryCookieStore({ [SD_ACCESS_COOKIE]: tok }),
      { publicKey: "pk_test_123" },
    );
    const sess = c.getSession();
    expect(sess).not.toBeNull();
    expect(sess!.userId).toBe("user-1");
    expect(sess!.orgId).toBe("org-1");
    expect(sess!.email).toBe("a@b.com");
    expect(sess!.isAnonymous).toBe(false);
  });

  it("returns null for an expired token when rotateOnExpiry default applies", () => {
    const past = Math.floor(Date.now() / 1000) - 3600;
    const tok = makeJwt({ sub: "u", org: "o", email: null, iat: 0, exp: past });
    const c = createSendoraServerClient(
      inMemoryCookieStore({ [SD_ACCESS_COOKIE]: tok }),
      { publicKey: "pk_test_123" },
    );
    expect(c.getSession()).toBeNull();
  });

  it("flags is_anonymous correctly when the JWT carries the claim", () => {
    const future = Math.floor(Date.now() / 1000) + 600;
    const tok = makeJwt({ sub: "u", org: "o", email: null, is_anonymous: true, iat: 0, exp: future });
    const c = createSendoraServerClient(
      inMemoryCookieStore({ [SD_ACCESS_COOKIE]: tok }),
      { publicKey: "pk_test_123" },
    );
    expect(c.getSession()!.isAnonymous).toBe(true);
  });
});

describe("refresh", () => {
  let originalFetch: typeof globalThis.fetch;
  beforeEach(() => { originalFetch = globalThis.fetch; });
  afterEach(() => { globalThis.fetch = originalFetch; });

  it("returns null when no refresh cookie is present", async () => {
    const c = createSendoraServerClient(inMemoryCookieStore(), { publicKey: "pk_test_123" });
    expect(await c.refresh()).toBeNull();
  });

  it("calls /token/refresh with cookie + api key + csrf header", async () => {
    const future = Math.floor(Date.now() / 1000) + 600;
    const newToken = makeJwt({ sub: "user-2", org: "org-2", email: "x@y.com", iat: 0, exp: future });
    const seenInit: { headers?: Record<string, string>; method?: string; body?: string } = {};
    globalThis.fetch = vi.fn(async (_url: string, init?: RequestInit) => {
      seenInit.method = init?.method;
      seenInit.headers = init?.headers as Record<string, string>;
      seenInit.body = init?.body as string;
      return new Response(JSON.stringify({
        success: true,
        data: { accessToken: newToken, refreshToken: "rt-new", expiresIn: 600, csrfToken: "csrf-new" },
      }), { status: 200 });
    }) as unknown as typeof globalThis.fetch;

    const store = inMemoryCookieStore({
      [SD_REFRESH_COOKIE]: "rt-old",
      [SD_CSRF_COOKIE]: "csrf-old",
    });
    const c = createSendoraServerClient(store, { publicKey: "pk_test_123", apiUrl: "https://api.test.local" });
    const sess = await c.refresh();

    expect(seenInit.method).toBe("POST");
    expect(seenInit.headers!["x-api-key"]).toBe("pk_test_123");
    expect(seenInit.headers!["x-sd-csrf"]).toBe("csrf-old");
    expect(seenInit.headers!.cookie).toContain("sd_rt=rt-old");
    expect(seenInit.headers!.cookie).toContain("sd_csrf=csrf-old");

    expect(sess).not.toBeNull();
    expect(sess!.userId).toBe("user-2");
    // Adapter mirrored the rotated values.
    expect(store._values[SD_ACCESS_COOKIE]).toBe(newToken);
    expect(store._values[SD_REFRESH_COOKIE]).toBe("rt-new");
    expect(store._values[SD_CSRF_COOKIE]).toBe("csrf-new");
  });

  it("wipes cookies + returns null when /refresh returns 401 (reuse-detection signal)", async () => {
    globalThis.fetch = vi.fn(async () => new Response(JSON.stringify({
      success: false,
      error: { code: "UNAUTHORIZED", message: "Refresh token reuse detected" },
    }), { status: 401 })) as unknown as typeof globalThis.fetch;

    const store = inMemoryCookieStore({
      [SD_ACCESS_COOKIE]: "old-at",
      [SD_REFRESH_COOKIE]: "rt-old",
      [SD_CSRF_COOKIE]: "csrf-old",
    });
    const c = createSendoraServerClient(store, { publicKey: "pk_test_123" });
    const sess = await c.refresh();
    expect(sess).toBeNull();
    expect(store._values[SD_ACCESS_COOKIE]).toBeUndefined();
    expect(store._values[SD_REFRESH_COOKIE]).toBeUndefined();
    expect(store._values[SD_CSRF_COOKIE]).toBeUndefined();
  });
});

describe("signOut", () => {
  let originalFetch: typeof globalThis.fetch;
  beforeEach(() => { originalFetch = globalThis.fetch; });
  afterEach(() => { globalThis.fetch = originalFetch; });

  it("posts to /token/revoke + wipes cookies", async () => {
    const seen: { url?: string; init?: RequestInit } = {};
    globalThis.fetch = vi.fn(async (url: string, init?: RequestInit) => {
      seen.url = url;
      seen.init = init;
      return new Response(JSON.stringify({ success: true }), { status: 200 });
    }) as unknown as typeof globalThis.fetch;

    const store = inMemoryCookieStore({
      [SD_ACCESS_COOKIE]: "at",
      [SD_REFRESH_COOKIE]: "rt",
      [SD_CSRF_COOKIE]: "csrf",
    });
    const c = createSendoraServerClient(store, { publicKey: "pk_test_123" });
    await c.signOut();
    expect(seen.url).toMatch(/\/api\/v1\/auth-service\/token\/revoke$/);
    expect(store._values).toEqual({});
  });

  it("still wipes local cookies when the API call fails (network error)", async () => {
    globalThis.fetch = vi.fn(async () => { throw new Error("network down"); }) as unknown as typeof globalThis.fetch;

    const store = inMemoryCookieStore({
      [SD_ACCESS_COOKIE]: "at",
      [SD_REFRESH_COOKIE]: "rt",
      [SD_CSRF_COOKIE]: "csrf",
    });
    const c = createSendoraServerClient(store, { publicKey: "pk_test_123" });
    await c.signOut();
    expect(store._values).toEqual({});
  });

  it("no-ops the network call when no refresh cookie is present, but still clears any leftover cookies", async () => {
    const fetchSpy = vi.fn();
    globalThis.fetch = fetchSpy as unknown as typeof globalThis.fetch;

    const store = inMemoryCookieStore({
      // Stale access cookie hanging around but no refresh cookie.
      [SD_ACCESS_COOKIE]: "stale-at",
    });
    const c = createSendoraServerClient(store, { publicKey: "pk_test_123" });
    await c.signOut();
    expect(fetchSpy).not.toHaveBeenCalled();
    expect(store._values[SD_ACCESS_COOKIE]).toBeUndefined();
  });
});
