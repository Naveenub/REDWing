import { beforeEach, describe, expect, it } from "vitest";
import { api, ApiError, post, sessionStore } from "@/lib/api";
import { json, mockApi } from "./helpers";

beforeEach(() => sessionStore.clear());

describe("api client", () => {
  it("sends the signed-in user id on every request", async () => {
    sessionStore.set("user-1");
    const calls = mockApi({ "GET /me": { ok: 1 } });
    await api("/me");
    expect(calls[0].headers.get("X-User-Id")).toBe("user-1");
  });

  it("sends no auth header when signed out", async () => {
    const calls = mockApi({ "GET /me": { ok: 1 } });
    await api("/me");
    expect(calls[0].headers.has("X-User-Id")).toBe(false);
  });

  it("posts JSON with a content type", async () => {
    const calls = mockApi({ "POST /x": { ok: true } });
    await post("/x", { a: 1 });
    expect(calls[0].body).toEqual({ a: 1 });
    expect(calls[0].headers.get("Content-Type")).toBe("application/json");
  });

  it("surfaces the server's detail text unchanged", async () => {
    mockApi({ "POST /actions/1/approval": () => json({ detail: "requester cannot approve their own action" }, 403) });
    await expect(post("/actions/1/approval")).rejects.toMatchObject({ status: 403, detail: "requester cannot approve their own action" });
  });

  it("wraps validation arrays and non-JSON failures in ApiError", async () => {
    mockApi({ "GET /a": () => json({ detail: [{ msg: "bad" }] }, 422), "GET /b": () => new Response("boom", { status: 502, statusText: "Bad Gateway" }) });
    await expect(api("/a")).rejects.toBeInstanceOf(ApiError);
    await expect(api("/b")).rejects.toMatchObject({ status: 502, detail: "Bad Gateway" });
  });
});
