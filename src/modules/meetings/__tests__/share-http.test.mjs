import assert from "node:assert/strict";
import test from "node:test";

// Run against a local production build with node --test and SHARE_TEST_ORIGIN set.
test("an unavailable share returns a private 404 with the generic share page", async () => {
  const origin = new URL(process.env.SHARE_TEST_ORIGIN);
  assert.equal(origin.hostname, "127.0.0.1");
  const response = await fetch(new URL("/share/invalid-token", origin), {
    redirect: "manual",
  });
  assert.equal(response.status, 404);
  assert.match(response.headers.get("cache-control"), /\bprivate\b/);
  assert.match(response.headers.get("cache-control"), /\bno-store\b/);
  const body = await response.text();
  // Next.js can deliver the segment's fallback in the React payload.
  assert.match(body, /Share link unavailable/);
  assert.match(body, /This share link is invalid, expired, or has been revoked\./);
  assert.doesNotMatch(body, /Read-only shared summary/);
});
