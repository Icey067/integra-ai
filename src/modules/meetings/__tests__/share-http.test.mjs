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
  assert.match(response.headers.get("cache-control"), /no-store/);
  const body = await response.text();
  assert.match(body, /Share link unavailable/);
  assert.doesNotMatch(body, /Read-only shared summary/);
});
