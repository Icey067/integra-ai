import assert from "node:assert/strict";
import { readdir, readFile } from "node:fs/promises";
import { createRequire } from "node:module";
import { join } from "node:path";
import { describe, it } from "node:test";
import { initTRPC, TRPCError } from "@trpc/server";
import { drizzle } from "drizzle-orm/pg-proxy";

import {
  buildSanitizedPublicSharePayload,
  computeShareExpiresAt,
  generateShareToken,
  getShareLinkStatus,
  hashPasscode,
  hashShareToken,
  isShareLinkExpired,
  isValidShareTokenFormat,
  signShareAccessCookie,
  toOwnerShareLinkMetadata,
  verifyPasscode,
  verifyShareAccessCookie,
} from "../share-links";

const load = createRequire(import.meta.url);

describe("share token & passcode cryptography (#362)", () => {
  it("generates 256-bit URL-safe tokens and deterministic SHA-256 hashes", () => {
    const t1 = generateShareToken();
    const t2 = generateShareToken();

    assert.notStrictEqual(t1, t2);
    assert.ok(isValidShareTokenFormat(t1));
    assert.ok(t1.length >= 43);
    assert.match(t1, /^[A-Za-z0-9_-]+$/);

    const h1 = hashShareToken(t1);
    const h2 = hashShareToken(t2);
    assert.strictEqual(h1.length, 64);
    assert.notStrictEqual(h1, h2);
    assert.strictEqual(hashShareToken(t1), h1);

    assert.strictEqual(isValidShareTokenFormat("short"), false);
    assert.strictEqual(isValidShareTokenFormat("bad/char+here!"), false);
    assert.throws(() => hashShareToken("bad"));
  });

  it("hashes passcodes with unique scrypt salts and verifies safely", () => {
    const hashA = hashPasscode("secret-1234");
    const hashB = hashPasscode("secret-1234");

    assert.notStrictEqual(hashA, hashB);
    assert.match(hashA, /^scrypt\$16384\$8\$1\$[0-9a-f]{32}\$[0-9a-f]{64}$/);
    assert.strictEqual(verifyPasscode("secret-1234", hashA), true);
    assert.strictEqual(verifyPasscode("wrong-pass", hashA), false);
    assert.strictEqual(verifyPasscode("ab", hashA), false);
    assert.strictEqual(verifyPasscode("secret-1234", "invalid-format"), false);
    assert.strictEqual(verifyPasscode(null, hashA), false);
  });

  it("signs and verifies scoped passcode session cookies with expiry", () => {
    const secret = "test-share-secret";
    const tokenHash = hashShareToken(generateShareToken());
    const now = new Date("2026-12-30T10:00:00.000Z");
    const cookie = signShareAccessCookie(tokenHash, secret, now, 600);

    assert.strictEqual(
      verifyShareAccessCookie(
        cookie,
        tokenHash,
        secret,
        new Date("2026-12-30T10:05:00.000Z")
      ),
      true
    );
    assert.strictEqual(
      verifyShareAccessCookie(
        cookie,
        "other-hash",
        secret,
        new Date("2026-12-30T10:05:00.000Z")
      ),
      false
    );
    assert.strictEqual(
      verifyShareAccessCookie(
        `${cookie.slice(0, -1)}0`,
        tokenHash,
        secret,
        new Date("2026-12-30T10:05:00.000Z")
      ),
      false
    );
    assert.strictEqual(
      verifyShareAccessCookie(
        cookie,
        tokenHash,
        secret,
        new Date("2026-12-30T10:10:00.000Z")
      ),
      false
    );
  });
});

describe("expiration & status helpers (#362)", () => {
  it("computes presets and enforces exact expiration boundary", () => {
    const base = new Date("2026-12-01T00:00:00.000Z");
    assert.strictEqual(
      computeShareExpiresAt("24h", base)?.toISOString(),
      "2026-12-02T00:00:00.000Z"
    );
    assert.strictEqual(
      computeShareExpiresAt("7d", base)?.toISOString(),
      "2026-12-08T00:00:00.000Z"
    );
    assert.strictEqual(
      computeShareExpiresAt("30d", base)?.toISOString(),
      "2026-12-31T00:00:00.000Z"
    );
    assert.strictEqual(computeShareExpiresAt("never", base), null);

    const exp = new Date("2026-12-02T00:00:00.000Z");
    assert.strictEqual(
      isShareLinkExpired(exp, new Date("2026-12-01T23:59:59.999Z")),
      false
    );
    assert.strictEqual(isShareLinkExpired(exp, exp), true);
    assert.strictEqual(
      getShareLinkStatus({ revokedAt: new Date(), expiresAt: null }),
      "revoked"
    );
  });
});

describe("public payload allowlist & PII redaction (#362)", () => {
  it("redacts PII and signed URLs across all shared fields and omits disabled sections", () => {
    const payload = buildSanitizedPublicSharePayload({
      meetingName: "Sync with alice@example.com",
      summary:
        "Contact +1 (555) 234-5678 or download /api/meetings/m1/media/recording?token=abc.def",
      shareLabel: "Stakeholder recap",
      endedAt: new Date("2026-12-30T10:00:00.000Z"),
      includeDecisions: false,
      includeTasks: true,
      decisions: [
        {
          type: "decision",
          text: "Secret decision",
          status: "resolved",
          ownerName: "Alice",
        },
      ],
      tasks: [
        {
          title: "Email bob@example.com",
          description: "Bearer supersecrettoken12345",
          status: "open",
          priority: "high",
        },
      ],
      piiRedactionEnabled: true,
    });

    assert.ok(!payload.meetingTitle.includes("alice@example.com"));
    assert.ok(!payload.summary.includes("555"));
    assert.ok(!payload.summary.includes("token=abc.def"));
    assert.deepStrictEqual(payload.decisions, []);
    assert.strictEqual(payload.tasks.length, 1);
    assert.ok(!payload.tasks[0].title.includes("bob@example.com"));
    assert.ok(!payload.tasks[0].description!.includes("supersecrettoken12345"));
    assert.strictEqual("recordingUrl" in payload, false);
    assert.strictEqual("transcriptUrl" in payload, false);
  });
});

describe("meeting_share_links migration alignment (#362)", () => {
  it("defines 0012 migration with cascade FKs, unique token_hash, and non-negative view_count", async () => {
    const drizzleDir = join(process.cwd(), "drizzle");
    const entries = await readdir(drizzleDir);
    const sqlFiles = entries.filter((name) => name.endsWith(".sql")).sort();
    assert.ok(sqlFiles.includes("0012_meeting_share_links.sql"));

    const [sql, schema] = await Promise.all([
      readFile(join(drizzleDir, "0012_meeting_share_links.sql"), "utf8"),
      readFile(join(process.cwd(), "src", "db", "schema.ts"), "utf8"),
    ]);

    assert.match(
      sql,
      /"meeting_id" text NOT NULL REFERENCES "meetings"\("id"\) ON DELETE CASCADE/i
    );
    assert.match(
      sql,
      /"created_by_user_id" text NOT NULL REFERENCES "user"\("id"\) ON DELETE CASCADE/i
    );
    assert.match(
      sql,
      /CREATE UNIQUE INDEX "meeting_share_links_token_hash_idx"\s+ON "meeting_share_links" \("token_hash"\);/i
    );
    assert.match(sql, /CHECK \("view_count" >= 0\)/i);
    assert.match(schema, /meetingShareLinks/);
  });
});

describe("owner share procedures & public resolution lifecycle (#362)", () => {
  it("enforces auth, owner isolation, passcode verification, revocation, rate limits, and view counting", async (t) => {
    function mockModule(resolvedPath: string, exportsObj: unknown) {
      const previous = load.cache[resolvedPath];
      load.cache[resolvedPath] = {
        filename: resolvedPath,
        loaded: true,
        exports: exportsObj,
      } as NodeJS.Module;
      t.after(() => {
        if (previous) load.cache[resolvedPath] = previous;
        else delete load.cache[resolvedPath];
      });
    }

    const meetingsStore = [
      {
        id: "mtg_done",
        userId: "owner_a",
        name: "Q1 Planning with ceo@example.com",
        summary: "We agreed on Q1 milestones.",
        status: "completed",
        endedAt: new Date("2026-12-30T10:00:00.000Z"),
        redactedAt: null as Date | null,
      },
      {
        id: "mtg_upcoming",
        userId: "owner_a",
        name: "Upcoming Sync",
        summary: null,
        status: "upcoming",
        endedAt: null,
        redactedAt: null,
      },
      {
        id: "mtg_other",
        userId: "owner_b",
        name: "Private Board",
        summary: "Confidential",
        status: "completed",
        endedAt: new Date("2026-12-30T10:00:00.000Z"),
        redactedAt: null,
      },
    ];

    const shareLinksStore: Array<{
      id: string;
      meetingId: string;
      createdByUserId: string;
      tokenHash: string;
      label: string;
      includeDecisions: boolean;
      includeTasks: boolean;
      passcodeHash: string | null;
      expiresAt: Date | null;
      revokedAt: Date | null;
      viewCount: number;
      lastViewedAt: Date | null;
      createdAt: Date;
    }> = [];

    const rateLimitsStore = new Map<
      string,
      { count: number; lastRequest: number }
    >();
    const piiRedactionEnabled = true;

    const toPgTs = (d: Date | null) =>
      d ? d.toISOString().replace("T", " ").replace("Z", "") : null;

    const fakeDb = drizzle(async (sqlText, params) => {
      const normalized = sqlText.replace(/\s+/g, " ").trim();

      if (normalized.includes('insert into "rate_limit"')) {
        const key = params[1] as string;
        const nowMs = Number(params[3]);
        const existing = rateLimitsStore.get(key);
        const windowMs = key.startsWith("share:passcode:")
          ? 15 * 60_000
          : 60_000;
        if (!existing || existing.lastRequest <= nowMs - windowMs) {
          rateLimitsStore.set(key, { count: 1, lastRequest: nowMs });
          return { rows: [[1]] };
        }
        existing.count += 1;
        return { rows: [[existing.count]] };
      }

      if (normalized.includes('from "meeting_deletion_requests"')) {
        return { rows: [] };
      }

      if (normalized.includes('from "pii_redaction_preferences"')) {
        return { rows: [[piiRedactionEnabled]] };
      }

      if (normalized.includes('from "meeting_decision_items"')) {
        return {
          rows: [["decision", "Ship v2", "resolved", "Ada"]],
        };
      }

      if (normalized.includes('from "meeting_tasks"')) {
        return {
          rows: [["Prepare release", "Run checklist", "open", "high"]],
        };
      }

      if (normalized.startsWith('insert into "meeting_share_links"')) {
        const row = {
          id: params[0] as string,
          meetingId: params[1] as string,
          createdByUserId: params[2] as string,
          tokenHash: params[3] as string,
          label: params[4] as string,
          includeDecisions: Boolean(params[5]),
          includeTasks: Boolean(params[6]),
          passcodeHash: (params[7] as string | null) ?? null,
          expiresAt: params[8] ? new Date(String(params[8])) : null,
          revokedAt: null,
          viewCount: 0,
          lastViewedAt: null,
          createdAt: new Date(),
        };
        shareLinksStore.push(row);
        return {
          rows: [
            [
              row.id,
              row.meetingId,
              row.createdByUserId,
              row.tokenHash,
              row.label,
              row.includeDecisions,
              row.includeTasks,
              row.passcodeHash,
              toPgTs(row.expiresAt),
              toPgTs(row.revokedAt),
              row.viewCount,
              toPgTs(row.lastViewedAt),
              toPgTs(row.createdAt),
            ],
          ],
        };
      }

      if (normalized.startsWith('update "meeting_share_links"')) {
        if (normalized.includes('"revoked_at" =')) {
          const revokedAt = new Date(String(params[0]));
          const id = params[1] as string;
          const row = shareLinksStore.find((r) => r.id === id);
          if (!row) return { rows: [] };
          row.revokedAt = revokedAt;
          return {
            rows: [
              [
                row.id,
                row.meetingId,
                row.createdByUserId,
                row.tokenHash,
                row.label,
                row.includeDecisions,
                row.includeTasks,
                row.passcodeHash,
                toPgTs(row.expiresAt),
                toPgTs(row.revokedAt),
                row.viewCount,
                toPgTs(row.lastViewedAt),
                toPgTs(row.createdAt),
              ],
            ],
          };
        }
        if (normalized.includes('"view_count" =')) {
          const lastViewedAt = new Date(String(params[0]));
          const id = params[1] as string;
          const row = shareLinksStore.find((r) => r.id === id);
          if (row) {
            row.viewCount += 1;
            row.lastViewedAt = lastViewedAt;
          }
          return { rows: [] };
        }
      }

      if (
        normalized.includes('from "meeting_share_links"') &&
        normalized.includes('inner join "meetings"')
      ) {
        if (normalized.includes('"meeting_share_links"."token_hash" =')) {
          const tokenHash = params[0] as string;
          const link = shareLinksStore.find((l) => l.tokenHash === tokenHash);
          if (!link) return { rows: [] };
          const meeting = meetingsStore.find((m) => m.id === link.meetingId);
          if (!meeting) return { rows: [] };
          if (normalized.includes('"meetings"."user_id"')) {
            return {
              rows: [
                [
                  link.id,
                  link.meetingId,
                  link.createdByUserId,
                  link.tokenHash,
                  link.label,
                  link.includeDecisions,
                  link.includeTasks,
                  link.passcodeHash,
                  toPgTs(link.expiresAt),
                  toPgTs(link.revokedAt),
                  link.viewCount,
                  toPgTs(link.lastViewedAt),
                  toPgTs(link.createdAt),
                  meeting.id,
                  meeting.userId,
                  meeting.name,
                  meeting.summary,
                  meeting.status,
                  toPgTs(meeting.endedAt),
                  toPgTs(meeting.redactedAt),
                ],
              ],
            };
          }
          return {
            rows: [
              [
                link.id,
                link.meetingId,
                link.createdByUserId,
                link.tokenHash,
                link.label,
                link.includeDecisions,
                link.includeTasks,
                link.passcodeHash,
                toPgTs(link.expiresAt),
                toPgTs(link.revokedAt),
                link.viewCount,
                toPgTs(link.lastViewedAt),
                toPgTs(link.createdAt),
                meeting.id,
                meeting.status,
                toPgTs(meeting.redactedAt),
                meeting.summary,
              ],
            ],
          };
        }

        const id = params[0] as string;
        const meetingId = params[1] as string;
        const userId = params[2] as string;
        const link = shareLinksStore.find(
          (l) =>
            l.id === id &&
            l.meetingId === meetingId &&
            l.createdByUserId === userId
        );
        const meeting = link
          ? meetingsStore.find((m) => m.id === meetingId && m.userId === userId)
          : null;
        if (!link || !meeting) return { rows: [] };
        return {
          rows: [
            [
              link.id,
              link.meetingId,
              link.createdByUserId,
              link.tokenHash,
              link.label,
              link.includeDecisions,
              link.includeTasks,
              link.passcodeHash,
              toPgTs(link.expiresAt),
              toPgTs(link.revokedAt),
              link.viewCount,
              toPgTs(link.lastViewedAt),
              toPgTs(link.createdAt),
            ],
          ],
        };
      }

      if (normalized.includes('from "meeting_share_links"')) {
        const meetingId = params[0] as string;
        const userId = params[1] as string;
        return {
          rows: shareLinksStore
            .filter(
              (l) => l.meetingId === meetingId && l.createdByUserId === userId
            )
            .map((row) => [
              row.id,
              row.meetingId,
              row.createdByUserId,
              row.tokenHash,
              row.label,
              row.includeDecisions,
              row.includeTasks,
              row.passcodeHash,
              toPgTs(row.expiresAt),
              toPgTs(row.revokedAt),
              row.viewCount,
              toPgTs(row.lastViewedAt),
              toPgTs(row.createdAt),
            ]),
        };
      }

      if (normalized.includes('from "meetings"')) {
        const id = params[0] as string;
        const userId = params[1] as string;
        const m = meetingsStore.find((x) => x.id === id && x.userId === userId);
        if (!m) return { rows: [] };
        if (normalized.includes('"summary"')) {
          return {
            rows: [[m.id, m.userId, m.status, toPgTs(m.redactedAt), m.summary]],
          };
        }
        return { rows: [[m.id]] };
      }

      return { rows: [] };
    });

    process.env.BETTER_AUTH_SECRET = "unit-test-secret-value";

    const trpc = initTRPC
      .context<{ auth: { user: { id: string } } | null }>()
      .create();
    const protectedProcedure = trpc.procedure.use(({ ctx, next }) => {
      if (!ctx.auth) {
        throw new TRPCError({ code: "UNAUTHORIZED" });
      }
      return next({ ctx: { ...ctx, auth: ctx.auth } });
    });

    mockModule(load.resolve("server-only"), {});
    mockModule(load.resolve("../../../../lib/stream-video"), { streamVideo: {} });
    mockModule(load.resolve("../../../../lib/stream-chat"), { streamChat: {} });
    mockModule(load.resolve("../../../../db"), { db: fakeDb });
    mockModule(load.resolve("../../../../trpc/init"), {
      createTRPCRouter: trpc.router,
      protectedProcedure,
    });

    const servicePath = load.resolve("../share-links-service.ts");
    const proceduresPath = load.resolve("../procedures.ts");
    delete load.cache[servicePath];
    delete load.cache[proceduresPath];

    const { meetingsRouter } = load(proceduresPath);
    const { resolvePublicShareLink, verifyPublicSharePasscode } =
      load(servicePath);

    const anonCaller = meetingsRouter.createCaller({ auth: null });
    await assert.rejects(
      anonCaller.listShareLinks({ meetingId: "mtg_done" }),
      { code: "UNAUTHORIZED" }
    );

    const callerA = meetingsRouter.createCaller({
      auth: { user: { id: "owner_a" } },
    });
    const callerB = meetingsRouter.createCaller({
      auth: { user: { id: "owner_b" } },
    });

    // Incomplete meeting cannot be shared
    await assert.rejects(
      callerA.createShareLink({
        meetingId: "mtg_upcoming",
        label: "Too early",
        expiration: "7d",
        includeDecisions: true,
        includeTasks: false,
      }),
      { code: "BAD_REQUEST" }
    );

    // Non-owner cannot create or list share links
    await assert.rejects(
      callerB.createShareLink({
        meetingId: "mtg_done",
        label: "Steal",
        expiration: "7d",
        includeDecisions: true,
        includeTasks: false,
      }),
      { code: "NOT_FOUND" }
    );

    // Create passcode-protected link
    const created = await callerA.createShareLink({
      meetingId: "mtg_done",
      label: "Client Recap",
      expiration: "24h",
      passcode: "team2026",
      includeDecisions: true,
      includeTasks: false,
    });
    assert.ok(isValidShareTokenFormat(created.token));
    assert.strictEqual("tokenHash" in created.link, false);
    assert.strictEqual("passcodeHash" in created.link, false);
    assert.strictEqual(created.link.hasPasscode, true);

    // Owner list excludes hashes
    const listed = await callerA.listShareLinks({ meetingId: "mtg_done" });
    assert.strictEqual(listed.length, 1);
    assert.strictEqual("tokenHash" in listed[0], false);
    assert.strictEqual("passcodeHash" in listed[0], false);

    // Unverified public view requires passcode and does not increment viewCount
    const challenge = await resolvePublicShareLink({
      token: created.token,
      rateLimitBucket: "client1",
    });
    assert.deepStrictEqual(challenge, {
      status: "passcode_required",
      label: "Client Recap",
    });
    assert.strictEqual(shareLinksStore[0].viewCount, 0);

    // Wrong passcode rejected
    const badPass = await verifyPublicSharePasscode({
      token: created.token,
      passcode: "wrong999",
      rateLimitBucket: "client1",
    });
    assert.strictEqual(badPass.ok, false);
    assert.strictEqual(badPass.status, 401);

    // Correct passcode grants access cookie
    const goodPass = await verifyPublicSharePasscode({
      token: created.token,
      passcode: "team2026",
      rateLimitBucket: "client1",
    });
    assert.strictEqual(goodPass.ok, true);

    // Authorized public view increments viewCount & applies PII redaction
    const viewed = await resolvePublicShareLink({
      token: created.token,
      rateLimitBucket: "client1",
      accessCookieValue: goodPass.cookieValue,
    });
    assert.strictEqual(viewed.status, "ok");
    assert.ok(!viewed.payload.meetingTitle.includes("ceo@example.com"));
    assert.strictEqual(viewed.payload.decisions.length, 1);
    assert.strictEqual(viewed.payload.tasks.length, 0);
    assert.strictEqual(shareLinksStore[0].viewCount, 1);

    // Cross-owner revoke rejected
    await assert.rejects(
      callerB.revokeShareLink({
        meetingId: "mtg_done",
        shareLinkId: created.link.id,
      }),
      { code: "NOT_FOUND" }
    );

    // Owner revoke succeeds & immediately blocks future views (even with cookie)
    const revoked = await callerA.revokeShareLink({
      meetingId: "mtg_done",
      shareLinkId: created.link.id,
    });
    assert.strictEqual(revoked.status, "revoked");
    const afterRevoke = await resolvePublicShareLink({
      token: created.token,
      rateLimitBucket: "client1",
      accessCookieValue: goodPass.cookieValue,
    });
    assert.strictEqual(afterRevoke.status, "unavailable");

    // Rate limiting on passcode attempts blocks brute force after 5 tries
    const openLink = await callerA.createShareLink({
      meetingId: "mtg_done",
      label: "Rate test",
      expiration: "7d",
      passcode: "pass1234",
      includeDecisions: false,
      includeTasks: false,
    });
    for (let i = 0; i < 5; i++) {
      const attempt = await verifyPublicSharePasscode({
        token: openLink.token,
        passcode: "wrong000",
        rateLimitBucket: "attacker",
      });
      assert.strictEqual(attempt.status, 401);
    }
    const throttled = await verifyPublicSharePasscode({
      token: openLink.token,
      passcode: "pass1234",
      rateLimitBucket: "attacker",
    });
    assert.strictEqual(throttled.ok, false);
    assert.strictEqual(throttled.status, 429);

    // Helper sanity check
    assert.strictEqual(
      toOwnerShareLinkMetadata(shareLinksStore[0]).status,
      "revoked"
    );
  });
});
