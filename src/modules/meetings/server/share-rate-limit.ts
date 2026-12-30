import { createHash } from "node:crypto";
import { sql } from "drizzle-orm";

import type { db } from "@/db";
import { rateLimit } from "@/db/schema";

export const SHARE_VIEW_WINDOW_MS = 60_000; // 1 minute
export const SHARE_VIEW_MAX_REQUESTS = 60;

export const SHARE_PASSCODE_WINDOW_MS = 15 * 60_000; // 15 minutes
export const SHARE_PASSCODE_MAX_ATTEMPTS = 5;

/**
 * Derives a rate-limit client bucket key.
 * Only reads proxy IP headers when `TRUST_PROXY_HEADERS === "true"` so
 * arbitrary client-supplied `x-forwarded-for` headers cannot bypass limits.
 */
export function resolveShareRateLimitBucket(headers: Headers): string {
  if (process.env.TRUST_PROXY_HEADERS === "true") {
    const realIp = headers.get("x-real-ip")?.trim();
    const forwardedFor = headers.get("x-forwarded-for")?.split(",")[0]?.trim();
    const ip = realIp || forwardedFor;
    if (ip) {
      return createHash("sha256").update(ip).digest("hex").slice(0, 16);
    }
  }
  return "shared";
}

export async function consumePostgresRateLimit(
  database: Pick<typeof db, "insert">,
  params: {
    key: string;
    windowMs: number;
    maxRequests: number;
    nowMs?: number;
  }
): Promise<{ allowed: boolean; remaining: number }> {
  const nowMs = params.nowMs ?? Date.now();
  const windowStartCutoff = nowMs - params.windowMs;
  const id = createHash("sha256").update(params.key).digest("hex");

  const [row] = await database
    .insert(rateLimit)
    .values({
      id,
      key: params.key,
      count: 1,
      lastRequest: nowMs,
    })
    .onConflictDoUpdate({
      target: rateLimit.key,
      set: {
        count: sql`case when ${rateLimit.lastRequest} <= ${windowStartCutoff} then 1 else ${rateLimit.count} + 1 end`,
        lastRequest: sql`case when ${rateLimit.lastRequest} <= ${windowStartCutoff} then ${nowMs} else ${rateLimit.lastRequest} end`,
      },
    })
    .returning({ count: rateLimit.count });

  const count = row?.count ?? 1;
  return {
    allowed: count <= params.maxRequests,
    remaining: Math.max(0, params.maxRequests - count),
  };
}
