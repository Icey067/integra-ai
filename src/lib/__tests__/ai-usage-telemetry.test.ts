import assert from "node:assert/strict";
import { createRequire } from "node:module";
import { describe, it } from "node:test";

import {
  buildAiUsageEventRecord,
  extractAgentKitUsage,
  extractOpenAiUsage,
  normalizeLatencyMs,
  recordAiUsageEventSafe,
  type AiUsageEventInsert,
} from "../ai-usage-telemetry";

const load = createRequire(import.meta.url);

describe("AI usage telemetry normalization & isolation (#364)", () => {
  it("normalizes OpenAI snake_case and camelCase usage metadata without inventing tokens", () => {
    assert.deepStrictEqual(
      extractOpenAiUsage({
        prompt_tokens: 120,
        completion_tokens: 45,
        total_tokens: 165,
      }),
      { promptTokens: 120, cachedTokens: 0, completionTokens: 45, totalTokens: 165 }
    );

    assert.deepStrictEqual(
      extractOpenAiUsage({
        promptTokens: 80,
        completionTokens: 20,
      }),
      { promptTokens: 80, cachedTokens: 0, completionTokens: 20, totalTokens: 100 }
    );

    assert.strictEqual(extractOpenAiUsage(null), null);
    assert.strictEqual(extractOpenAiUsage(undefined), null);
    assert.strictEqual(extractOpenAiUsage({ prompt_tokens: 10 }), null);
    assert.strictEqual(
      extractOpenAiUsage({ prompt_tokens: -1, completion_tokens: 5 }),
      null
    );
    assert.strictEqual(
      extractOpenAiUsage({ prompt_tokens: 10.5, completion_tokens: 5 }),
      null
    );
  });

  it("validates cached counts and prices the cached subset", () => {
    const raw = { prompt_tokens: 2_000, completion_tokens: 500 };
    const usage = extractOpenAiUsage({
      ...raw,
      prompt_tokens_details: { cached_tokens: 1_200 },
    });
    assert.strictEqual(usage?.cachedTokens, 1_200);
    const row = buildAiUsageEventRecord({
      userId: "u", meetingId: "m", pipeline: "summary", model: "gpt-4o",
      usage, latencyMs: 100, status: "failed", retryCount: 1,
    });
    assert.strictEqual(row.estimatedCostUsdMicros, 8_500);
    assert.strictEqual(row.retryCount, 1);
    for (const cached_tokens of [-1, 0.5, 2_001, "1", null]) {
      assert.strictEqual(extractOpenAiUsage({
        ...raw,
        prompt_tokens_details: { cached_tokens },
      }), null);
    }
  });

  it("extracts model and usage from @inngest/agent-kit AgentResult.raw safely", () => {
    const valid = extractAgentKitUsage(
      {
        raw: JSON.stringify({
          id: "chatcmpl-123",
          model: "gpt-4o-2024-08-06",
          usage: {
            prompt_tokens: 500,
            completion_tokens: 200,
            total_tokens: 700,
          },
        }),
      },
      "gpt-4o"
    );
    assert.deepStrictEqual(valid, {
      model: "gpt-4o-2024-08-06",
      usage: { promptTokens: 500, cachedTokens: 0, completionTokens: 200, totalTokens: 700 },
    });

    const malformed = extractAgentKitUsage({ raw: "{not-json" }, "gpt-4o");
    assert.deepStrictEqual(malformed, { model: "gpt-4o", usage: null });

    const missing = extractAgentKitUsage({}, "gpt-4o-mini");
    assert.deepStrictEqual(missing, { model: "gpt-4o-mini", usage: null });
  });

  it("builds operational metadata records without prompts, transcripts, or secrets", () => {
    const row = buildAiUsageEventRecord({
      userId: "user_1",
      meetingId: "mtg_1",
      pipeline: "summary",
      model: "gpt-4o",
      usage: { promptTokens: 1_000, completionTokens: 500, totalTokens: 1_500 },
      latencyMs: 1234.6,
      status: "succeeded",
    });

    assert.deepStrictEqual(row, {
      userId: "user_1",
      meetingId: "mtg_1",
      pipeline: "summary",
      model: "gpt-4o",
      promptTokens: 1_000,
      completionTokens: 500,
      totalTokens: 1_500,
      latencyMs: 1_235,
      retryCount: 0,
      estimatedCostUsdMicros: 7_500,
      status: "succeeded",
    });

    const failedRow = buildAiUsageEventRecord({
      userId: "user_1",
      meetingId: "",
      pipeline: "ask_ai",
      model: "gpt-4o",
      usage: null,
      latencyMs: -50,
      status: "failed",
    });

    assert.strictEqual(failedRow.meetingId, null);
    assert.strictEqual(failedRow.promptTokens, null);
    assert.strictEqual(failedRow.completionTokens, null);
    assert.strictEqual(failedRow.totalTokens, null);
    assert.strictEqual(failedRow.estimatedCostUsdMicros, null);
    assert.strictEqual(failedRow.latencyMs, 0);
    assert.strictEqual(normalizeLatencyMs(Number.NaN), 0);
  });

  it("isolates database recording failures and logs only sanitized metadata", async () => {
    const recorded: AiUsageEventInsert[] = [];
    const ok = await recordAiUsageEventSafe(
      {
        userId: "user_1",
        meetingId: "mtg_1",
        pipeline: "risks",
        model: "gpt-4o",
        usage: { promptTokens: 400, completionTokens: 100, totalTokens: 500 },
        latencyMs: 800,
        status: "succeeded",
      },
      {
        insertEvent: async (row) => {
          recorded.push(row);
        },
      }
    );
    assert.strictEqual(ok, true);
    assert.strictEqual(recorded.length, 1);

    const loggedContexts: Array<{
      pipeline: string;
      status: string;
      reason: string;
    }> = [];
    const failed = await recordAiUsageEventSafe(
      {
        userId: "user_1",
        meetingId: "mtg_1",
        pipeline: "summary",
        model: "gpt-4o",
        usage: { promptTokens: 400, completionTokens: 100, totalTokens: 500 },
        latencyMs: 800,
        status: "succeeded",
      },
      {
        insertEvent: async () => {
          throw new Error("postgresql://secret-password@host/db failed");
        },
        onError: (ctx) => {
          loggedContexts.push(ctx);
        },
      }
    );

    assert.strictEqual(failed, false);
    assert.deepStrictEqual(loggedContexts, [
      { pipeline: "summary", status: "succeeded", reason: "Error" },
    ]);
  });

  it("bounds a stalled insert and observes late rejection", async () => {
    const reasons: string[] = [];
    let rejectInsert!: (error: Error) => void;
    const pending = new Promise<void>((_, reject) => {
      rejectInsert = reject;
    });
    const success = await recordAiUsageEventSafe({
      userId: "u", meetingId: "m", pipeline: "summary", model: "gpt-4o",
      usage: null, latencyMs: 100, status: "failed",
    }, {
      timeoutMs: 5,
      insertEvent: () => pending,
      onError: (context) => reasons.push(context.reason),
    });
    assert.strictEqual(success, false);
    rejectInsert(new Error("late failure"));
    await new Promise((resolve) => setImmediate(resolve));
    assert.deepStrictEqual(reasons, ["TimeoutError"]);
  });

  it("instruments extractMeetingTasks across success, telemetry failure, and provider failure", async (t) => {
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

    const telemetryEvents: AiUsageEventInsert[] = [];
    let failTelemetry = false;
    let openAiBehavior: "succeed" | "throw" | "invalid" = "succeed";

    class FakeOpenAI {
      chat = {
        completions: {
          create: async () => {
            if (openAiBehavior === "throw") {
              throw new Error("Upstream rate limit");
            }
            return {
              model: "gpt-4o-mini-2024-07-18",
              usage: {
                prompt_tokens: 300,
                completion_tokens: 100,
                total_tokens: 400,
              },
              choices: [
                {
                  message: {
                    content: openAiBehavior === "invalid" ? "{}" : JSON.stringify({
                      tasks: [
                        {
                          title: "Send release notes",
                          description: "Share notes in #eng",
                          priority: "high",
                        },
                      ],
                    }),
                  },
                },
              ],
            };
          },
        },
      };
    }

    const meetingRow = {
      id: "mtg_tasks_1",
      ownerId: "owner_1",
      agenda: "Q4 release",
      summary: "We agreed to send release notes.",
      status: "completed",
    };

    const fakeDb = {
      select: () => ({
        from: () => ({
          where: async () => [meetingRow],
        }),
      }),
      insert: () => ({
        values: () => ({
          onConflictDoUpdate: async () => [],
        }),
      }),
    };

    mockModule(load.resolve("openai"), {
      __esModule: true,
      default: FakeOpenAI,
    });
    mockModule(load.resolve("../../db"), { db: fakeDb });
    mockModule(load.resolve("../ai-usage-telemetry"), {
      extractOpenAiUsage,
      recordAiUsageEventSafe: async (input: unknown) => {
        if (failTelemetry) {
          return false;
        }
        telemetryEvents.push(
          buildAiUsageEventRecord(
            input as Parameters<typeof buildAiUsageEventRecord>[0]
          )
        );
        return true;
      },
    });

    const taskExtractionPath = load.resolve(
      "../../modules/meetings/server/task-extraction.ts"
    );
    delete load.cache[taskExtractionPath];
    const { extractMeetingTasks } = load(taskExtractionPath);

    // 1. Success path records tasks telemetry with gpt-4o-mini usage & cost
    const count = await extractMeetingTasks(
      "mtg_tasks_1",
      "We agreed to send release notes."
    );
    assert.strictEqual(count, 1);
    assert.strictEqual(telemetryEvents.length, 1);
    assert.strictEqual(telemetryEvents[0].userId, "owner_1");
    assert.strictEqual(telemetryEvents[0].meetingId, "mtg_tasks_1");
    assert.strictEqual(telemetryEvents[0].pipeline, "tasks");
    assert.strictEqual(telemetryEvents[0].model, "gpt-4o-mini-2024-07-18");
    assert.strictEqual(telemetryEvents[0].promptTokens, 300);
    assert.strictEqual(telemetryEvents[0].completionTokens, 100);
    assert.strictEqual(telemetryEvents[0].totalTokens, 400);
    // 300 * 0.15 + 100 * 0.60 = 45 + 60 = 105 micro-USD
    assert.strictEqual(telemetryEvents[0].estimatedCostUsdMicros, 105);
    assert.strictEqual(telemetryEvents[0].status, "succeeded");

    // 2. Telemetry failure does not break task extraction return value
    failTelemetry = true;
    const countDuringTelemetryOutage = await extractMeetingTasks(
      "mtg_tasks_1",
      "We agreed to send release notes."
    );
    assert.strictEqual(countDuringTelemetryOutage, 1);

    // 3. Provider failure records failed telemetry and preserves original exception
    failTelemetry = false;
    openAiBehavior = "throw";
    await assert.rejects(
      extractMeetingTasks("mtg_tasks_1", "We agreed to send release notes."),
      { message: "Upstream rate limit" }
    );
    assert.strictEqual(telemetryEvents.length, 2);
    assert.strictEqual(telemetryEvents[1].status, "failed");
    assert.strictEqual(telemetryEvents[1].promptTokens, null);
    assert.strictEqual(telemetryEvents[1].estimatedCostUsdMicros, null);

    openAiBehavior = "invalid";
    await assert.rejects(extractMeetingTasks("mtg_tasks_1", meetingRow.summary));
    assert.strictEqual(telemetryEvents.length, 3);
    assert.strictEqual(telemetryEvents[2].status, "failed");
    assert.strictEqual(telemetryEvents[2].estimatedCostUsdMicros, 105);
  });
});
