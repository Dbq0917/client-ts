import {
  DEFAULT_MAX_ATTRIBUTE_VALUE_LENGTH,
  REDACTION_TRUNCATED_REASON,
  REDACTION_TRUNCATED_REASON_SUFFIX,
  REDACTION_TRUNCATED_SUFFIX,
  RedactingSpanExporter,
  redactSpan,
  resolveRedaction,
  type ExportResultLike,
  type ReadableSpanLike,
  type SpanExporterLike,
} from "../../../src/extra/observability/redaction.js";
import {
  AttributeRedactionPolicy,
  CallbackRedactionPolicy,
  DEFAULT_REDACTED_VALUE,
  RedactionPolicy,
  RegexRedactionPolicy,
} from "../../../src/extra/observability/redaction-policies.js";
import type { Attributes } from "@opentelemetry/api";

type FakeSpan = ReadableSpanLike & {
  startTime: number;
  kind: number;
};

function makeSpan(
  attributes: Attributes = {},
  overrides: Partial<FakeSpan> = {},
): FakeSpan {
  const spanContext = { traceId: "trace-1", spanId: "span-1", traceFlags: 1 };
  return {
    name: "parent",
    attributes,
    events: [
      { name: "exception", attributes: { "exception.message": "boom" } },
    ],
    links: [{ attributes: { "gen_ai.input.messages": "linked secret" } }],
    resource: { attributes: { "service.name": "svc" } },
    status: { code: 2, message: "boom detail" },
    startTime: 123,
    kind: 3,
    spanContext: () => spanContext,
    ...overrides,
  };
}

class InMemorySpanExporter implements SpanExporterLike {
  spans: ReadableSpanLike[] = [];
  shutdownCalled = false;
  flushCalled = false;

  export(
    spans: ReadableSpanLike[],
    resultCallback: (result: ExportResultLike) => void,
  ): void {
    this.spans.push(...spans);
    resultCallback({ code: 0 });
  }

  shutdown(): Promise<void> {
    this.shutdownCalled = true;
    return Promise.resolve();
  }

  forceFlush(): Promise<void> {
    this.flushCalled = true;
    return Promise.resolve();
  }
}

describe("resolveRedaction", () => {
  test("true returns default policy", () => {
    expect(resolveRedaction(true)).toBeInstanceOf(RegexRedactionPolicy);
  });

  test("false returns undefined", () => {
    expect(resolveRedaction(false)).toBeUndefined();
  });

  test("policy passthrough", () => {
    const policy = new RegexRedactionPolicy();
    expect(resolveRedaction(policy)).toBe(policy);
  });

  test("callback wrapped", () => {
    const resolved = resolveRedaction((_key, value) => value);
    expect(resolved).toBeInstanceOf(CallbackRedactionPolicy);
  });

  test("invalid raises type error", () => {
    expect(() =>
      resolveRedaction(123 as unknown as boolean),
    ).toThrow(TypeError);
  });
});

describe("redactSpan", () => {
  test("attributes redacted", () => {
    const redacted = redactSpan(
      makeSpan({
        "gen_ai.input.messages": "secret",
        "gen_ai.request.model": "mistral-large",
      }),
      new AttributeRedactionPolicy(),
    );
    expect(redacted.attributes["gen_ai.input.messages"]).toBe(
      DEFAULT_REDACTED_VALUE,
    );
    expect(redacted.attributes["gen_ai.request.model"]).toBe("mistral-large");
  });

  test("event attributes redacted", () => {
    const redacted = redactSpan(makeSpan(), new AttributeRedactionPolicy());
    const event = redacted.events[0]!;
    expect(event.name).toBe("exception");
    expect(event.attributes?.["exception.message"]).toBe(DEFAULT_REDACTED_VALUE);
  });

  test("event untouched fields survive own-key enumeration and spread", () => {
    // Events are cloned the same way as the span, so fields the redaction does
    // not touch (name, time, ...) must remain own keys.
    const events = [
      { name: "exception", time: 456, attributes: { "exception.message": "boom" } },
    ] as unknown as ReadableSpanLike["events"];
    const redacted = redactSpan(
      makeSpan({}, { events }),
      new AttributeRedactionPolicy(),
    );
    const event = redacted.events[0]! as ReadableSpanLike["events"][number] & {
      time: number;
    };

    const spread = { ...event };
    expect(spread.name).toBe("exception");
    expect(spread.time).toBe(456);
    expect(spread.attributes?.["exception.message"]).toBe(DEFAULT_REDACTED_VALUE);
  });

  test("link attributes redacted", () => {
    const redacted = redactSpan(makeSpan(), new AttributeRedactionPolicy());
    expect(redacted.links[0]!.attributes?.["gen_ai.input.messages"]).toBe(
      DEFAULT_REDACTED_VALUE,
    );
  });

  test("resource attributes redacted", () => {
    const redacted = redactSpan(
      makeSpan(),
      new CallbackRedactionPolicy(() => "[MASKED]"),
    );
    expect(redacted.resource.attributes["service.name"]).toBe("[MASKED]");
  });

  test("resource with getter-only attributes redacted", () => {
    // OpenTelemetry's ResourceImpl exposes `attributes` as a getter-only
    // accessor; plain assignment on a prototype-based wrapper throws.
    const resource = Object.create(
      {},
      {
        attributes: {
          get: () => ({ "service.name": "svc" }),
          enumerable: true,
          configurable: true,
        },
      },
    ) as ReadableSpanLike["resource"];
    const redacted = redactSpan(
      makeSpan({}, { resource }),
      new CallbackRedactionPolicy(() => "[MASKED]"),
    );
    expect(redacted.resource.attributes["service.name"]).toBe("[MASKED]");
  });

  test("status description redacted", () => {
    const redacted = redactSpan(makeSpan(), new AttributeRedactionPolicy());
    expect(redacted.status.code).toBe(2);
    expect(redacted.status.message).toBe(DEFAULT_REDACTED_VALUE);
  });

  test("identity and untouched fields preserved", () => {
    const original = makeSpan();
    const redacted = redactSpan(original, new AttributeRedactionPolicy());
    expect(redacted.spanContext()).toEqual(original.spanContext());
    // Fields the policy does not touch are cloned as own properties.
    expect((redacted as FakeSpan).startTime).toBe(123);
    expect((redacted as FakeSpan).kind).toBe(3);
  });

  test("untouched fields survive own-key enumeration and spread", () => {
    // Exporters that spread or enumerate the span (e.g. {...span},
    // Object.keys) must still see fields the redaction never touched. The
    // clone copies every own property, so these fields are own keys, not
    // prototype-only accessors.
    const original = makeSpan({ "gen_ai.input.messages": "secret" });
    const redacted = redactSpan(original, new AttributeRedactionPolicy());

    const keys = Object.keys(redacted);
    expect(keys).toContain("startTime");
    expect(keys).toContain("kind");
    expect(keys).toContain("attributes");

    const spread = { ...(redacted as FakeSpan) };
    expect(spread.startTime).toBe(123);
    expect(spread.kind).toBe(3);
    expect(spread.attributes["gen_ai.input.messages"]).toBe(
      DEFAULT_REDACTED_VALUE,
    );
  });
});

describe("RedactingSpanExporter", () => {
  test("wrapped exporter receives redacted spans (default policy)", () => {
    const wrapped = new InMemorySpanExporter();
    const exporter = new RedactingSpanExporter(wrapped);
    const span = makeSpan({
      "gen_ai.output.messages": "leak Bearer abc.def-ghi",
      "gen_ai.request.model": "mistral-large",
    });

    exporter.export([span], () => undefined);

    expect(wrapped.spans).toHaveLength(1);
    const attrs = wrapped.spans[0]!.attributes;
    expect(attrs["gen_ai.output.messages"]).toBe(
      `leak ${DEFAULT_REDACTED_VALUE}`,
    );
    expect(attrs["gen_ai.request.model"]).toBe("mistral-large");
  });

  test("custom policy used", () => {
    const wrapped = new InMemorySpanExporter();
    const exporter = new RedactingSpanExporter(
      wrapped,
      new AttributeRedactionPolicy(),
    );
    const span = makeSpan({
      "gen_ai.output.messages": "leak Bearer abc.def-ghi",
    });

    exporter.export([span], () => undefined);

    expect(wrapped.spans[0]!.attributes["gen_ai.output.messages"]).toBe(
      DEFAULT_REDACTED_VALUE,
    );
  });

  test("propagates the export result callback", () => {
    const wrapped = new InMemorySpanExporter();
    const exporter = new RedactingSpanExporter(wrapped);
    const results: ExportResultLike[] = [];

    exporter.export([makeSpan()], (result) => results.push(result));

    expect(results).toEqual([{ code: 0 }]);
  });

  test("shutdown and forceFlush pass through", async () => {
    const wrapped = new InMemorySpanExporter();
    const exporter = new RedactingSpanExporter(wrapped);

    await exporter.forceFlush();
    await exporter.shutdown();

    expect(wrapped.flushCalled).toBe(true);
    expect(wrapped.shutdownCalled).toBe(true);
  });
});

describe("redaction coverage", () => {
  test("the same sensitive value is redacted on every span surface", () => {
    const phone = "+8613800138000";
    const span = makeSpan(
      { "user.phone": phone, "note": `call ${phone}` },
      {
        name: `chat ${phone}`,
        events: [
          { name: "contact", attributes: { "user.phone": phone } },
        ],
        links: [{ attributes: { "user.phone": phone } }],
        resource: { attributes: { "user.phone": phone } },
        status: { code: 2, message: `failed for ${phone}` },
      },
    );

    const redacted = redactSpan(span, new RegexRedactionPolicy());

    expect(redacted.name).toBe(`chat ${DEFAULT_REDACTED_VALUE}`);
    expect(redacted.attributes["user.phone"]).toBe(DEFAULT_REDACTED_VALUE);
    expect(redacted.attributes["note"]).toBe(
      `call ${DEFAULT_REDACTED_VALUE}`,
    );
    expect(redacted.events[0]!.attributes?.["user.phone"]).toBe(
      DEFAULT_REDACTED_VALUE,
    );
    expect(redacted.links[0]!.attributes?.["user.phone"]).toBe(
      DEFAULT_REDACTED_VALUE,
    );
    expect(redacted.resource.attributes["user.phone"]).toBe(
      DEFAULT_REDACTED_VALUE,
    );
    expect(redacted.status.message).toBe(
      `failed for ${DEFAULT_REDACTED_VALUE}`,
    );
  });

  test("truncates oversized attribute values and explains the truncation", () => {
    const huge = "screenshot-".repeat(512 * 1024 / 11);
    const redacted = redactSpan(
      makeSpan({ "gen_ai.input.messages": huge }),
      new RegexRedactionPolicy(),
    );

    const value = redacted.attributes["gen_ai.input.messages"] as string;
    expect(value.length).toBeLessThanOrEqual(DEFAULT_MAX_ATTRIBUTE_VALUE_LENGTH);
    expect(value).toContain("[truncated]");
    expect(
      redacted.attributes[
        `gen_ai.input.messages${REDACTION_TRUNCATED_SUFFIX}`
      ],
    ).toBe(true);
    expect(
      redacted.attributes[
        `gen_ai.input.messages${REDACTION_TRUNCATED_REASON_SUFFIX}`
      ],
    ).toBe(REDACTION_TRUNCATED_REASON);
    expect(
      redacted.attributes["gen_ai.input.messages.original_length"],
    ).toBe(huge.length);
  });

  test("keeps useful leading content instead of dropping the attribute", () => {
    const huge = "HEAD-" + "x".repeat(100_000) + "-TAIL";
    const redacted = redactSpan(
      makeSpan({ "http.request.body": huge }),
      new RegexRedactionPolicy(),
    );
    const value = redacted.attributes["http.request.body"] as string;
    expect(value.startsWith("HEAD-")).toBe(true);
    expect(value).toContain("[truncated]");
    expect(value).not.toContain("-TAIL");
  });
});

describe("RedactingSpanExporter failure isolation", () => {
  class SpanThrowingPolicy extends RedactionPolicy {
    redactAttributes(
      attributes: Parameters<RedactionPolicy["redactAttributes"]>[0],
    ): ReturnType<RedactionPolicy["redactAttributes"]> {
      if (attributes?.["explode"] === "yes") {
        throw new Error("policy failure for this span");
      }
      return new RegexRedactionPolicy().redactAttributes(attributes);
    }
  }

  test("a span that makes the policy throw does not suppress the rest of the batch", () => {
    const wrapped = new InMemorySpanExporter();
    const exporter = new RedactingSpanExporter(
      wrapped,
      new SpanThrowingPolicy(),
    );
    const spans = Array.from({ length: 300 }, (_, index) =>
      index === 7
        ? makeSpan({
            explode: "yes",
            "gen_ai.input.messages": "secret in failing span",
          })
        : makeSpan({
            "gen_ai.output.messages": `secret-${index}`,
            "gen_ai.request.model": "mistral-large",
          })
    );
    const results: ExportResultLike[] = [];

    exporter.export(spans, (result) => results.push(result));

    expect(results).toEqual([{ code: 0 }]);
    expect(wrapped.spans).toHaveLength(300);
    expect(
      wrapped.spans[7]!.attributes["gen_ai.input.messages"],
    ).toBe(DEFAULT_REDACTED_VALUE);
    expect(
      wrapped.spans[8]!.attributes["gen_ai.output.messages"],
    ).toBe("secret-8");
  });

  test("a throwing callback fails closed but still exports all spans", () => {
    const wrapped = new InMemorySpanExporter();
    const exporter = new RedactingSpanExporter(wrapped, () => {
      throw new Error("callback failure");
    });
    const spans = [
      makeSpan({ "gen_ai.input.messages": "secret-a" }),
      makeSpan({ "gen_ai.output.messages": "secret-b" }),
    ];

    exporter.export(spans, () => undefined);

    expect(wrapped.spans).toHaveLength(2);
    expect(wrapped.spans[0]!.attributes["gen_ai.input.messages"]).toBe(
      DEFAULT_REDACTED_VALUE,
    );
    expect(wrapped.spans[1]!.attributes["gen_ai.output.messages"]).toBe(
      DEFAULT_REDACTED_VALUE,
    );
  });

  test("reports a wrapped-exporter failure through the result callback instead of throwing", () => {
    const exporter = new RedactingSpanExporter({
      export() {
        throw new Error("collector offline");
      },
      shutdown: async () => undefined,
    });
    const results: ExportResultLike[] = [];

    expect(() =>
      exporter.export([makeSpan()], (result) => results.push(result)),
    ).not.toThrow();
    expect(results).toHaveLength(1);
    expect(results[0]!.code).toBe(1);
    expect(results[0]!.error?.message).toBe("collector offline");
  });
});
