/**
 * Client-side redaction of telemetry spans before they are exported.
 *
 * This module provides a configurable, export-time masking layer for
 * OpenTelemetry spans so PII/secrets never leave the client. It is the primary,
 * reusable primitive: any OTEL application can wrap the exporter it owns with
 * `RedactingSpanExporter`, and the Mistral SDK installs it automatically in
 * dedicated telemetry mode (see `configureTelemetry`). Several redaction
 * policies are implemented in `redaction-policies.ts`.
 *
 * The module stays importable without the optional OpenTelemetry SDK: it only
 * manipulates plain objects and delegates the actual export to the wrapped
 * exporter. Structural types are used instead of importing
 * `@opentelemetry/sdk-trace-base` so no extra dependency is required to import.
 */

import type { AttributeValue, Attributes } from "@opentelemetry/api";

import {
    AttributeRedactionPolicy,
    CallbackRedactionPolicy,
    defaultRedactionPolicy,
    DEFAULT_REDACTED_VALUE,
    RedactionPolicy,
    type AttributeMaskCallback,
} from "./redaction-policies.js";

/** Default maximum length of a single attribute string before truncation. */
export const DEFAULT_MAX_ATTRIBUTE_VALUE_LENGTH = 8192;

/** Default maximum serialized size of one top-level attribute value. */
export const DEFAULT_MAX_ATTRIBUTE_BYTES = 16384;

export const REDACTION_TRUNCATED_SUFFIX = ".truncated";
export const REDACTION_ORIGINAL_LENGTH_SUFFIX = ".original_length";
export const REDACTION_TRUNCATED_REASON_SUFFIX = ".truncated_reason";
export const REDACTION_TRUNCATED_REASON = "max_attribute_size";

const TRUNCATION_MARKER = "…[truncated]";

/**
 * Export-time size limits. Values above these bounds are shortened and annotated
 * with `{.truncated: true, .original_length: N}` instead of being dropped, so a
 * single oversized screenshot cannot make the collector reject a whole batch.
 */
export type RedactionLimits = {
  maxAttributeValueLength?: number;
  maxAttributeBytes?: number;
};

type LimitInfo = { truncated: boolean; originalLength: number };

/**
 * Redaction setting accepted by `configureTelemetry` and the exporter:
 * - `true`: the default (regex) policy
 * - `false`: redaction disabled
 * - a `RedactionPolicy` instance
 * - a `(key, value) => value | undefined` callback
 */
export type RedactionSetting = boolean | RedactionPolicy | AttributeMaskCallback;

type SpanStatusLike = { code: number; message?: string };

type TimedEventLike = {
  name: string;
  attributes?: Attributes;
};

type LinkLike = {
  attributes?: Attributes;
};

type ResourceLike = {
  attributes: Attributes;
};

/**
 * Minimal structural view of an OpenTelemetry `ReadableSpan`. Only the redacted
 * surface is described; every other field is preserved via the prototype chain.
 */
export interface ReadableSpanLike {
  name: string;
  attributes: Attributes;
  events: TimedEventLike[];
  links: LinkLike[];
  resource: ResourceLike;
  status: SpanStatusLike;
  spanContext(): unknown;
}

export type ExportResultLike = { code: number; error?: Error };

/** Minimal structural view of an OpenTelemetry `SpanExporter`. */
export interface SpanExporterLike {
  export(
    spans: ReadableSpanLike[],
    resultCallback: (result: ExportResultLike) => void,
  ): void;
  shutdown(): Promise<void>;
  forceFlush?(): Promise<void>;
}

/**
 * Resolve a redaction setting into a policy, or `undefined` to disable
 * redaction. `true` yields the default policy, `false` disables redaction
 * entirely, and a policy or `(key, value) => value | undefined` callback is used
 * as-is.
 */
export function resolveRedaction(
  redaction: RedactionSetting,
): RedactionPolicy | undefined {
  if (redaction === false) {
    return undefined;
  }
  if (redaction === true) {
    return defaultRedactionPolicy();
  }
  return resolvePolicy(redaction);
}

function resolvePolicy(
  policy: RedactionPolicy | AttributeMaskCallback | undefined,
): RedactionPolicy {
  if (policy == null) {
    return defaultRedactionPolicy();
  }
  if (policy instanceof RedactionPolicy) {
    return policy;
  }
  if (typeof policy === "function") {
    return new CallbackRedactionPolicy(policy);
  }
  throw new TypeError(
    "redaction policy must be a RedactionPolicy, a callable, or undefined; " +
      `got ${typeof policy}.`,
  );
}

/**
 * Wrap any `SpanExporter` to redact spans before delegating export.
 *
 * @example
 * ```ts
 * const exporter = new RedactingSpanExporter(new OTLPTraceExporter());
 * provider.addSpanProcessor(new BatchSpanProcessor(exporter));
 * ```
 */
export class RedactingSpanExporter implements SpanExporterLike {
  private readonly exporter: SpanExporterLike;
  private readonly policy: RedactionPolicy;
  private readonly limits: RedactionLimits;
  private readonly fallbackPolicy: RedactionPolicy;

  constructor(
    exporter: SpanExporterLike,
    policy?: RedactionPolicy | AttributeMaskCallback,
    limits: RedactionLimits = {},
  ) {
    this.exporter = exporter;
    this.policy = resolvePolicy(policy);
    this.limits = limits;
    // A policy (especially a user callback) can throw. For the affected span
    // only, fall back to the conservative key-oriented policy, which keeps safe
    // metadata but masks content-bearing and nested values.
    this.fallbackPolicy = new AttributeRedactionPolicy({
      emitRedactionMetadata: true,
    });
  }

  export(
    spans: ReadableSpanLike[],
    resultCallback: (result: ExportResultLike) => void,
  ): void {
    const redacted: ReadableSpanLike[] = [];
    for (const span of spans) {
      try {
        redacted.push(redactSpan(span, this.policy, this.limits));
      } catch {
        redacted.push(this.redactWithFallback(span));
      }
    }

    let reported = false;
    const reportOnce = (result: ExportResultLike): void => {
      if (!reported) {
        reported = true;
        resultCallback(result);
      }
    };

    try {
      this.exporter.export(redacted, reportOnce);
    } catch (error) {
      reportOnce({
        code: 1,
        error: error instanceof Error ? error : new Error(String(error)),
      });
    }
  }

  private redactWithFallback(span: ReadableSpanLike): ReadableSpanLike {
    try {
      return redactSpan(span, this.fallbackPolicy, this.limits);
    } catch {
      return makeFailureSpan(span);
    }
  }

  shutdown(): Promise<void> {
    return this.exporter.shutdown();
  }

  forceFlush(): Promise<void> {
    return this.exporter.forceFlush?.() ?? Promise.resolve();
  }
}

/**
 * Define an own data property on `target`, shadowing the prototype. Plain
 * assignment (`target.key = value`) fails when the prototype exposes `key` as a
 * getter-only accessor (e.g. OpenTelemetry's `Resource.attributes`), so we
 * always define the override explicitly.
 */
function overrideProperty<T extends object>(
  target: T,
  key: keyof T,
  value: T[keyof T],
): void {
  Object.defineProperty(target, key, {
    value,
    enumerable: true,
    configurable: true,
    writable: true,
  });
}

/**
 * Shallow-clone an object, keeping its prototype and copying every own field as
 * an own property.
 */
function shallowClone<T extends object>(source: T): T {
  return Object.create(
    Object.getPrototypeOf(source) as object | null,
    Object.getOwnPropertyDescriptors(source),
  ) as T;
}

/**
 * Return a redacted clone of a span: same prototype, every own field copied, so
 * untouched fields survive exporters that spread or enumerate it ({...span},
 * Object.keys). Only the sensitive surface is overridden.
 */
export function redactSpan(
  span: ReadableSpanLike,
  policy: RedactionPolicy,
  limits: RedactionLimits = {},
): ReadableSpanLike {
  const redacted = shallowClone(span);
  overrideProperty(
    redacted,
    "name",
    truncateText(
      policy.redactSpanName(
        truncateText(
          span.name,
          maxValueLength(limits),
          maxAttributeBytes(limits),
        ) ?? "",
      ),
      maxValueLength(limits),
      maxAttributeBytes(limits),
    ) ?? "",
  );
  overrideProperty(
    redacted,
    "attributes",
    redactAttributesWithLimits(span.attributes, policy, limits),
  );
  overrideProperty(redacted, "events", redactEvents(span.events, policy, limits));
  overrideProperty(redacted, "links", redactLinks(span.links, policy, limits));
  overrideProperty(
    redacted,
    "resource",
    redactResource(span.resource, policy, limits),
  );
  overrideProperty(
    redacted,
    "status",
    redactStatus(span.status, policy, limits),
  );
  return redacted;
}

function redactEvents(
  events: TimedEventLike[] | undefined,
  policy: RedactionPolicy,
  limits: RedactionLimits,
): TimedEventLike[] {
  if (events == null) {
    return [];
  }
  return events.map((event) => {
    const redacted = shallowClone(event);
    overrideProperty(
      redacted,
      "name",
      truncateText(
        policy.redactSpanName(event.name),
        maxValueLength(limits),
        maxAttributeBytes(limits),
      ) ?? "",
    );
    overrideProperty(
      redacted,
      "attributes",
      redactAttributesWithLimits(event.attributes, policy, limits),
    );
    return redacted;
  });
}

function redactLinks(
  links: LinkLike[] | undefined,
  policy: RedactionPolicy,
  limits: RedactionLimits,
): LinkLike[] {
  if (links == null) {
    return [];
  }
  return links.map((link) => {
    const redacted = shallowClone(link);
    overrideProperty(
      redacted,
      "attributes",
      redactAttributesWithLimits(link.attributes, policy, limits),
    );
    return redacted;
  });
}

function redactResource(
  resource: ResourceLike | undefined,
  policy: RedactionPolicy,
  limits: RedactionLimits,
): ResourceLike {
  if (resource == null) {
    return resource as unknown as ResourceLike;
  }
  const redacted = shallowClone(resource);
  overrideProperty(
    redacted,
    "attributes",
    redactAttributesWithLimits(resource.attributes, policy, limits) as Attributes,
  );
  return redacted;
}

function redactStatus(
  status: SpanStatusLike | undefined,
  policy: RedactionPolicy,
  limits: RedactionLimits,
): SpanStatusLike {
  if (status == null) {
    return status as unknown as SpanStatusLike;
  }
  const message = truncateText(
    policy.redactStatusDescription(
      truncateText(
        status.message,
        maxValueLength(limits),
        maxAttributeBytes(limits),
      ),
    ),
    maxValueLength(limits),
    maxAttributeBytes(limits),
  );
  const redacted: SpanStatusLike = { code: status.code };
  if (message !== undefined) {
    redacted.message = message;
  }
  return redacted;
}

function maxValueLength(limits: RedactionLimits): number {
  const configured = limits.maxAttributeValueLength;
  return configured !== undefined && configured > 0
    ? configured
    : DEFAULT_MAX_ATTRIBUTE_VALUE_LENGTH;
}

function maxAttributeBytes(limits: RedactionLimits): number {
  const configured = limits.maxAttributeBytes;
  return configured !== undefined && configured > 0
    ? configured
    : DEFAULT_MAX_ATTRIBUTE_BYTES;
}

function truncateText(
  value: string | undefined,
  maxLength: number,
  maxBytes: number = DEFAULT_MAX_ATTRIBUTE_BYTES,
): string | undefined {
  if (value == undefined) {
    return undefined;
  }
  return truncateToBudget(value, maxLength, maxBytes)[0];
}

/**
 * Apply export-time size limits to a redacted attribute mapping. Oversized
 * values keep their leading content and gain explicit metadata rather than
 * being dropped, which preserves diagnostic value.
 */
export function limitAttributes(
  attributes: Attributes | Record<string, AttributeValue> | undefined,
  limits: RedactionLimits = {},
  originalLengths?: ReadonlyMap<string, number>,
): Record<string, AttributeValue> {
  const redacted: Record<string, AttributeValue> = {};
  if (attributes == null) {
    return redacted;
  }

  const valueLimit = maxValueLength(limits);
  const bytesLimit = maxAttributeBytes(limits);
  for (const [key, value] of Object.entries(attributes)) {
    if (value === undefined) {
      continue;
    }
    const [limited, info] = limitValue(
      value,
      valueLimit,
      bytesLimit,
      0,
      new WeakSet(),
    );
    redacted[key] = limited;
    const originalLength = originalLengths?.get(key) ?? info.originalLength;
    const truncated = info.truncated || originalLengths?.has(key) === true;
    if (truncated) {
      redacted[`${key}${REDACTION_TRUNCATED_SUFFIX}`] = true;
      redacted[`${key}${REDACTION_ORIGINAL_LENGTH_SUFFIX}`] = originalLength;
      redacted[`${key}${REDACTION_TRUNCATED_REASON_SUFFIX}`] =
        REDACTION_TRUNCATED_REASON;
    }
  }
  return redacted;
}

/**
 * Run the policy on size-bounded values and then attach truncation metadata.
 *
 * Values are bounded *before* pattern scanning: a 512 KiB screenshot otherwise
 * makes every regex walk the whole payload (some patterns backtrack
 * quadratically), and the excess is discarded anyway. Custom policies and
 * callbacks therefore see at most `maxAttributeValueLength` characters of a
 * single value.
 */
function redactAttributesWithLimits(
  attributes: Attributes | undefined,
  policy: RedactionPolicy,
  limits: RedactionLimits,
): Record<string, AttributeValue> {
  if (attributes == null) {
    return {};
  }
  const { attributes: bounded, originalLengths } = prelimitAttributes(
    attributes,
    limits,
  );
  return limitAttributes(
    policy.redactAttributes(bounded),
    limits,
    originalLengths,
  );
}

function prelimitAttributes(
  attributes: Record<string, AttributeValue | undefined>,
  limits: RedactionLimits,
): {
  attributes: Record<string, AttributeValue>;
  originalLengths: Map<string, number>;
} {
  const bounded: Record<string, AttributeValue> = {};
  const originalLengths = new Map<string, number>();
  const valueLimit = maxValueLength(limits);
  const bytesLimit = maxAttributeBytes(limits);
  for (const [key, value] of Object.entries(attributes)) {
    if (value === undefined) {
      continue;
    }
    const [limited, info] = limitValue(
      value,
      valueLimit,
      bytesLimit,
      0,
      new WeakSet(),
    );
    bounded[key] = limited;
    if (info.truncated) {
      originalLengths.set(key, info.originalLength);
    }
  }
  return { attributes: bounded, originalLengths };
}

function limitValue(
  value: AttributeValue,
  maxLength: number,
  maxBytes: number,
  depth: number,
  seen: WeakSet<object>,
): [AttributeValue, LimitInfo] {
  if (typeof value === "string") {
    const [limited, truncated] = truncateToBudget(value, maxLength, maxBytes);
    return [limited, { truncated, originalLength: value.length }];
  }
  if (typeof value !== "object" || value == null) {
    return [value, { truncated: false, originalLength: 0 }];
  }
  if (depth >= 32) {
    return ["[MAX_DEPTH]", { truncated: true, originalLength: 0 }];
  }
  if (seen.has(value)) {
    return ["[Circular]", { truncated: false, originalLength: 0 }];
  }

  const originalLength = serializedLength(value);
  seen.add(value);
  let truncated = false;
  let limited: AttributeValue;
  try {
    if (Array.isArray(value)) {
      const items = value.map((item) => {
        const [limitedItem, info] = limitValue(
          item as AttributeValue,
          maxLength,
          maxBytes,
          depth + 1,
          seen,
        );
        truncated ||= info.truncated;
        return limitedItem;
      });
      limited = items as AttributeValue;
    } else {
      const object: Record<string, AttributeValue> = {};
      for (const [key, nested] of Object.entries(value)) {
        if (nested === undefined) {
          continue;
        }
        try {
          const [limitedNested, info] = limitValue(
            nested as AttributeValue,
            maxLength,
            maxBytes,
            depth + 1,
            seen,
          );
          object[key] = limitedNested;
          truncated ||= info.truncated;
        } catch {
          object[key] = DEFAULT_REDACTED_VALUE;
          truncated = true;
        }
      }
      limited = object as unknown as AttributeValue;
    }
  } finally {
    seen.delete(value);
  }

  if (utf8ByteLength(safeJsonStringify(limited)) > maxBytes) {
    const [serialized, wasTruncated] = truncateToBudget(
      safeJsonStringify(limited),
      maxLength,
      maxBytes,
    );
    return [
      serialized,
      { truncated: wasTruncated || truncated, originalLength },
    ];
  }

  return [limited, { truncated, originalLength }];
}

function truncateToBudget(
  value: string,
  maxLength: number,
  maxBytes: number,
): [string, boolean] {
  if (value.length <= maxLength && utf8ByteLength(value) <= maxBytes) {
    return [value, false];
  }

  const markerBudget = Math.max(0, Math.min(maxLength, maxBytes) - utf8ByteLength(TRUNCATION_MARKER));
  if (markerBudget <= 0) {
    return [
      trimTrailingHighSurrogate(
        value.slice(0, Math.max(0, Math.min(maxLength, maxBytes))),
      ),
      true,
    ];
  }

  // Largest prefix whose UTF-8 size still leaves room for the marker.
  let low = 0;
  let high = Math.min(value.length, maxLength);
  while (low < high) {
    const middle = Math.ceil((low + high) / 2);
    if (utf8ByteLength(value.slice(0, middle)) <= markerBudget) {
      low = middle;
    } else {
      high = middle - 1;
    }
  }
  return [trimTrailingHighSurrogate(value.slice(0, low)) + TRUNCATION_MARKER, true];
}

function trimTrailingHighSurrogate(value: string): string {
  if (value.length === 0) {
    return value;
  }
  const code = value.charCodeAt(value.length - 1);
  return code >= 0xd800 && code <= 0xdbff ? value.slice(0, -1) : value;
}

function serializedLength(value: unknown): number {
  try {
    return safeJsonStringify(value).length;
  } catch {
    return 0;
  }
}

function safeJsonStringify(value: unknown): string {
  try {
    const serialized = JSON.stringify(value);
    return serialized === undefined ? String(value) : serialized;
  } catch {
    return String(value);
  }
}

function utf8ByteLength(value: string): number {
  let bytes = 0;
  for (let index = 0; index < value.length; index += 1) {
    const code = value.charCodeAt(index);
    if (code < 0x80) {
      bytes += 1;
    } else if (code < 0x800) {
      bytes += 2;
    } else if (code >= 0xd800 && code <= 0xdbff) {
      bytes += 4;
      index += 1;
    } else {
      bytes += 3;
    }
  }
  return bytes;
}

/**
 * Last-resort span used when both the configured policy and the conservative
 * fallback throw. All content is discarded; only a marker and the original
 * status code survive, so one malformed span cannot leak or fail the batch.
 */
function makeFailureSpan(span: ReadableSpanLike): ReadableSpanLike {
  const spanContext = () => {
    try {
      return span.spanContext();
    } catch {
      return { traceId: "", spanId: "", traceFlags: 0 };
    }
  };
  let statusCode = 0;
  try {
    statusCode = span.status?.code ?? 0;
  } catch {
    statusCode = 0;
  }
  return {
    name: "redacted-span",
    attributes: { "redaction.error": true },
    events: [],
    links: [],
    resource: { attributes: {} },
    status: { code: statusCode },
    spanContext,
  };
}
