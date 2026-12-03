import { describe, expect, it, vi } from "vitest";
import { retry } from "../src/lib/retries.js";

const backoff = {
  initialInterval: 500,
  maxInterval: 60000,
  exponent: 1.5,
  maxElapsedTime: 3600000,
};

const retryable = () => new Response(null, { status: 503 });

describe("retry backoff", () => {
  it("waits the initial interval before the first retry", async () => {
    vi.useFakeTimers();
    try {
      let calls = 0;
      const promise = retry(
        async () => {
          calls++;
          return calls < 3 ? retryable() : new Response("ok", { status: 200 });
        },
        {
          config: { strategy: "backoff", backoff },
          statusCodes: ["503"],
        },
      );

      await vi.advanceTimersByTimeAsync(0);
      expect(calls).toBe(1);

      // The first retry must wait the full initial interval, not fire
      // immediately.
      await vi.advanceTimersByTimeAsync(499);
      expect(calls).toBe(1);

      // initialInterval + max jitter (1000ms) bounds the first retry.
      await vi.advanceTimersByTimeAsync(1001);
      expect(calls).toBe(2);

      // Second retry grows exponentially: 500 * 1.5 + jitter <= 1750ms.
      await vi.advanceTimersByTimeAsync(1750);
      expect(calls).toBe(3);

      const res = await promise;
      expect(res.status).toBe(200);
    } finally {
      vi.useRealTimers();
    }
  });

  it("stops retrying when the signal aborts during backoff", async () => {
    vi.useFakeTimers();
    try {
      const controller = new AbortController();
      let calls = 0;
      const promise = retry(
        async () => {
          calls++;
          return retryable();
        },
        {
          config: { strategy: "backoff", backoff },
          statusCodes: ["503"],
          signal: controller.signal,
        },
      );
      const assertion = expect(promise).rejects.toMatchObject({
        name: "AbortError",
      });

      await vi.advanceTimersByTimeAsync(0);
      expect(calls).toBe(1);

      // Cancel while the loop is sleeping between attempts.
      controller.abort();
      await assertion;

      // No new request is fired after cancellation, however long we wait.
      await vi.advanceTimersByTimeAsync(60000);
      expect(calls).toBe(1);
    } finally {
      vi.useRealTimers();
    }
  });

  it("does not requeue an aborted request as a retryable connection error", async () => {
    let calls = 0;
    const promise = retry(
      async () => {
        calls++;
        throw new DOMException("The operation was aborted", "AbortError");
      },
      {
        config: {
          strategy: "backoff",
          backoff,
          retryConnectionErrors: true,
        },
        statusCodes: ["503"],
      },
    );

    await expect(promise).rejects.toMatchObject({ name: "AbortError" });
    expect(calls).toBe(1);
  });
});
