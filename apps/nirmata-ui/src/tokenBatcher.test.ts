import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { TokenDeltaBatcher } from "./tokenBatcher";

describe("TokenDeltaBatcher", () => {
  beforeEach(() => {
    vi.useFakeTimers();
  });

  afterEach(() => {
    vi.useRealTimers();
  });

  it("coalesces rapid token deltas into a single flush per 50ms window", () => {
    const onFlush = vi.fn();
    const batcher = new TokenDeltaBatcher(onFlush, 50);

    for (let i = 0; i < 20; i += 1) {
      batcher.push("forge", `t${i} `);
    }
    batcher.push("scout", "hello");

    expect(onFlush).not.toHaveBeenCalled();

    vi.advanceTimersByTime(50);

    expect(onFlush).toHaveBeenCalledTimes(1);
    const batch = onFlush.mock.calls[0][0] as Record<string, string>;
    expect(batch.forge).toBe(
      Array.from({ length: 20 }, (_, i) => `t${i} `).join(""),
    );
    expect(batch.scout).toBe("hello");
  });

  it("discards buffered deltas when clearBot or clearAll is called before flush", () => {
    const onFlush = vi.fn();
    const batcher = new TokenDeltaBatcher(onFlush, 50);

    batcher.push("forge", "stale chunk");
    batcher.push("scout", "keep me");
    batcher.clearBot("forge");

    vi.advanceTimersByTime(50);

    expect(onFlush).toHaveBeenCalledTimes(1);
    expect(onFlush.mock.calls[0][0]).toEqual({ scout: "keep me" });

    batcher.push("scout", "killed chunk");
    batcher.clearAll();
    vi.advanceTimersByTime(100);
    expect(onFlush).toHaveBeenCalledTimes(1);
  });
});
