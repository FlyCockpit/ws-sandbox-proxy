import { describe, expect, it, vi } from "vitest";

import { createDeferredQueue } from "./deferred-queue";

type Backend = { show: (msg: string) => void };

describe("createDeferredQueue", () => {
  it("buffers calls until a backend attaches, then replays them in order", () => {
    const queue = createDeferredQueue<Backend>();
    const seen: string[] = [];
    queue.run((b) => b.show("first"));
    queue.run((b) => b.show("second"));
    expect(queue.pendingCount).toBe(2);

    queue.attach({ show: (msg) => seen.push(msg) });
    expect(seen).toEqual(["first", "second"]);
    expect(queue.pendingCount).toBe(0);
  });

  it("calls the backend directly once attached", () => {
    const queue = createDeferredQueue<Backend>();
    const show = vi.fn();
    queue.attach({ show });
    queue.run((b) => b.show("now"));
    expect(show).toHaveBeenCalledWith("now");
    expect(queue.pendingCount).toBe(0);
  });

  it("drops the oldest calls past the bound instead of growing forever", () => {
    const queue = createDeferredQueue<Backend>(2);
    const seen: string[] = [];
    for (const msg of ["a", "b", "c"]) queue.run((b) => b.show(msg));
    expect(queue.pendingCount).toBe(2);
    queue.attach({ show: (msg) => seen.push(msg) });
    expect(seen).toEqual(["b", "c"]);
  });

  it("replays each buffered call once, even if attach runs again", () => {
    const queue = createDeferredQueue<Backend>();
    const show = vi.fn();
    queue.run((b) => b.show("once"));
    queue.attach({ show });
    queue.attach({ show });
    expect(show).toHaveBeenCalledTimes(1);
  });
});
