import { afterEach, describe, expect, it, vi } from "vitest";

// The facade must never pull sileo in eagerly. If it did, this mock would be
// the module it got — and the test below asserting no direct call would fail.
vi.mock("sileo", () => {
  throw new Error("sileo must only be loaded through the lazy sileo-toaster chunk");
});

afterEach(() => {
  vi.unstubAllGlobals();
  vi.resetModules();
});

const backend = () => ({
  show: vi.fn(),
  success: vi.fn(),
  error: vi.fn(),
  info: vi.fn(),
  warning: vi.fn(),
  action: vi.fn(),
  promise: vi.fn(),
  dismiss: vi.fn(),
  clear: vi.fn(),
});

describe("toast facade", () => {
  it("queues toasts fired before the viewport loads and flushes them on attach", async () => {
    vi.stubGlobal("window", {});
    const { invokeToastAction, toast, toastQueue } = await import("@wssp/ui/components/sileo");
    const onClick = vi.fn();

    toast.success("Saved");
    const errorId = toast.error("Failed", { duration: 5000, action: { label: "Retry", onClick } });
    toast.message("Heads up");
    expect(toastQueue.pendingCount).toBe(3);

    const real = backend();
    toastQueue.attach(real as never);

    expect(real.success).toHaveBeenCalledWith({ id: expect.any(String), title: "Saved" });
    const errorCall = real.error.mock.calls[0]?.[0] as Record<string, unknown>;
    expect(errorCall).toMatchObject({
      id: errorId,
      title: "Failed",
      duration: 5000,
    });
    expect(errorCall).not.toHaveProperty("button");
    expect(errorCall).toHaveProperty("description");
    invokeToastAction(errorId);
    expect(onClick).toHaveBeenCalledTimes(1);
    expect(real.show).toHaveBeenCalledWith({ id: expect.any(String), title: "Heads up" });

    toast.clear();
    expect(real.clear).toHaveBeenCalledTimes(1);
    invokeToastAction(errorId);
    expect(onClick).toHaveBeenCalledTimes(1);
  });

  it("gives every toast its own id so two toasts stack instead of merging", async () => {
    // sileo defaults every toast to id "sileo-default" and replaces in place.
    vi.stubGlobal("window", {});
    const { toast, toastQueue } = await import("@wssp/ui/components/sileo");
    const real = backend();
    toastQueue.attach(real as never);

    const first = toast.error("That wasn't found.");
    const second = toast.error("That wasn't found.");

    expect(first).not.toBe(second);
    expect(real.error.mock.calls.map(([options]) => options.id)).toEqual([first, second]);
  });

  it("moves a long message into the description under a short status title while leaving short toasts unchanged", async () => {
    vi.stubGlobal("window", {});
    const { toast, toastQueue } = await import("@wssp/ui/components/sileo");
    const real = backend();
    toastQueue.attach(real as never);
    const long = "That code didn't work. Check your authenticator and try again.";

    toast.error(long);
    toast.success("Saved");
    toast.warning(long);
    toast.info(long);
    toast.message(long);

    expect(real.error).toHaveBeenCalledWith(
      expect.objectContaining({
        title: "Error",
        description: long,
        autopilot: { expand: 0, collapse: 0 },
      }),
    );
    expect(real.warning).toHaveBeenCalledWith(
      expect.objectContaining({
        title: "Warning",
        description: long,
        autopilot: { expand: 0, collapse: 0 },
      }),
    );
    expect(real.info).toHaveBeenCalledWith(
      expect.objectContaining({
        title: "Info",
        description: long,
        autopilot: { expand: 0, collapse: 0 },
      }),
    );
    expect(real.show).toHaveBeenCalledWith(
      expect.objectContaining({
        title: "Notice",
        description: long,
        autopilot: { expand: 0, collapse: 0 },
      }),
    );
    expect(real.success).toHaveBeenCalledWith({ id: expect.any(String), title: "Saved" });
    expect(real.success.mock.calls[0]?.[0]).not.toHaveProperty("description");
    expect(real.success.mock.calls[0]?.[0]).not.toHaveProperty("autopilot");
  });

  it("supports an explicit short title plus wrapped description", async () => {
    vi.stubGlobal("window", {});
    const { toast, toastQueue } = await import("@wssp/ui/components/sileo");
    const real = backend();
    toastQueue.attach(real as never);

    toast.error("Upload failed", { description: "File exceeds the 10 MB limit." });

    expect(real.error).toHaveBeenCalledWith(
      expect.objectContaining({
        title: "Upload failed",
        description: "File exceeds the 10 MB limit.",
        autopilot: { expand: 0, collapse: 0 },
      }),
    );
  });

  it("decides by the measured width and viewport width, not the character count", async () => {
    const { titleOverflowsPill, pillTitleBudget } = await import("@wssp/ui/components/sileo");
    // ~8px per glyph at a 16px root: 36 characters fit, 30 wide glyphs don't.
    const at16 = (perChar: number) => (m: string) => ({
      width: m.length * perChar,
      budget: pillTitleBudget(16),
    });
    expect(pillTitleBudget(16)).toBe(292);
    expect(pillTitleBudget(16, 1280)).toBe(292);
    expect(pillTitleBudget(16, 390)).toBe(292);
    expect(pillTitleBudget(16, 320)).toBe(238);
    expect(titleOverflowsPill("a".repeat(36), at16(6.5))).toBe(false);
    expect(titleOverflowsPill("W".repeat(30), at16(11))).toBe(true);
    // At a 320px phone width, the pill narrows from 350px to 296px:
    // a 36-character message that fit on desktop now overflows into description.
    const at320 = (m: string) => ({ width: m.length * 6.5, budget: pillTitleBudget(16, 320) });
    expect(titleOverflowsPill("a".repeat(36), at320)).toBe(true);
    // At a 24px root (large screens) the font grows but sileo's pill does not:
    // a 36-character message that fit at 16px no longer does.
    const at24 = (m: string) => ({ width: m.length * 6.5 * 1.5, budget: pillTitleBudget(24) });
    expect(titleOverflowsPill("We've emailed you a verification code", at24)).toBe(true);
    // Multi-line messages always promote to wrapped description.
    expect(titleOverflowsPill("Line 1\nLine 2", at16(1))).toBe(true);
  });

  it("falls back to a length rule when nothing can be measured", async () => {
    const { titleOverflowsPill } = await import("@wssp/ui/components/sileo");
    expect(titleOverflowsPill("Saved", () => null)).toBe(false);
    expect(titleOverflowsPill("x".repeat(41), () => null)).toBe(true);
  });

  it("drops toasts on the server instead of queueing them in the process", async () => {
    const { toast, toastQueue } = await import("@wssp/ui/components/sileo");
    toast.error("server-side");
    expect(toastQueue.pendingCount).toBe(0);
  });
});
