/** Bound concurrent readers before allocating one fixed-size buffer per reader. */
export function createBoundedJsonBodyReader({
  deadlineMs,
  globalReaders,
  subjectReaders,
}: {
  deadlineMs: number;
  globalReaders: number;
  subjectReaders: number;
}) {
  let readers = 0;
  const bySubject = new Map<string, number>();
  return async (
    request: Request,
    maxBytes: number,
    subject: string,
  ): Promise<{ bytes: Uint8Array<ArrayBuffer> } | { status: 400 | 408 | 413 | 429 | 499 }> => {
    const { body, signal } = request;
    if (signal.aborted) return { status: 499 };
    if (body === null) return { bytes: new Uint8Array(0) };
    const active = bySubject.get(subject) ?? 0;
    if (readers >= globalReaders || active >= subjectReaders) return { status: 429 };
    readers++;
    bySubject.set(subject, active + 1);
    let reader: ReadableStreamDefaultReader<Uint8Array> | undefined;
    let deadline: ReturnType<typeof setTimeout> | undefined;
    let timedOut = false;
    const cancel = () => {
      void reader?.cancel().catch(() => {});
    };
    try {
      reader = body.getReader();
      const buffer = new Uint8Array(maxBytes);
      let bytes = 0;
      deadline = setTimeout(() => {
        timedOut = true;
        cancel();
      }, deadlineMs);
      deadline.unref?.();
      signal.addEventListener("abort", cancel, { once: true });
      for (;;) {
        const chunk = await reader.read();
        if (timedOut) return { status: 408 };
        if (signal.aborted) return { status: 499 };
        if (chunk.done) {
          // Keep only the received bytes alive while downstream work runs.
          return { bytes: bytes === maxBytes ? buffer : buffer.slice(0, bytes) };
        }
        if (chunk.value.byteLength > maxBytes - bytes) {
          cancel();
          return { status: 413 };
        }
        buffer.set(chunk.value, bytes);
        bytes += chunk.value.byteLength;
      }
    } catch {
      cancel();
      return { status: timedOut ? 408 : signal.aborted ? 499 : 400 };
    } finally {
      clearTimeout(deadline);
      signal.removeEventListener("abort", cancel);
      reader?.releaseLock();
      readers--;
      const remaining = (bySubject.get(subject) ?? 1) - 1;
      if (remaining) bySubject.set(subject, remaining);
      else bySubject.delete(subject);
    }
  };
}
