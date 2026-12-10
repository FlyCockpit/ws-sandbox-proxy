export function isPrismaForeignKeyViolation(error: unknown): boolean {
  return typeof error === "object" && error !== null && "code" in error && error.code === "P2003";
}

export function isPrismaUniqueViolation(error: unknown): boolean {
  return (
    typeof error === "object" &&
    error !== null &&
    "code" in error &&
    (error as { code: string }).code === "P2002"
  );
}

/** Match the actual index, never infer a partial unique index from its columns. */
export function isUniqueConstraintViolation(error: unknown, constraint: string): boolean {
  if (!isPrismaUniqueViolation(error)) return false;
  const meta = (error as { meta?: unknown }).meta;
  if (typeof meta !== "object" || meta === null) return false;
  if (
    "target" in meta &&
    (meta.target === constraint ||
      (Array.isArray(meta.target) && meta.target.length === 1 && meta.target[0] === constraint))
  )
    return true;
  if (!("driverAdapterError" in meta)) return false;
  const adapter = meta.driverAdapterError;
  if (typeof adapter !== "object" || adapter === null || !("cause" in adapter)) return false;
  const cause = adapter.cause;
  if (typeof cause !== "object" || cause === null || !("constraint" in cause)) return false;
  const detail = cause.constraint;
  return (
    typeof detail === "object" &&
    detail !== null &&
    "index" in detail &&
    detail.index === constraint
  );
}
