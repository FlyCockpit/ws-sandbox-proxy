/** Durable cursors for bounded image-store maintenance scans. */
import prisma from "@wssp/db";

export async function readCursor(key: string): Promise<string | undefined> {
  const row = await prisma.appSetting.findUnique({ where: { key }, select: { value: true } });
  return row?.value ? row.value : undefined;
}
export async function writeCursor(key: string, value: string | undefined): Promise<void> {
  await prisma.appSetting.upsert({
    where: { key },
    create: { key, value: value ?? "" },
    update: { value: value ?? "" },
  });
}
