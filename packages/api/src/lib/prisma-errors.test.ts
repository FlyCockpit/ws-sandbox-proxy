import { expect, it } from "vitest";
import { isUniqueConstraintViolation } from "./prisma-errors";

const slug = "sandbox_logical_template_active_slug";
it.each([
  { target: slug },
  { target: [slug] },
  { driverAdapterError: { cause: { constraint: { index: slug } } } },
])("recognizes the slug index in Prisma/pg-adapter metadata %j", (meta) => {
  expect(isUniqueConstraintViolation({ code: "P2002", meta }, slug)).toBe(true);
});
it.each([
  null,
  { code: "P2002" },
  { code: "P2003", meta: { target: slug } },
  { code: "P2002", meta: { target: ["userId", "slug"] } },
  { code: "P2002", meta: { target: "sandbox_template_tag_templateId_tag_key" } },
  {
    code: "P2002",
    meta: {
      driverAdapterError: {
        cause: { constraint: { index: "sandbox_template_revision_templateId_revision_key" } },
      },
    },
  },
])("does not infer a slug collision from unrelated or missing metadata %j", (error) => {
  expect(isUniqueConstraintViolation(error, slug)).toBe(false);
});
