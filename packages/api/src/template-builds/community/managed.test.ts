import type { Prisma } from "@wssp/db";
import { SDK_ERRORS } from "@wssp/sandbox-contracts";
import { describe, expect, it } from "vitest";
import { mockDeep } from "vitest-mock-extended";
import { communityManaged, refuseCommunityWrite } from "./managed";

describe("community write refusal (R4)", () => {
  it("uses catalog wording that covers capture, build and tag callers", () => {
    const error = communityManaged();
    expect(error).toMatchObject({
      code: "CONFLICT",
      data: { code: "template.community_managed" },
      message: SDK_ERRORS["template.community_managed"][1],
    });
    expect(error.message).toContain("capture, build or tag");
  });

  it("refuses community writes and permits private templates at the owner-scoped gate", async () => {
    const tx = mockDeep<Prisma.TransactionClient>();
    tx.sandboxTemplate.findFirst.mockResolvedValueOnce({
      communitySource: "ubuntu-26.04",
    } as never);
    await expect(refuseCommunityWrite(tx, "owner", "template")).rejects.toMatchObject({
      data: { code: "template.community_managed" },
    });
    tx.sandboxTemplate.findFirst.mockResolvedValueOnce({ communitySource: null } as never);
    await expect(refuseCommunityWrite(tx, "owner", "template")).resolves.toBeUndefined();
    expect(tx.sandboxTemplate.findFirst).toHaveBeenCalledWith({
      where: { id: "template", userId: "owner" },
      select: { communitySource: true },
    });
  });
});
