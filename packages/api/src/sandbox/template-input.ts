import { DISPLAY_NAME_MAX, refineDisplayText } from "@wssp/config/display-text";
import {
  defaultEnvSchema,
  revisionSizeOverridesSchema,
  templateIdentitySchema,
  templateListStatusSchema,
  templateTagMovesSchema,
  templateTagNameSchema,
} from "@wssp/sandbox-contracts";
import { z } from "zod";
import { cursorPageInput } from "../lib/pagination";
import { entityId } from "../lib/schemas";
import { guestIdentityInput } from "./guest-identity";
import { isIncusImageRef } from "./incus-image";

/**
 * Template procedure inputs. Pure (zod only): the server procedures and the
 * web registration form parse with these same schemas, so the browser can
 * never accept a draft the server would refuse on shape alone.
 */

export const TEMPLATE_LABEL_MAX = 160;
export const TEMPLATE_GUEST_VERSION_MAX = DISPLAY_NAME_MAX.guestVersion;

/**
 * Architectures the dashboard offers (Incus `uname -m` names). The server
 * accepts any short name and the node daemon verifies it against the image.
 */
export const TEMPLATE_ARCHITECTURES = ["x86_64", "aarch64"] as const;

/** Public refusal hints (`/v1` and MCP echo these constant messages). */
export const TEMPLATE_IMAGE_REF_MESSAGE = "imageRef must be an Incus alias or exact fingerprint.";
export const TEMPLATE_IMAGE_TARGET_MESSAGE =
  "Use an owned host alias or a pool member exact fingerprint.";
export const TEMPLATE_VERIFICATION_TARGET_MESSAGE = "Choose one image verification target.";

const templateDefinitionInput = z
  .object({
    hostId: entityId.optional(),
    poolId: entityId.optional(),
    memberId: entityId.optional(),
    ...revisionSizeOverridesSchema.shape,
    nestedVirt: z.boolean().optional(),
    envs: defaultEnvSchema.optional(),
    ...templateIdentitySchema.shape,
    imageRef: z
      .string()
      .min(2)
      .max(128)
      .refine(
        (value) => isIncusImageRef(value) || /^sha256:[a-f0-9]{64}$/.test(value),
        TEMPLATE_IMAGE_REF_MESSAGE,
      ),
    architecture: z.string().trim().min(1).max(32).default("x86_64"),
    guestVersion: z
      .string()
      .superRefine(refineDisplayText)
      .trim()
      .max(TEMPLATE_GUEST_VERSION_MAX)
      .optional(),
  })
  .merge(guestIdentityInput)
  .strict();
function validVerificationTarget(input: { hostId?: string; poolId?: string; memberId?: string }) {
  return input.hostId ? !input.poolId && !input.memberId : Boolean(input.poolId && input.memberId);
}
const imageValidationShape = z.object({ imageRef: z.string(), poolId: entityId.optional() });
function validTargetImage(input: { imageRef: string; poolId?: string }) {
  return input.poolId
    ? /^sha256:[a-f0-9]{64}$/.test(input.imageRef)
    : isIncusImageRef(input.imageRef);
}
const imageValidationOptions = {
  path: ["imageRef"],
  message: TEMPLATE_IMAGE_TARGET_MESSAGE,
  // Other draft errors must not suppress this independent field's verdict.
  when: (payload: { value: unknown }) => imageValidationShape.safeParse(payload.value).success,
};
export const createTemplateInput = templateDefinitionInput
  .refine(validVerificationTarget, TEMPLATE_VERIFICATION_TARGET_MESSAGE)
  .refine(validTargetImage, imageValidationOptions);
export type CreateTemplateInput = z.infer<typeof createTemplateInput>;

/**
 * Logical status: active means unarchived; exact per-host availability and
 * revision retirement are separate. `all` includes retained logical history.
 */
export const listTemplatesInput = cursorPageInput.extend({
  status: templateListStatusSchema.default("all"),
});
/** Callers that omit the filter see active and archived templates. */
export type ListTemplatesInput = z.output<typeof cursorPageInput> &
  Pick<z.input<typeof listTemplatesInput>, "status">;

export const templateIdInput = z.object({ id: entityId });
export type TemplateIdInput = z.infer<typeof templateIdInput>;
/** Session revision retire: where each tag on the revision goes (tagretire I2). */
export const retireRevisionInput = z
  .object({ id: entityId, tagMoves: templateTagMovesSchema.optional() })
  .strict();
export type RetireRevisionInput = z.infer<typeof retireRevisionInput>;

export const appendRevisionInput = templateDefinitionInput
  .omit({ slug: true, label: true })
  .extend({ templateId: entityId })
  .refine(validVerificationTarget, TEMPLATE_VERIFICATION_TARGET_MESSAGE)
  .refine(validTargetImage, imageValidationOptions);
export type AppendRevisionInput = z.infer<typeof appendRevisionInput>;
export const listRevisionsInput = cursorPageInput.extend({ templateId: entityId });
export const listAvailabilityInput = cursorPageInput.extend({
  templateId: entityId,
  revisionId: entityId,
});
export const associateAvailabilityInput = z
  .object({
    templateId: entityId,
    revisionId: entityId,
    hostId: entityId.optional(),
    poolId: entityId.optional(),
    memberId: entityId.optional(),
  })
  .strict()
  .refine(validVerificationTarget, TEMPLATE_VERIFICATION_TARGET_MESSAGE);
export const setTemplateTagInput = z
  .object({
    templateId: entityId,
    revisionId: entityId,
    tag: templateTagNameSchema,
  })
  .strict();
export const revisionChoicesInput = cursorPageInput.extend({
  hostIds: z.array(entityId).max(200),
  poolId: entityId.optional(),
  includePending: z.boolean().default(true),
});
