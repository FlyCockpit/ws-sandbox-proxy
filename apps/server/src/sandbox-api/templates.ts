import { createTemplateInput } from "@wssp/api/sandbox/contracts";
import {
  appendRevisionReceipt,
  associateAvailabilityReceipt,
  registerTemplateReceipt,
  sdkRetireTemplate,
  sdkRetireTemplateRevision,
} from "@wssp/api/sandbox/sdk-mutations";
import { deleteTemplate } from "@wssp/api/sandbox/services/templates";
import { appendRevisionInput, associateAvailabilityInput } from "@wssp/api/sandbox/template-input";
import type { RouteHandlers } from "./reads.js";

export const templateMutationHandlers = {
  appendTemplateRevision: (owner, { params, body, idempotencyKey }) =>
    appendRevisionReceipt(owner, {
      ...appendRevisionInput.parse({ ...body, templateId: params.id }),
      idempotencyKey,
    }),
  associateTemplateAvailability: (owner, { params, body, idempotencyKey }) =>
    associateAvailabilityReceipt(owner, {
      ...associateAvailabilityInput.parse({ ...body, templateId: params.id }),
      idempotencyKey,
    }),
  registerTemplate: (owner, { body, idempotencyKey }) =>
    registerTemplateReceipt(owner, { ...createTemplateInput.parse(body), idempotencyKey }),
  deleteTemplate: (owner, { params }) => deleteTemplate(owner, { id: params.id }),
  retireTemplate: (owner, { params, idempotencyKey }) =>
    sdkRetireTemplate(owner, { id: params.id, idempotencyKey }),
  retireTemplateRevision: (owner, { params, idempotencyKey }) =>
    sdkRetireTemplateRevision(owner, {
      templateId: params.id,
      revisionId: params.revisionId,
      idempotencyKey,
    }),
} satisfies Pick<
  RouteHandlers,
  | "registerTemplate"
  | "appendTemplateRevision"
  | "associateTemplateAvailability"
  | "deleteTemplate"
  | "retireTemplate"
  | "retireTemplateRevision"
>;
