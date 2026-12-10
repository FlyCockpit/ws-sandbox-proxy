import { createTemplateInput } from "@wssp/api/sandbox/contracts";
import {
  appendRevisionReceipt,
  associateAvailabilityReceipt,
  deleteTemplateTagFromApi,
  registerTemplateReceipt,
  sdkRetireTemplate,
  sdkRetireTemplateRevision,
  setTemplateTagFromApi,
} from "@wssp/api/sandbox/sdk-mutations";
import { deleteTemplate } from "@wssp/api/sandbox/services/templates";
import { appendRevisionInput, associateAvailabilityInput } from "@wssp/api/sandbox/template-input";
import { requestInput } from "./errors.js";
import type { RouteHandlers } from "./reads.js";

export const templateMutationHandlers = {
  appendTemplateRevision: (owner, { params, body, idempotencyKey }) =>
    appendRevisionReceipt(owner, {
      ...requestInput(appendRevisionInput, { ...body, templateId: params.id }),
      idempotencyKey,
    }),
  associateTemplateAvailability: (owner, { params, body, idempotencyKey }) =>
    associateAvailabilityReceipt(owner, {
      ...requestInput(associateAvailabilityInput, { ...body, templateId: params.id }),
      idempotencyKey,
    }),
  registerTemplate: (owner, { body, idempotencyKey }) =>
    registerTemplateReceipt(owner, { ...requestInput(createTemplateInput, body), idempotencyKey }),
  deleteTemplate: (owner, { params }) => deleteTemplate(owner, { id: params.id }),
  retireTemplate: (owner, { params, idempotencyKey }) =>
    sdkRetireTemplate(owner, { id: params.id, idempotencyKey }),
  retireTemplateRevision: (owner, { params, body, idempotencyKey }) =>
    sdkRetireTemplateRevision(owner, {
      templateId: params.id,
      revisionId: params.revisionId,
      idempotencyKey,
      ...(body.tagMoves?.length ? { tagMoves: body.tagMoves } : {}),
    }),
  setTemplateTag: (owner, { params, body }) =>
    setTemplateTagFromApi(owner, {
      templateId: params.id,
      tag: params.tag,
      revisionId: body.revisionId,
    }),
  deleteTemplateTag: (owner, { params }) =>
    deleteTemplateTagFromApi(owner, { templateId: params.id, tag: params.tag }),
} satisfies Pick<
  RouteHandlers,
  | "registerTemplate"
  | "appendTemplateRevision"
  | "associateTemplateAvailability"
  | "deleteTemplate"
  | "retireTemplate"
  | "retireTemplateRevision"
  | "setTemplateTag"
  | "deleteTemplateTag"
>;
