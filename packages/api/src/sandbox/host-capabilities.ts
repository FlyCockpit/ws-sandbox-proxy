import { HOST_CAPABILITIES, type HostCapability } from "@wssp/sandbox-contracts";

/** Known requirements of a stored revision. The database accepts these keys. */
export function knownHostCapabilities(required: readonly string[]): HostCapability[] {
  return required.filter((capability): capability is HostCapability =>
    (HOST_CAPABILITIES as readonly string[]).includes(capability),
  );
}

/** Captured and built images require a fresh guest hostname and SSH host keys. */
export function publishedImageCapabilities(): HostCapability[] {
  return ["image.bootIdentity"];
}
