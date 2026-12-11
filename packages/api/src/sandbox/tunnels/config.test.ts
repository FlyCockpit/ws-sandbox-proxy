import { describe, expect, it, vi } from "vitest";

vi.mock("@wssp/db", () => ({ default: {} }));

import { dataRootKey, deriveSubkey } from "../../crypto/data-key";
import {
  openCredential,
  sealCredential,
  TUNNEL_CREDENTIAL_PURPOSE,
  TunnelCredentialUnavailable,
} from "./config";

const key = deriveSubkey(dataRootKey("a".repeat(64)), TUNNEL_CREDENTIAL_PURPOSE);
const other = deriveSubkey(dataRootKey("b".repeat(64)), TUNNEL_CREDENTIAL_PURPOSE);
const credential = `tnsvc_${"x".repeat(43)}`;

describe("tunnel server config", () => {
  it("seals the credential bound to its URL and key", () => {
    const sealed = sealCredential(credential, "https://tunnel.example.com", key);
    expect(sealed.ciphertext.toString("utf8")).not.toContain("tnsvc_");
    expect(openCredential(sealed, "https://tunnel.example.com", [key])).toBe(credential);
    // Moved to another URL, or opened with another key: refused, never a crash.
    expect(() => openCredential(sealed, "https://evil.example.com", [key])).toThrow(
      TunnelCredentialUnavailable,
    );
    expect(() =>
      openCredential({ ...sealed, keyId: other.rootKeyId }, "https://tunnel.example.com", [other]),
    ).toThrow(TunnelCredentialUnavailable);
  });
});
