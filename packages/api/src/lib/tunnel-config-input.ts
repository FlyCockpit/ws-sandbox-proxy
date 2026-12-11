import type { TunnelConfigRefusal } from "./admin-error-codes";

/** Validate the literal authority before URL can discard or reinterpret any syntax. */
function normalizeTunnelAuthority(authority: string): string | null {
  if (!/^[^\p{Cc}\s/@\\?#:%]+(?::[0-9]+)?$/u.test(authority)) return null;
  let url: URL;
  try {
    url = new URL("https://" + authority);
  } catch {
    return null;
  }
  const hostname = url.hostname.replace(/\.$/, "");
  if (
    url.origin.length > 256 ||
    !hostname.split(".").every((label) => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label))
  )
    return null;
  return url.origin;
}

type InputError = {
  field: "apiUrl" | "credential";
  reason: TunnelConfigRefusal;
};

/** Resolve a service token and its HTTPS origin before any credential check. */
export function parseTunnelServerInput(
  rawUrl = "",
  rawCredential = "",
): { apiUrl: string; credential: string | null } | InputError {
  const supplied = rawCredential.trim();
  const [token = "", host, extra] = supplied.split("@");
  if (token.startsWith("tnenr_"))
    return { field: "credential", reason: "credential_is_machine_login" };
  if (token.startsWith("tncli_"))
    return { field: "credential", reason: "credential_is_machine_token" };
  if (token.startsWith("tntun_"))
    return { field: "credential", reason: "credential_is_tunnel_token" };
  if (token.startsWith("tnacc_"))
    return { field: "credential", reason: "credential_is_access_token" };
  if (supplied && !/^tnsvc_[A-Za-z0-9_-]{16,120}$/.test(token))
    return { field: "credential", reason: "credential_invalid" };

  const url = rawUrl.trim();
  if (!url && !supplied) return { field: "credential", reason: "credential_required" };
  const authority = /^https:\/\/([^/]+)\/?$/i.exec(url)?.[1];
  const explicitOrigin = authority ? normalizeTunnelAuthority(authority) : null;
  if (url && !explicitOrigin) return { field: "apiUrl", reason: "url_invalid" };
  if (host === undefined)
    return explicitOrigin
      ? { apiUrl: explicitOrigin, credential: token || null }
      : { field: "apiUrl", reason: "url_invalid" };

  const inferredOrigin = extra === undefined ? normalizeTunnelAuthority(host) : null;
  if (!inferredOrigin) return { field: "credential", reason: "credential_host_invalid" };
  if (explicitOrigin && explicitOrigin !== inferredOrigin)
    return { field: "apiUrl", reason: "url_mismatch" };
  return { apiUrl: inferredOrigin, credential: token };
}
