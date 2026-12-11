import { describe, expect, it } from "vitest";
import { parseTunnelServerInput } from "./tunnel-config-input";

const credential = "tnsvc_" + "x".repeat(43);
const apiUrl = "https://tunnel.example.com";

describe("tunnel server input", () => {
  it("accepts a bare credential and normalizes the separately entered URL", () => {
    expect(
      parseTunnelServerInput(" https://Tunnel.Example.com/ ", " " + credential + "\n"),
    ).toEqual({
      apiUrl,
      credential,
    });
    expect(parseTunnelServerInput(apiUrl)).toEqual({ apiUrl, credential: null });
    expect(parseTunnelServerInput()).toEqual({
      field: "credential",
      reason: "credential_required",
    });
    expect(parseTunnelServerInput("", credential)).toEqual({
      field: "apiUrl",
      reason: "url_invalid",
    });
    expect(parseTunnelServerInput(apiUrl, "tnsvc_short")).toEqual({
      field: "credential",
      reason: "credential_invalid",
    });
  });

  it("resolves a pasted connection string and checks the separate URL when supplied", () => {
    const connection = " " + credential + "@Tunnel.Example.com:8443 ";
    expect(parseTunnelServerInput(undefined, connection)).toEqual({
      apiUrl: apiUrl + ":8443",
      credential,
    });
    expect(parseTunnelServerInput(apiUrl + "/", credential + "@Tunnel.Example.com:443")).toEqual({
      apiUrl,
      credential,
    });
    expect(parseTunnelServerInput(apiUrl, credential + "@tunnel.example.com:8443")).toEqual({
      field: "apiUrl",
      reason: "url_mismatch",
    });
    expect(parseTunnelServerInput("", credential + "@192.0.2.5")).toEqual({
      apiUrl: "https://192.0.2.5",
      credential,
    });
  });

  it.each([
    ["tnenr_", "credential_is_machine_login"],
    ["tncli_", "credential_is_machine_token"],
    ["tntun_", "credential_is_tunnel_token"],
    ["tnacc_", "credential_is_access_token"],
  ])("identifies the wrong Tunnel credential kind (%s)", (prefix, reason) => {
    const wrongKind = prefix + "x".repeat(43);
    for (const input of [wrongKind, wrongKind + "@tunnel.example.com"])
      expect(parseTunnelServerInput("", input)).toEqual({ field: "credential", reason });
  });

  it.each([
    "",
    "https://tunnel.example.com",
    "tunnel.example.com/",
    "tunnel.example.com/folder/..",
    "tunnel.example.com?",
    "tunnel.example.com#",
    "tunnel.example.com@other.example.com",
    "tunnel.\texample.com",
    "tunnel.example.com\u0000",
    "tunnel..example.com",
    "tunnel.example.com:70000",
    "[::1]",
    "my_tunnel.example.com",
  ])("refuses a connection-string suffix outside the authority grammar (%j)", (host) => {
    expect(parseTunnelServerInput("", credential + "@" + host)).toEqual({
      field: "credential",
      reason: "credential_host_invalid",
    });
  });

  it.each([
    "http://tunnel.example.com",
    "https://tunnel.example.com/api",
    "https://tunnel.example.com/folder/..",
    "https://user:pw@tunnel.example.com",
    "https://tunnel.example.com?x=1",
    "https://tunnel.example.com?",
    "https://tunnel.example.com#a",
    "https://tunnel.example.com#",
    "tunnel.example.com",
    "https://my_tunnel.example.com",
    "https://-tunnel.example.com",
    "https://tunnel..example.com",
  ])("refuses a separate URL outside the relay's HTTPS origin contract (%j)", (url) => {
    expect(parseTunnelServerInput(url, credential)).toEqual({
      field: "apiUrl",
      reason: "url_invalid",
    });
  });
});
