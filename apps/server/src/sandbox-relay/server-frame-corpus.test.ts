import { readFileSync } from "node:fs";
import { expect, expectTypeOf, it } from "vitest";
import corpus from "../../../../crates/sandbox-protocol/fixtures/server_frame_corpus.json";
import {
  ALLOWED_HOST_DISPATCH_KINDS,
  type ChannelDataMetadata,
  encodeBinaryFrame,
  encodeChannelDataFrame,
  encodeServerControlMessage,
  encodeTerminalDataFrame,
  SANDBOX_RELAY_PROTOCOL_VERSION,
  type ServerControlMessage,
  type StreamBinaryMetadata,
  type TerminalDataMetadata,
} from "./protocol";

const binaryTags = ["channel.data", "stream.chunk", "stream.end", "terminal.data"] as const;
// session-manager.ts writes these update-channel messages before normal encoding is available.
const updateBypasses = [
  "heartbeat.pong",
  "hello.update_only",
  "host.update.ack",
  "host.update.offer",
];

it("keeps direct relay sends in the update-channel corpus", () => {
  const manager = readFileSync(new URL("./session-manager.ts", import.meta.url), "utf8");
  const sends = manager.split(/\.send\(\s*JSON\.stringify\(\s*/).slice(1);
  const tags = sends.map((body) =>
    body.startsWith("offer)") ? "host.update.offer" : /^\{\s*type:\s*"([^"]+)"/.exec(body)?.[1],
  );
  expect(tags.sort()).toEqual(updateBypasses);
});

it("requires a released-parser decision for every server control and binary tag", () => {
  expectTypeOf<keyof typeof corpus.decisions>().toEqualTypeOf<ServerControlMessage["type"]>();
  expectTypeOf<(typeof binaryTags)[number]>().toEqualTypeOf<
    (StreamBinaryMetadata | TerminalDataMetadata | ChannelDataMetadata)["type"]
  >();

  const control = corpus.samples.filter((sample) => sample.family === "json");
  const emitted = new Set(control.map((sample) => sample.tag));
  for (const [tag, decision] of Object.entries(corpus.decisions)) {
    expect(decision.kind, tag).toBe(tag === "sandbox.state" ? "not-sent" : "released-parse");
    expect(emitted.delete(tag), tag).toBe(decision.kind === "released-parse");
  }
  expect([...emitted]).toEqual([]);

  const binary = corpus.samples.filter((sample) => sample.family !== "json");
  expect([...new Set(binary.map((sample) => sample.tag))].sort()).toEqual(binaryTags);
  expect(new Set(corpus.samples.map((sample) => sample.name)).size).toBe(corpus.samples.length);
  expect(
    control.filter((sample) => sample.name.startsWith("bypass/")).map(({ tag }) => tag),
  ).toEqual(updateBypasses);
  expect(
    control.some((sample) => sample.tag === "heartbeat.pong" && !sample.name.startsWith("bypass/")),
    "the normal session also sends heartbeat.pong",
  ).toBe(true);
  const dispatchKinds = new Set(
    control
      .filter((sample) => sample.tag === "operation.dispatch")
      .map((sample) => JSON.parse(sample.text!).kind),
  );
  expect([...dispatchKinds].sort()).toEqual([...ALLOWED_HOST_DISPATCH_KINDS].sort());
});

// Run this file with --update to refresh the replay bytes, then review the fixture diff.
it("reproduces the corpus with the server encoders", async () => {
  const samples = corpus.samples.map((sample) => {
    if (sample.family === "json") {
      const frame: ServerControlMessage = JSON.parse(sample.text!);
      expect(frame.type, sample.name).toBe(sample.tag);
      const text = sample.name.startsWith("bypass/")
        ? JSON.stringify(frame)
        : encodeServerControlMessage(frame, SANDBOX_RELAY_PROTOCOL_VERSION);
      return { ...sample, text };
    }

    const bytes = Buffer.from(sample.hex!, "hex");
    const start = 4 + bytes.readUInt32BE(0);
    const metadata = JSON.parse(bytes.subarray(4, start).toString("utf8"));
    expect(metadata.type, sample.name).toBe(sample.tag);
    const body = bytes.subarray(start);
    let encoded: ArrayBuffer;
    switch (sample.family) {
      case "channel":
        expect(metadata.stream, sample.name).toBe("stdin");
        encoded = encodeChannelDataFrame(metadata, body);
        break;
      case "stream":
        expect(metadata.flags?.stdin === true || metadata.flags?.fileUpload === true).toBe(true);
        encoded = encodeBinaryFrame(metadata, body);
        break;
      case "terminal":
        encoded = encodeTerminalDataFrame(metadata, body);
        break;
      default:
        throw new Error(`Unknown binary family: ${sample.family}`);
    }
    return { ...sample, hex: Buffer.from(encoded).toString("hex") };
  });

  await expect(`${JSON.stringify({ ...corpus, samples }, null, 2)}\n`).toMatchFileSnapshot(
    "../../../../crates/sandbox-protocol/fixtures/server_frame_corpus.json",
  );
});
