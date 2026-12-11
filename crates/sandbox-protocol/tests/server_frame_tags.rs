use sandbox_protocol::{ServerControlMessage, parse_server_control_for_version};
use serde_json::Value;
use std::collections::BTreeSet;

// One list generates BOTH the set and a no-wildcard match. A new Rust variant
// fails compilation even if nobody has generated a sample for it yet.
macro_rules! server_tags {
    ($($variant:pat => $tag:literal),+ $(,)?) => {
        fn tag(message: &ServerControlMessage) -> &'static str {
            match message { $($variant => $tag),+ }
        }
        const TAGS: &[&str] = &[$($tag),+];
    };
}

server_tags! {
    ServerControlMessage::HostUpdateOffer(_) => "host.update.offer",
    ServerControlMessage::HostUpdateAck { .. } => "host.update.ack",
    ServerControlMessage::HelloUpdateOnly { .. } => "hello.update_only",
    ServerControlMessage::HostPolicyLower(_) => "host.policy.lower",
    ServerControlMessage::TunnelApply(_) => "tunnel.apply",
    ServerControlMessage::TunnelClear(_) => "tunnel.clear",
    ServerControlMessage::TunnelPorts(_) => "tunnel.ports",
    ServerControlMessage::HostExecStart(_) => "host.exec.start",
    ServerControlMessage::HostExecPoll(_) => "host.exec.poll",
    ServerControlMessage::HostExecStdin(_) => "host.exec.stdin",
    ServerControlMessage::HostExecCancel(_) => "host.exec.cancel",
    ServerControlMessage::HostFileRequest(_) => "host.file.request",
    ServerControlMessage::HostTerminalPolicyRaise { .. } => "host.terminal-policy.raise",
    ServerControlMessage::AllocationAttestRequest { .. } => "allocation.attest.request",
    ServerControlMessage::PrivateConfigInstall(_) => "private.config.install",
    ServerControlMessage::JournalKeyInstall(_) => "journal.key.install",
    ServerControlMessage::FileChunkAck { .. } => "file.chunk.ack",
    ServerControlMessage::CommandOutputAck { .. } => "command.output.ack",
    ServerControlMessage::HelloOk { .. } => "hello.ok",
    ServerControlMessage::ReceiptConfirmed(_) => "receipt.confirmed",
    ServerControlMessage::ReceiptPrunedAck(_) => "receipt.pruned.ack",
    ServerControlMessage::ReceiptAck { .. } => "receipt.ack",
    ServerControlMessage::DispatchAuditPage { .. } => "dispatch.audit.page",
    ServerControlMessage::OperationAdoptResult { .. } => "operation.adopt.result",
    ServerControlMessage::InventoryAck { .. } => "inventory.ack",
    ServerControlMessage::SandboxExpiryStatusAck { .. } => "sandbox.expiry_status.ack",
    ServerControlMessage::HeartbeatPong { .. } => "heartbeat.pong",
    ServerControlMessage::OperationDispatch(_) => "operation.dispatch",
    ServerControlMessage::OperationCancel { .. } => "operation.cancel",
    ServerControlMessage::SandboxState { .. } => "sandbox.state",
    ServerControlMessage::ProtocolError { .. } => "protocol.error",
    ServerControlMessage::SandboxProbeRequest { .. } => "sandbox.probe.request",
    ServerControlMessage::AvailabilityRequest { .. } => "availability.request",
    ServerControlMessage::ImageVerifyRequest { .. } => "image.verify.request",
    ServerControlMessage::TerminalOpen { .. } => "terminal.open",
    ServerControlMessage::TerminalResize { .. } => "terminal.resize",
    ServerControlMessage::TerminalResume { .. } => "terminal.resume",
    ServerControlMessage::TerminalClose { .. } => "terminal.close",
    ServerControlMessage::TerminalAck { .. } => "terminal.ack",
    ServerControlMessage::ChannelOpen { .. } => "channel.open",
    ServerControlMessage::ChannelAck { .. } => "channel.ack",
    ServerControlMessage::ChannelEof { .. } => "channel.eof",
    ServerControlMessage::ChannelResize { .. } => "channel.resize",
    ServerControlMessage::ChannelSignal { .. } => "channel.signal",
    ServerControlMessage::ChannelClose { .. } => "channel.close",
    ServerControlMessage::ImageFetchGrant(_) => "image.fetch.grant",
    ServerControlMessage::ImageFetchRefused(_) => "image.fetch.refused",
    ServerControlMessage::ImageServeRequest(_) => "image.serve.request",
    ServerControlMessage::ImagePublishRequest(_) => "image.publish.request",
    ServerControlMessage::ImageLinksGrant(_) => "image.links.grant",
    ServerControlMessage::ImageUploadGrant(_) => "image.upload.grant",
    ServerControlMessage::ImageJobResumeResult(_) => "image.job.resume.result",
    ServerControlMessage::ImageJobCancel(_) => "image.job.cancel",
    ServerControlMessage::ImageRelease(_) => "image.release",
    ServerControlMessage::ImageCacheCensusAck(_) => "image.cache.census.ack",
    ServerControlMessage::ReportAck(_) => "report.ack",
    ServerControlMessage::DiskOffloadRequest(_) => "disk.offload.request",
    ServerControlMessage::DiskOffloadStored(_) => "disk.offload.stored",
    ServerControlMessage::DiskOffloadCancel(_) => "disk.offload.cancel",
    ServerControlMessage::DiskUploadGrant(_) => "disk.upload.grant",
    ServerControlMessage::DiskUploadResumed(_) => "disk.upload.resumed",
    ServerControlMessage::DiskEvictSuggest(_) => "disk.evict.suggest",
    ServerControlMessage::DiskEvictGrant(_) => "disk.evict.grant",
    ServerControlMessage::DiskEvictRefused(_) => "disk.evict.refused",
    ServerControlMessage::DiskDiscard(_) => "disk.discard",
    ServerControlMessage::CredentialReturnKey(_) => "credential.return.key",
    ServerControlMessage::CredentialSpecChunk(_) => "credential.spec.chunk",
    ServerControlMessage::CredentialSpecRefused(_) => "credential.spec.refused",
    ServerControlMessage::CredentialBundleBegin(_) => "credential.bundle.begin",
    ServerControlMessage::CredentialBundleChunk(_) => "credential.bundle.chunk",
    ServerControlMessage::CredentialBundleRefused(_) => "credential.bundle.refused",
    ServerControlMessage::CredentialQuarantineDiscard(_) => "credential.quarantine.discard",
    ServerControlMessage::CredentialCaptureAck(_) => "credential.capture.ack",
    ServerControlMessage::CredentialRevoke(_) => "credential.revoke",
    ServerControlMessage::CredentialCensusAck(_) => "credential.census.ack",
    ServerControlMessage::EgressBlocklist(_) => "egress.blocklist",
    ServerControlMessage::HostQuiesceAck(_) => "host.quiesce.ack",
}

#[test]
fn rust_variants_equal_the_closed_server_decisions() {
    let corpus: Value = serde_json::from_str(include_str!("../fixtures/server_frame_corpus.json"))
        .expect("decode corpus");
    assert_eq!(corpus["version"], 1, "regenerate corpus first");
    let decisions = corpus["decisions"].as_object().expect("decisions object");
    let rust: BTreeSet<_> = TAGS.iter().copied().collect();
    let typescript: BTreeSet<_> = decisions.keys().map(String::as_str).collect();
    assert_eq!(TAGS.len(), rust.len(), "duplicate Rust tag");
    assert_eq!(rust, typescript);
    let samples = corpus["samples"].as_array().expect("samples array");
    for (name, decision) in decisions {
        if decision["kind"] == "released-parse" {
            assert!(
                samples.iter().any(|sample| {
                    sample["family"] == "json" && sample["tag"].as_str() == Some(name.as_str())
                }),
                "no accepting sample for {name}"
            );
        }
    }
    for sample in samples.iter().filter(|sample| sample["family"] == "json") {
        let message =
            parse_server_control_for_version(sample["text"].as_str().expect("text"), "1.0")
                .unwrap_or_else(|error| panic!("{}: {error}", sample["name"]));
        assert_eq!(Some(tag(&message)), sample["tag"].as_str());
    }
}
