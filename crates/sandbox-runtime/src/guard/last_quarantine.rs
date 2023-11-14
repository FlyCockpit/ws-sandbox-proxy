//! The last (or current) quarantine record the guard publishes in
//! [`GuardStatus`](crate::guard::probe::GuardStatus). One machine-readable
//! snapshot for `wssp host guard status` and the host card — the per-event
//! detail (bridge shapes, tap attachment, excluded-bridge reasons) stays in
//! the node's journald `wssp-guard` log, where the correlation queries run.

/// Milliseconds in, or the final duration of, the most recent quarantine.
pub type QuarantinedMs = u64;

/// Last (or current) quarantine. Absent from the status while this guard
/// process has never quarantined. Field-accurate across versions: older
/// daemons that refuse unknown fields simply never see it.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LastQuarantine {
    /// Machine reason code of the most recent quarantine
    /// (`unsupported_packet_path:<what>`, `foreign_rules_in_guard_table:<p>`,
    /// `classification_failed`, ...).
    pub reason: String,
    /// Milliseconds since the quarantine began (kept for a recovered
    /// quarantine too, as the wall-distance to the last event).
    pub ago_ms: u64,
    /// True once a healthy pass restored forwarding; false while the
    /// quarantine still holds (forwarding is cut right now).
    pub recovered: bool,
    /// How long the cut lasted (has lasted, while unrecovered): from the
    /// quarantine entry to the healthy pass that lifted it.
    pub quarantined_ms: Option<QuarantinedMs>,
}
