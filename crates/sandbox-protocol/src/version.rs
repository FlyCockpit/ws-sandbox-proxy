//! The single relay protocol accepted by both peers.
pub const SANDBOX_RELAY_PROTOCOL_VERSION: &str = "1.0";
pub const SANDBOX_RELAY_SUBPROTOCOL: &str = "ws-sandbox-proxy.relay.v1";
/// Relay protocol 1.0 with a tolerant hello: a server that selects this token
/// (1.6 and later) ignores capability keys it does not know, so the daemon may
/// advertise every capability it has. A server that selects
/// [`SANDBOX_RELAY_SUBPROTOCOL`] instead (released 1.5.x) refuses unknown keys:
/// the daemon then advertises only
/// [`crate::STRICT_SERVER_CAPABILITY_KEYS`]. The daemon offers both, this one
/// first; a server never selects it unless the plain token is offered too.
pub const SANDBOX_RELAY_HELLO2_SUBPROTOCOL: &str = "ws-sandbox-proxy.relay.v1.hello2";
/// The daemon's `Sec-WebSocket-Protocol` offer: hello2 first, then the plain
/// token every released server selects.
pub const SANDBOX_RELAY_OFFER: &str = "ws-sandbox-proxy.relay.v1.hello2, ws-sandbox-proxy.relay.v1";

pub fn known_protocol_version(version: &str) -> bool {
    version == SANDBOX_RELAY_PROTOCOL_VERSION
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_offer_lists_hello2_then_the_plain_token() {
        assert_eq!(
            SANDBOX_RELAY_OFFER,
            format!("{SANDBOX_RELAY_HELLO2_SUBPROTOCOL}, {SANDBOX_RELAY_SUBPROTOCOL}")
        );
    }

    #[test]
    fn only_the_current_version_is_accepted() {
        assert!(known_protocol_version("1.0"));
        for version in ["0.9", "0.8", "1.1", "2.0", "", "1", "1.0.0", " 1.0"] {
            assert!(!known_protocol_version(version), "{version}");
        }
    }
}
