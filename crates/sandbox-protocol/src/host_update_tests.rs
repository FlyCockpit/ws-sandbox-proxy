use super::*;

#[test]
fn frozen_update_fixture_all_cases_roundtrip_or_refuse() {
    let f: serde_json::Value =
        serde_json::from_str(include_str!("../fixtures/control_host_update.json")).unwrap();
    assert_eq!(f["updateChannelVersion"], UPDATE_CHANNEL_VERSION);
    for (key, cases) in f.as_object().unwrap() {
        if key == "updateChannelVersion" || key == "_comment" {
            continue;
        }
        assert!(
            matches!(
                key.as_str(),
                "helloUpdate"
                    | "invalidHelloUpdate"
                    | "frozenHello"
                    | "invalidFrozenHello"
                    | "offer"
                    | "invalidOffer"
                    | "ack"
                    | "invalidAck"
                    | "helloUpdateOnly"
                    | "invalidHelloUpdateOnly"
                    | "offerIgnoredFields"
                    | "heartbeatPong"
                    | "invalidHeartbeatPong"
                    | "progress"
                    | "invalidProgress"
                    | "state"
                    | "invalidState"
                    | "heartbeat"
                    | "invalidHeartbeat"
            ),
            "unmapped frozen fixture group: {key}"
        );
        for v in cases.as_array().expect("fixture group must contain cases") {
            let valid = match key.as_str() {
                "helloUpdate" | "invalidHelloUpdate" => {
                    serde_json::from_value::<HelloUpdate>(v.clone())
                        .as_ref()
                        .is_ok_and(HelloUpdate::is_valid)
                }
                "frozenHello" | "invalidFrozenHello" => parse_frozen_hello(&v.to_string()).is_ok(),
                "offer"
                | "invalidOffer"
                | "ack"
                | "invalidAck"
                | "helloUpdateOnly"
                | "invalidHelloUpdateOnly"
                | "offerIgnoredFields"
                | "heartbeatPong"
                | "invalidHeartbeatPong" => {
                    let p = crate::parse_server_control(&v.to_string());
                    if key == "offerIgnoredFields" {
                        let encoded = crate::encode_server_control(p.as_ref().unwrap()).unwrap();
                        assert!(!encoded.contains("artifactUrl"));
                        assert!(!encoded.contains("evil.example"));
                    }
                    p.is_ok()
                }
                "progress" | "invalidProgress" | "state" | "invalidState" | "heartbeat"
                | "invalidHeartbeat" => parse_update_only_daemon_control(&v.to_string()).is_ok(),
                _ => panic!("unmapped frozen fixture group: {key}"),
            };
            assert_eq!(valid, !key.starts_with("invalid"), "{key}: {v}");
        }
    }
}
#[test]
fn semver_validation_and_precedence() {
    for bad in [
        "v1.0.0",
        "01.0.0",
        "1.0",
        "1.0.0-01",
        "1.0.0+",
        "1.0.0-a..b",
        "1.0.0/a",
    ] {
        assert!(!valid_update_version(bad), "{bad}");
    }
    let versions = [
        "1.0.0-alpha",
        "1.0.0-alpha.1",
        "1.0.0-alpha.beta",
        "1.0.0-beta",
        "1.0.0-beta.2",
        "1.0.0-beta.11",
        "1.0.0-rc.1",
        "1.0.0",
        "1.1.0",
        "2.0.0",
    ];
    for p in versions.windows(2) {
        assert_eq!(compare_update_versions(p[0], p[1]), Some(Ordering::Less));
    }
    assert_eq!(
        compare_update_versions("1.0.0+foo", "1.0.0+bar"),
        Some(Ordering::Equal)
    );
}
#[test]
fn frozen_hello_ignores_future_fields_but_validates_update() {
    let f: serde_json::Value =
        serde_json::from_str(include_str!("../fixtures/control_host_update.json")).unwrap();
    let mut v = f["frozenHello"][0].clone();
    v["daemon"]["extra"] = true.into();
    v["update"]["extra"] = true.into();
    assert!(parse_frozen_hello(&v.to_string()).is_ok());
    v["update"]["channel"] = 2.into();
    assert!(parse_frozen_hello(&v.to_string()).is_err());
}
#[test]
fn update_bounds_and_tolerant_nested_fields() {
    let f: serde_json::Value =
        serde_json::from_str(include_str!("../fixtures/control_host_update.json")).unwrap();
    for (k, v) in [
        ("updateId", serde_json::json!("AAAAAAAAAAAAAAAAAAAAAB")),
        ("rollbackAfterSecs", serde_json::json!(901)),
        ("version", serde_json::json!("1.0.0-01")),
    ] {
        let mut bad = f["offer"][0].clone();
        bad[k] = v;
        assert!(crate::parse_server_control(&bad.to_string()).is_err());
    }
    let mut bad = f["state"][0].clone();
    bad["update"]["extra"] = true.into();
    assert!(crate::parse_daemon_control(&bad.to_string()).is_ok());
    let mut bad = f["progress"][0].clone();
    bad["detail"] = "x".repeat(2001).into();
    assert!(crate::parse_daemon_control(&bad.to_string()).is_err());
}

#[test]
fn optional_update_fields_accept_null_and_unknown() {
    let f: serde_json::Value =
        serde_json::from_str(include_str!("../fixtures/control_host_update.json")).unwrap();
    for field in ["reason", "detail"] {
        let mut p = f["progress"][0].clone();
        p[field] = serde_json::Value::Null;
        assert!(crate::parse_daemon_control(&p.to_string()).is_ok());
    }
    let mut hello: serde_json::Value =
        serde_json::from_str(include_str!("../fixtures/control_hello_daemon.json")).unwrap();
    hello["update"] = serde_json::Value::Null;
    assert!(crate::parse_daemon_control(&hello.to_string()).is_ok());
    hello["update"] = f["helloUpdate"][0].clone();
    let parsed = crate::parse_daemon_control(&hello.to_string()).unwrap();
    let encoded = crate::WireCodes::CURRENT.encode(&parsed, None).unwrap();
    let encoded: serde_json::Value = serde_json::from_str(&encoded.text).unwrap();
    assert_eq!(encoded["update"], hello["update"]);
    hello["update"]["unrecognized"] = true.into();
    assert!(crate::parse_daemon_control(&hello.to_string()).is_ok());
}

#[test]
fn update_tolerance_preserves_duplicate_field_rejection_on_ordinary_relay() {
    let hello = include_str!("../fixtures/control_hello_daemon.json");
    let duplicate = hello.replacen('{', "{\"id\":\"duplicate\",", 1);
    assert!(crate::parse_daemon_control(&duplicate).is_err());
    let hello_ok = include_str!("../fixtures/control_hello_ok_server.json");
    let duplicate = hello_ok.replacen('{', "{\"id\":\"duplicate\",", 1);
    assert!(crate::parse_server_control(&duplicate).is_err());
}

#[test]
fn frozen_hello_and_heartbeat_bounds_count_utf16_units() {
    let f: serde_json::Value =
        serde_json::from_str(include_str!("../fixtures/control_host_update.json")).unwrap();
    for (count, valid) in [(64, true), (65, false)] {
        for key in ["hostId", "version"] {
            let mut hello = f["frozenHello"][0].clone();
            hello["daemon"][key] = "😀".repeat(count).into();
            assert_eq!(parse_frozen_hello(&hello.to_string()).is_ok(), valid);
        }
        let heartbeat = serde_json::json!({"type":"heartbeat", "id":"😀".repeat(count), "policyReconciler":{"future":true}});
        assert_eq!(
            parse_update_only_daemon_control(&heartbeat.to_string()).is_ok(),
            valid
        );
    }
    let future = r#"{"type":"heartbeat","id":"hb","policyReconciler":{"future":true}}"#;
    assert!(matches!(
        parse_update_only_daemon_control(future).unwrap(),
        DaemonControlMessage::Heartbeat {
            policy_reconciler: None,
            ..
        }
    ));
    // Full-session telemetry still uses its current schema.
    assert!(crate::parse_daemon_control(future).is_err());
}

#[test]
fn frozen_pong_and_disabled_reason_use_utf16_bounds() {
    let fixture: serde_json::Value =
        serde_json::from_str(include_str!("../fixtures/control_host_update.json")).unwrap();
    for (units, valid) in [(128, true), (129, false)] {
        let mut pong = fixture["heartbeatPong"][0].clone();
        pong["id"] = format!(
            "{}{}",
            "😀".repeat(units / 2),
            if units % 2 == 1 { "x" } else { "" }
        )
        .into();
        assert_eq!(
            crate::parse_server_control(&pong.to_string()).is_ok(),
            valid
        );
    }
    for (units, valid) in [(64, true), (65, false)] {
        let mut pong = fixture["heartbeatPong"][0].clone();
        pong["receivedAt"] = format!(
            "{}{}",
            "😀".repeat(units / 2),
            if units % 2 == 1 { "x" } else { "" }
        )
        .into();
        assert_eq!(
            crate::parse_server_control(&pong.to_string()).is_ok(),
            valid
        );
    }
    for (units, valid) in [(200, true), (201, false)] {
        let mut hello = fixture["frozenHello"][0].clone();
        hello["update"]["disabled"] = true.into();
        hello["update"]["disabledReason"] = format!(
            "{}{}",
            "😀".repeat(units / 2),
            if units % 2 == 1 { "x" } else { "" }
        )
        .into();
        assert_eq!(parse_frozen_hello(&hello.to_string()).is_ok(), valid);
        let state = serde_json::json!({"type":"host.update.state", "update":hello["update"]});
        assert_eq!(
            crate::parse_daemon_control(&state.to_string()).is_ok(),
            valid
        );
    }
}
