//! Copied with its fixture into the released crate by the released-daemon harness.
//! Keep imports limited to APIs exported by v1.5.0 and std/serde/serde_json.
use sandbox_protocol::{
    parse_binary_frame, parse_channel_frame, parse_server_control,
    parse_server_control_for_version, parse_terminal_frame,
};
use serde::Deserialize;
use serde_json::Value;

#[derive(Deserialize)]
struct Corpus {
    version: u32,
    samples: Vec<Sample>,
}

#[derive(Deserialize)]
struct Sample {
    name: String,
    tag: String,
    family: String,
    text: Option<String>,
    hex: Option<String>,
}

fn decode_hex(hex: &str) -> Result<Vec<u8>, String> {
    if !hex.len().is_multiple_of(2) {
        return Err("odd hex length".into());
    }
    hex.as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| {
            let digits = std::str::from_utf8(pair.as_slice()).map_err(|error| error.to_string())?;
            u8::from_str_radix(digits, 16).map_err(|error| error.to_string())
        })
        .collect()
}

fn check_json(sample: &Sample) -> Result<(), String> {
    let text = sample.text.as_deref().ok_or("missing text")?;
    let input: Value = serde_json::from_str(text).map_err(|error| error.to_string())?;
    // The versioned API is the compatibility contract. KeyControl also uses
    // the unversioned entry point.
    for (entry, result) in [
        ("versioned", parse_server_control_for_version(text, "1.0")),
        ("daemon entry", parse_server_control(text)),
    ] {
        let message = result.map_err(|error| format!("{entry}: {error}"))?;
        let value = serde_json::to_value(message).map_err(|error| error.to_string())?;
        if value["type"].as_str() != Some(sample.tag.as_str()) {
            return Err(format!("{entry}: parsed tag {:?}", value["type"]));
        }
        compare_json(&sample.tag, &[], &input, &value)
            .map_err(|error| format!("{entry}: {error}"))?;
    }
    Ok(())
}

// These serde defaults use skip_serializing_if, so absence and false are the
// same parsed meaning. No blanket false/zero/empty normalization is safe: that
// would hide an unknown field silently discarded by a tolerant released parser.
fn skipped_false(tag: &str, path: &[&str], value: &Value) -> bool {
    value == &Value::Bool(false)
        && matches!(
            (tag, path),
            (
                "hello.ok",
                [
                    "capabilities",
                    "quiesce" | "terminalResume" | "expiryObservationStatus"
                ]
            ) | (
                "operation.dispatch",
                ["build", "bootstrap"] | ["lease", "shortenOnly"]
            ) | ("receipt.confirmed", ["retireCommand"])
                | ("egress.blocklist", ["invalid"])
        )
}

fn compare_json(tag: &str, path: &[&str], input: &Value, parsed: &Value) -> Result<(), String> {
    match (input, parsed) {
        (Value::Object(before), Value::Object(after)) => {
            for (key, value) in before {
                let mut child = path.to_vec();
                child.push(key);
                if let Some(actual) = after.get(key) {
                    compare_json(tag, &child, value, actual)?;
                } else if !skipped_false(tag, &child, value)
                    // The dispatch schema permits an explicit nullable key id;
                    // Rust's Option::is_none omits that one spelling.
                    && !(tag == "operation.dispatch" && child == ["digestKeyId"] && value.is_null())
                {
                    return Err(format!("silently dropped field {child:?}"));
                }
            }
            // Serde may materialize defaults for fields absent from the wire.
            Ok(())
        }
        (Value::Array(before), Value::Array(after)) if before.len() == after.len() => {
            let mut item = path.to_vec();
            item.push("[]");
            for (value, actual) in before.iter().zip(after) {
                compare_json(tag, &item, value, actual)?;
            }
            Ok(())
        }
        _ if input == parsed => Ok(()),
        _ => Err(format!(
            "altered field {path:?}: input {input}, parsed {parsed}"
        )),
    }
}

#[test]
fn producer_comparison_only_omits_exact_serde_defaults() {
    use serde_json::json;
    assert!(
        compare_json(
            "hello.ok",
            &[],
            &json!({"capabilities": {"quiesce": false}}),
            &json!({"capabilities": {}}),
        )
        .is_ok()
    );
    for (tag, frame) in [
        ("hello.ok", json!({"capabilities.quiesce": false})),
        ("heartbeat.pong", json!({"futureField": true})),
        (
            "host.update.offer",
            json!({"artifactUrl": "https://example.test/update"}),
        ),
    ] {
        assert!(compare_json(tag, &[], &frame, &json!({})).is_err());
    }
}

fn check_binary(sample: &Sample) -> Result<(), String> {
    let bytes = decode_hex(sample.hex.as_deref().ok_or("missing hex")?)?;
    // Match v1.5.0 sandbox_relay/connect.rs: terminal, then channel, then
    // stream. An earlier parser claiming another family's accepted frame is
    // a demux failure even if the declared parser could also parse its bytes.
    let terminal = parse_terminal_frame(&bytes);
    if sample.family != "terminal" && terminal.is_some() {
        return Err("terminal parser claimed a later-family frame".into());
    }
    let channel = if terminal.is_none() {
        parse_channel_frame(&bytes)
    } else {
        None
    };
    if sample.family == "stream" && channel.is_some() {
        return Err("channel parser claimed a stream frame".into());
    }
    let parsed = match sample.family.as_str() {
        "stream" => parse_binary_frame(&bytes)
            .map_err(|error| error.to_string())
            .map(|(metadata, body)| (serde_json::to_value(metadata), body)),
        "terminal" => terminal
            .ok_or_else(|| "terminal parser did not recognize frame".to_string())
            .and_then(|result| result.map_err(|error| error.to_string()))
            .map(|(metadata, body)| (serde_json::to_value(metadata), body)),
        "channel" => channel
            .ok_or_else(|| "channel parser did not recognize frame".to_string())
            .and_then(|result| result.map_err(|error| error.to_string()))
            .map(|(metadata, body)| (serde_json::to_value(metadata), body)),
        family => return Err(format!("unknown family {family}")),
    };
    let (metadata, body) = parsed?;
    let metadata = metadata.map_err(|error| error.to_string())?;
    let prefix: [u8; 4] = bytes
        .get(..4)
        .ok_or("missing length")?
        .try_into()
        .map_err(|error: std::array::TryFromSliceError| error.to_string())?;
    let end = 4_usize
        .checked_add(u32::from_be_bytes(prefix) as usize)
        .ok_or("length overflow")?;
    let expected: Value = serde_json::from_slice(bytes.get(4..end).ok_or("bad length")?)
        .map_err(|error| error.to_string())?;
    if metadata != expected || metadata["type"].as_str() != Some(sample.tag.as_str()) {
        return Err("metadata or metadata type changed".into());
    }
    if body.as_slice() != bytes.get(end..).ok_or("missing body")? {
        return Err("body bytes changed".into());
    }
    Ok(())
}

#[test]
fn released_parser_accepts_the_server_frame_corpus() {
    let corpus: Corpus = serde_json::from_str(include_str!("../fixtures/server_frame_corpus.json"))
        .expect("decode server frame corpus");
    assert_eq!(corpus.version, 1, "unsupported corpus version");
    assert!(!corpus.samples.is_empty(), "empty corpus");
    let mut failures = Vec::new();
    for sample in &corpus.samples {
        let result = if sample.family == "json" {
            check_json(sample)
        } else {
            check_binary(sample)
        };
        if let Err(error) = result {
            let failure = format!("{} [{}]: {error}", sample.name, sample.tag);
            eprintln!("{failure}");
            failures.push(failure);
        }
    }
    assert!(
        failures.is_empty(),
        "corpus failures:\n{}",
        failures.join("\n")
    );
}
