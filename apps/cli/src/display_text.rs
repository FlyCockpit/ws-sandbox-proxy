//! The shared name rule for user-chosen names, labels and titles: no line
//! breaks, control characters, invisible joiners or text-direction overrides.
//! The forbidden code points come from the same file the server, dashboard,
//! SDK and database CHECKs use (`packages/config/src/display-text-ranges.json`),
//! so the CLI can refuse a name before sending it with the server's message.

use std::sync::LazyLock;

/// Inclusive `[first, last]` forbidden code point ranges.
static FORBIDDEN: LazyLock<Vec<(u32, u32)>> = LazyLock::new(|| {
    #[derive(serde::Deserialize)]
    struct Ranges {
        forbidden: Vec<(u32, u32)>,
    }
    serde_json::from_str::<Ranges>(include_str!(
        "../../../packages/config/src/display-text-ranges.json"
    ))
    .map(|ranges| ranges.forbidden)
    .expect("display-text-ranges.json is compiled in and parsed by a unit test")
});

/// The first forbidden character in `value` as `U+XXXX`, or `None` when
/// `value` is display text.
pub fn display_text_problem(value: &str) -> Option<String> {
    value
        .chars()
        .map(u32::from)
        .find(|&n| {
            FORBIDDEN
                .iter()
                .any(|&(first, last)| first <= n && n <= last)
        })
        .map(|n| format!("U+{n:04X}"))
}

/// The server's validation message for a refused character.
pub fn display_text_message(code_point: &str) -> String {
    format!(
        "Line breaks, control characters and text-direction controls are not allowed (found {code_point})."
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refuses_the_shared_set_and_allows_joiners_marks_and_scripts() {
        for (value, code_point) in [
            ("a\nb", "U+000A"),
            ("a\rb", "U+000D"),
            ("a\u{7f}b", "U+007F"),
            ("a\u{85}b", "U+0085"),
            ("a\u{200b}b", "U+200B"),
            ("a\u{2028}b", "U+2028"),
            ("a\u{202e}b", "U+202E"),
            ("a\u{2060}b", "U+2060"),
            ("a\u{2066}b", "U+2066"),
            ("a\u{feff}b", "U+FEFF"),
        ] {
            assert_eq!(
                display_text_problem(value).as_deref(),
                Some(code_point),
                "{value:?}"
            );
        }
        for value in [
            "Team\u{200d}mate\u{200c}",
            "\u{5e9}\u{5dc}\u{5d5}\u{5dd}\u{200f}",
            "\u{645}\u{61c}",
            "a\u{200e}b",
            "\u{1f469}\u{200d}\u{1f4bb}",
            "plain name",
        ] {
            assert_eq!(display_text_problem(value), None, "{value:?}");
        }
    }

    #[test]
    fn message_matches_the_server() {
        assert_eq!(
            display_text_message("U+202E"),
            "Line breaks, control characters and text-direction controls are not allowed (found U+202E)."
        );
    }
}
