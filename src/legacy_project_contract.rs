//! V2-compatible plain text for an already authorized, filtered UTF-8 snapshot.
//!
//! This module has no filesystem, editor, process, MCP, or network access.
//! The caller must enforce project membership, access policy, and content filtering
//! before supplying the snapshot. A display label is never used to open a file.

use std::fmt::Write as _;

/// Upper bounds independent of untrusted V2 numeric arguments.
pub const MAX_SNAPSHOT_BYTES: usize = 64 * 1024;
pub const MAX_RESPONSE_BYTES: usize = 128 * 1024;
const MAX_LABEL_BYTES: usize = 512;
const LINE_CUT: &str = " ...[line cut]";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReadTextOptions {
    pub start_line: i64,
    pub end_line: i64,
    pub max_chars: i64,
    pub line_numbers: bool,
}

impl Default for ReadTextOptions {
    fn default() -> Self {
        Self {
            start_line: 1,
            end_line: 0,
            max_chars: 50_000,
            line_numbers: true,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReadTextError {
    InvalidDisplayLabel,
    SnapshotTooLarge,
    NegativeCharacterBudget,
    OutputTooLarge,
}

impl std::fmt::Display for ReadTextError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let message = match self {
            Self::InvalidDisplayLabel => "expected a project-relative display label",
            Self::SnapshotTooLarge => "snapshot exceeds the compatibility reader's byte limit",
            Self::NegativeCharacterBudget => "max_chars must be nonnegative",
            Self::OutputTooLarge => {
                "response exceeds the byte limit; request a smaller range or max_chars"
            }
        };
        f.write_str(message)
    }
}

impl std::error::Error for ReadTextError {}

// This is output hygiene, not a substitute for the upstream path/access check.
fn valid_display_label(label: &str) -> bool {
    !label.is_empty()
        && label.len() <= MAX_LABEL_BYTES
        && !label.chars().any(|c| {
            c.is_control()
                || matches!(
                    c,
                    ':' | '[' | ']' | '|' | '\u{061c}' | '\u{200e}' | '\u{200f}'
                        | '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}'
                )
        })
        && label.split(['/', '\\']).all(|part| {
            !part.is_empty() && part != "." && part != ".." && !part.ends_with(['.', ' '])
        })
}

// Unlike str::lines() / Python splitlines(), V2 normalizes only CRLF and LF.
// In particular, preserve a lone trailing CR and all Unicode line separators.
fn normalized_lines(text: &str) -> impl Iterator<Item = &str> {
    text.split_inclusive('\n')
        .map(|piece| match piece.strip_suffix('\n') {
            Some(line) => line.strip_suffix('\r').unwrap_or(line),
            None => piece,
        })
}

// Return a UTF-8 prefix, its number of Unicode scalar values, and whether a
// suffix was omitted. Never allocate a full temporary copy of a long line.
fn clip(line: &str, budget: usize) -> (&str, usize, bool) {
    if line.len() <= budget {
        return (line, line.chars().count(), false);
    }
    let mut count = 0;
    for (byte, _) in line.char_indices() {
        if count == budget {
            return (&line[..byte], count, true);
        }
        count += 1;
    }
    (line, count, false)
}

fn checked_reply(value: String, limit: usize) -> Result<String, ReadTextError> {
    if value.len() > limit {
        Err(ReadTextError::OutputTooLarge)
    } else {
        Ok(value)
    }
}

/// Render a V2 read_text_file response while enforcing both byte limits.
///
/// display_label is a safe, relative *output* label, not a path to resolve.
/// output_byte_limit is the caller's plain-text limit before JSON encoding;
/// the hard MAX_RESPONSE_BYTES ceiling always applies. On overflow nothing
/// is returned. Invalid UTF-8 is not accepted; do not lossily decode upstream.
/// A zero max_chars reproduces V2; negatives (Python's backward slicing) are
/// rejected. No hidden byte truncation, partial lines, or editor hints are added.
pub fn read_text_file(
    display_label: &str,
    snapshot: &str,
    options: ReadTextOptions,
    output_byte_limit: usize,
) -> Result<String, ReadTextError> {
    if !valid_display_label(display_label) {
        return Err(ReadTextError::InvalidDisplayLabel);
    }
    if snapshot.len() > MAX_SNAPSHOT_BYTES {
        return Err(ReadTextError::SnapshotTooLarge);
    }
    if options.max_chars < 0 {
        return Err(ReadTextError::NegativeCharacterBudget);
    }
    let limit = output_byte_limit.min(MAX_RESPONSE_BYTES);
    let text = snapshot.strip_prefix('\u{feff}').unwrap_or(snapshot);
    let total = normalized_lines(text).count();
    if total == 0 {
        return checked_reply(format!("[{display_label} | empty file]"), limit);
    }

    let start = options.start_line.max(1);
    if start > total as i64 {
        return checked_reply(
            format!("[{display_label} | {total} lines; start_line={start} is past the end]"),
            limit,
        );
    }
    let end = if options.end_line <= 0 {
        total
    } else {
        options.end_line.min(total as i64) as usize
    };
    let start = start as usize;
    if end < start {
        return checked_reply(
            format!(
                "[{display_label} | {total} lines; end_line={} is before start_line={start}]",
                options.end_line
            ),
            limit,
        );
    }

    let cap = usize::try_from(options.max_chars).unwrap_or(usize::MAX);
    let mut last = start - 1;
    let mut size = 0;
    let mut body = String::new();

    for (idx, line) in normalized_lines(text).enumerate().take(end).skip(start - 1) {
        let number = idx + 1;
        let (line, content_chars, cut) = clip(line, cap);
        let marker = if cut { LINE_CUT } else { "" };
        // At most 65,536 lines can fit, so a width-six number plus tab is seven bytes.
        let prefix_bytes = if options.line_numbers { 7 } else { 0 };
        let charged_chars = prefix_bytes + content_chars + marker.len() + 1;
        let has_previous = last >= start;
        // V2 always admits the first chosen line, even if its prefix/marker costs extra.
        if has_previous && size + charged_chars > cap {
            break;
        }
        let sep_bytes = usize::from(has_previous);
        let append_bytes = sep_bytes + prefix_bytes + line.len() + marker.len();
        if append_bytes > limit.saturating_sub(body.len()) {
            return Err(ReadTextError::OutputTooLarge);
        }
        if has_previous {
            body.push('\n');
        }
        if options.line_numbers {
            write!(body, "{number:>6}\t").expect("formatting into a String is infallible");
        }
        body.push_str(line);
        body.push_str(marker);
        size += charged_chars;
        last = number;
    }

    let mut result = format!("[{display_label} | lines {start}-{last} of {total}]\n");
    let footer = if last < end {
        format!(
            "\n[cut at max_chars={}; continue with start_line={}]",
            options.max_chars,
            last + 1
        )
    } else {
        String::new()
    };
    if result.len() + body.len() + footer.len() > limit {
        return Err(ReadTextError::OutputTooLarge);
    }
    result.push_str(&body);
    result.push_str(&footer);
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn render(text: &str, options: ReadTextOptions) -> String {
        read_text_file("src/main.rs", text, options, MAX_RESPONSE_BYTES).unwrap()
    }

    fn plain(max_chars: i64) -> ReadTextOptions {
        ReadTextOptions {
            line_numbers: false,
            max_chars,
            ..Default::default()
        }
    }

    #[test]
    fn numbers_default_and_inclusive_ranges() {
        let text = "\u{feff}one\r\ntwo\nthree\n";
        assert_eq!(
            render(text, Default::default()),
            "[src/main.rs | lines 1-3 of 3]\n     1\tone\n     2\ttwo\n     3\tthree"
        );
        let opts = ReadTextOptions {
            start_line: 2,
            end_line: 2,
            ..Default::default()
        };
        assert_eq!(
            render(text, opts),
            "[src/main.rs | lines 2-2 of 3]\n     2\ttwo"
        );
    }

    #[test]
    fn empty_and_trailing_empty_lines_match_v2() {
        for empty in ["", "\u{feff}"] {
            assert_eq!(render(empty, plain(50)), "[src/main.rs | empty file]");
        }
        assert_eq!(render("\n", plain(50)), "[src/main.rs | lines 1-1 of 1]\n");
        assert_eq!(
            render("A\n\n", plain(50)),
            "[src/main.rs | lines 1-2 of 2]\nA\n"
        );
    }

    #[test]
    fn only_crlf_and_one_leading_bom_are_normalized() {
        let text = "\u{feff}\u{feff}a\r\r\nb\u{0085}c\u{2028}d\u{2029}e\r";
        assert_eq!(
            render(text, plain(100)),
            "[src/main.rs | lines 1-2 of 2]\n\u{feff}a\r\nb\u{0085}c\u{2028}d\u{2029}e\r"
        );
    }

    #[test]
    fn ranges_clamp_and_report_v2_diagnostics() {
        let mk = |start_line, end_line| ReadTextOptions {
            start_line,
            end_line,
            ..plain(80)
        };
        let all = "[src/main.rs | lines 1-2 of 2]\nA\nB";
        assert_eq!(render("A\nB", mk(-9, -10)), all);
        assert_eq!(render("A\nB", mk(0, i64::MAX)), all);
        assert_eq!(
            render("A\nB", mk(i64::MAX, 1)),
            "[src/main.rs | 2 lines; start_line=9223372036854775807 is past the end]"
        );
        assert_eq!(
            render("A\nB", mk(2, 1)),
            "[src/main.rs | 2 lines; end_line=1 is before start_line=2]"
        );
        assert_eq!(render("", mk(99, 1)), "[src/main.rs | empty file]");
    }

    #[test]
    fn pagination_counts_newline_charge_and_reports_next_line() {
        assert_eq!(
            render("a\nbc\nz", plain(5)),
            "[src/main.rs | lines 1-2 of 3]\na\nbc\n[cut at max_chars=5; continue with start_line=3]"
        );
        let opt = ReadTextOptions {
            start_line: 3,
            ..plain(5)
        };
        assert_eq!(render("a\nbc\nz", opt), "[src/main.rs | lines 3-3 of 3]\nz");
        // The blank first line still counts as an admitted line.
        assert_eq!(
            render("\nq", plain(1)),
            "[src/main.rs | lines 1-1 of 2]\n\n[cut at max_chars=1; continue with start_line=2]"
        );
    }

    #[test]
    fn unicode_budget_is_by_scalars_not_bytes_or_graphemes() {
        assert_eq!(
            render("A\u{1f9ed}e\u{0301}Z", plain(3)),
            "[src/main.rs | lines 1-1 of 1]\nA\u{1f9ed}e ...[line cut]"
        );
        assert_eq!(
            render("\u{1f9ed}\n\u{96ea}", plain(4)),
            "[src/main.rs | lines 1-2 of 2]\n\u{1f9ed}\n\u{96ea}"
        );
    }

    #[test]
    fn first_line_may_exceed_requested_character_budget() {
        assert_eq!(
            render(
                "ab\nz",
                ReadTextOptions {
                    max_chars: 1,
                    ..Default::default()
                }
            ),
            "[src/main.rs | lines 1-1 of 2]\n     1\ta ...[line cut]\n[cut at max_chars=1; continue with start_line=2]"
        );
        assert_eq!(
            render("x", plain(0)),
            "[src/main.rs | lines 1-1 of 1]\n ...[line cut]"
        );
        assert_eq!(render("\n", plain(0)), "[src/main.rs | lines 1-1 of 1]\n");
        assert_eq!(
            render("x", plain(i64::MAX)),
            "[src/main.rs | lines 1-1 of 1]\nx"
        );
    }

    #[test]
    fn caller_byte_ceiling_is_exact_and_fails_without_partial_data() {
        let expected = "[asset.txt | lines 1-1 of 1]\n\u{96ea}";
        let call = |n| read_text_file("asset.txt", "\u{96ea}", plain(100), n);
        assert_eq!(call(expected.len()), Ok(expected.to_string()));
        assert_eq!(call(expected.len() - 1), Err(ReadTextError::OutputTooLarge));
        assert_eq!(
            read_text_file("asset.txt", "", plain(1), 0),
            Err(ReadTextError::OutputTooLarge)
        );
    }

    #[test]
    fn hard_limits_apply_without_forcing_legacy_character_limit() {
        assert_eq!(
            read_text_file("asset.txt", "x", plain(-1), usize::MAX),
            Err(ReadTextError::NegativeCharacterBudget)
        );
        assert_eq!(
            read_text_file(
                "asset.txt",
                &"x".repeat(MAX_SNAPSHOT_BYTES + 1),
                plain(1),
                usize::MAX
            ),
            Err(ReadTextError::SnapshotTooLarge)
        );
        assert!(
            read_text_file("asset.txt", &"x".repeat(MAX_SNAPSHOT_BYTES), plain(5), 256)
                .unwrap()
                .contains("xxxxx ...[line cut]")
        );
        assert_eq!(
            read_text_file(
                "asset.txt",
                &"\n".repeat(MAX_SNAPSHOT_BYTES),
                ReadTextOptions {
                    max_chars: i64::MAX,
                    ..Default::default()
                },
                usize::MAX
            ),
            Err(ReadTextError::OutputTooLarge)
        );
    }

    #[test]
    fn require_an_unambiguous_project_relative_display_label() {
        for label in [
            "",
            "/file",
            "\\\\server\\file",
            "C:thing",
            "C:\\thing",
            "a/../b",
            "a\\./b",
            "a//b",
            "x|more",
            "asset]/x",
            "a\nb",
            "a\u{202e}b",
            "x\u{200f}y",
            "a /b",
            "a./b",
        ] {
            assert_eq!(
                read_text_file(label, "", plain(0), 128),
                Err(ReadTextError::InvalidDisplayLabel),
                "{label:?}"
            );
        }
        assert!(read_text_file("src\\docs\\\u{96ea}.txt", "x", plain(20), 256).is_ok());
    }
}
