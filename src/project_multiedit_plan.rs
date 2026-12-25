//! Pure, bounded, snapshot-relative planning for one multi-edit. No I/O.
//!
//! The caller must validate path/text policy, authenticate and review every
//! fragment, validate the *complete* candidate, and commit only if the snapshot
//! still matches. A plan is not permission to read or write anything. Edits are
//! simultaneous and must identify distinct original bytes: no cascades, fuzzy
//! matches, line-ending conversion, or replace-all semantics.

use std::{fmt, str};

pub(crate) const MAX_SNAPSHOT_BYTES: usize = 64 * 1024;
pub(crate) const MAX_FRAGMENT_BYTES: usize = 4 * 1024;
pub(crate) const MAX_EDIT_BYTES: usize = 16 * 1024;
pub(crate) const MAX_EDITS: usize = 16;

#[derive(Clone, Copy)]
pub(crate) struct ExactEdit<'a> {
    pub(crate) old_string: &'a str,
    pub(crate) new_string: &'a str,
}

/// Ranges are half-open UTF-8 byte offsets in the ORIGINAL snapshot, including
/// any BOM. Edit numbers and line numbers are 1-based; LF advances the line.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct EditMatch {
    pub(crate) edit: usize,
    pub(crate) start_byte: usize,
    pub(crate) end_byte: usize,
    pub(crate) first_line: usize,
}

#[derive(Eq, PartialEq)]
pub(crate) struct MultiEditPlan {
    pub(crate) candidate: Vec<u8>,
    /// In caller-supplied order, even when that differs from file order.
    pub(crate) matches: Vec<EditMatch>,
    pub(crate) removed_bytes: usize,
    pub(crate) inserted_bytes: usize,
}

// The candidate is file content, never log or expose it via debug formatting.
impl fmt::Debug for MultiEditPlan {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MultiEditPlan")
            .field("candidate_bytes", &self.candidate.len())
            .field("edit_count", &self.matches.len())
            .field("removed_bytes", &self.removed_bytes)
            .field("inserted_bytes", &self.inserted_bytes)
            .finish()
    }
}

/// All `edit`, `first` and `second` fields are 1-based input edit numbers.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum PlanError {
    SnapshotTooLarge,
    InvalidUtf8,
    EmptyEdits,
    TooManyEdits,
    EmptyAnchor { edit: usize },
    UnchangedFragment { edit: usize },
    FragmentTooLarge { edit: usize },
    EditsTooLarge,
    DuplicateAnchor { first: usize, second: usize },
    MissingAnchor { edit: usize },
    AmbiguousAnchor { edit: usize },
    Overlap { first: usize, second: usize },
    ResultTooLarge,
    NoNetChange,
}

pub(crate) fn plan(snapshot: &[u8], edits: &[ExactEdit<'_>]) -> Result<MultiEditPlan, PlanError> {
    use self::PlanError::*;
    if snapshot.len() > MAX_SNAPSHOT_BYTES {
        return Err(SnapshotTooLarge);
    }
    if edits.is_empty() {
        return Err(EmptyEdits);
    }
    if edits.len() > MAX_EDITS {
        return Err(TooManyEdits);
    }
    let text = str::from_utf8(snapshot).map_err(|_| InvalidUtf8)?;
    // Like the legacy loader, keep a leading encoding signature outside the
    // editable content. All output slices/metadata still refer to original bytes.
    let body = text.strip_prefix('\u{feff}').unwrap_or(text);
    let base = text.len() - body.len();

    let (mut removed, mut inserted) = (0usize, 0usize);
    for (index, e) in edits.iter().enumerate() {
        let edit = index + 1;
        if e.old_string.is_empty() {
            return Err(EmptyAnchor { edit });
        }
        if e.old_string.len() > MAX_FRAGMENT_BYTES || e.new_string.len() > MAX_FRAGMENT_BYTES {
            return Err(FragmentTooLarge { edit });
        }
        if e.old_string == e.new_string {
            return Err(UnchangedFragment { edit });
        }
        // The individual limits and small fixed edit count bound these sums.
        removed += e.old_string.len();
        inserted += e.new_string.len();
        if removed + inserted > MAX_EDIT_BYTES {
            return Err(EditsTooLarge);
        }
        if let Some(previous) = edits[..index]
            .iter()
            .position(|p| p.old_string == e.old_string)
        {
            return Err(DuplicateAnchor {
                first: previous + 1,
                second: edit,
            });
        }
    }

    let mut matches = Vec::with_capacity(edits.len());
    for (index, e) in edits.iter().enumerate() {
        let edit = index + 1;
        let offset = body.find(e.old_string).ok_or(MissingAnchor { edit })?;
        // Normal match_indices() skips overlapping occurrences (e.g. "aa" in
        // "aaa"). Search again just one whole Unicode scalar past the first start.
        // The old string is nonempty and matches at offset, so this is a boundary.
        let width = e
            .old_string
            .chars()
            .next()
            .ok_or(EmptyAnchor { edit })?
            .len_utf8();
        if body[offset + width..].contains(e.old_string) {
            return Err(AmbiguousAnchor { edit });
        }
        let start_byte = base + offset;
        matches.push(EditMatch {
            edit,
            start_byte,
            end_byte: start_byte + e.old_string.len(),
            first_line: 0,
        });
    }

    matches.sort_unstable_by_key(|m| (m.start_byte, m.end_byte, m.edit));
    for pair in matches.windows(2) {
        if pair[0].end_byte > pair[1].start_byte {
            return Err(Overlap {
                first: pair[0].edit.min(pair[1].edit),
                second: pair[0].edit.max(pair[1].edit),
            });
        }
    }
    // Only non-empty disjoint spans remain; removed <= snapshot.len().
    let result_len = snapshot.len() - removed + inserted;
    if result_len > MAX_SNAPSHOT_BYTES {
        return Err(ResultTooLarge);
    }

    let mut candidate = Vec::with_capacity(result_len);
    let (mut cursor, mut line) = (0, 1);
    let newlines = |s: &[u8]| s.iter().filter(|&&b| b == b'\n').count();
    for m in &mut matches {
        let unchanged = &snapshot[cursor..m.start_byte];
        candidate.extend_from_slice(unchanged);
        line += newlines(unchanged);
        m.first_line = line;
        candidate.extend_from_slice(edits[m.edit - 1].new_string.as_bytes());
        line += newlines(&snapshot[m.start_byte..m.end_byte]);
        cursor = m.end_byte;
    }
    candidate.extend_from_slice(&snapshot[cursor..]);
    if candidate == snapshot {
        return Err(NoNetChange);
    }
    matches.sort_unstable_by_key(|m| m.edit);
    Ok(MultiEditPlan {
        candidate,
        matches,
        removed_bytes: removed,
        inserted_bytes: inserted,
    })
}

#[cfg(test)]
mod tests {
    use super::PlanError::*;
    use super::*;

    fn e<'a>(old_string: &'a str, new_string: &'a str) -> ExactEdit<'a> {
        ExactEdit {
            old_string,
            new_string,
        }
    }

    #[test]
    fn unordered_edits_preserve_untouched_unicode_bom_crlf_and_report_original_offsets() {
        let input = "\u{feff}🐟\r\n短 + 🧭🐟\r\nend\r\n";
        let edits = [e("end", "fin\nlong"), e("短", "長い"), e("🧭🐟", "")];
        let p = plan(input.as_bytes(), &edits).unwrap();
        assert_eq!(
            p.candidate,
            "\u{feff}🐟\r\n長い + \r\nfin\nlong\r\n".as_bytes()
        );
        assert_eq!(p.removed_bytes, 3 + 3 + 8);
        assert_eq!(p.inserted_bytes, 8 + 6);
        assert_eq!(p.matches.len(), 3);
        for (idx, line) in [3, 2, 2].into_iter().enumerate() {
            let m = p.matches[idx];
            assert_eq!((m.edit, m.first_line), (idx + 1, line));
            assert_eq!(m.start_byte, input.find(edits[idx].old_string).unwrap());
            assert_eq!(&input[m.start_byte..m.end_byte], edits[idx].old_string);
        }
    }

    #[test]
    fn detects_overlapping_occurrences_even_at_multibyte_boundaries() {
        for (s, old) in [("aaa", "aa"), ("🌑🌑🌑", "🌑🌑"), ("x-x", "x")] {
            assert_eq!(
                plan(s.as_bytes(), &[e(old, "!")]).unwrap_err(),
                AmbiguousAnchor { edit: 1 }
            );
        }
    }

    #[test]
    fn rejects_duplicate_contained_and_intersecting_spans_in_either_order() {
        for edits in [[e("ab", "x"), e("ab", "x")], [e("ab", "x"), e("ab", "y")]] {
            assert_eq!(
                plan(b"abcd", &edits).unwrap_err(),
                DuplicateAnchor {
                    first: 1,
                    second: 2
                }
            );
        }
        for (a, b) in [("abc", "b"), ("abc", "ab"), ("bc", "ab"), ("bc", "abcd")] {
            for edits in [[e(a, "!"), e(b, "?")], [e(b, "?"), e(a, "!")]] {
                assert_eq!(
                    plan(b"abcd", &edits).unwrap_err(),
                    Overlap {
                        first: 1,
                        second: 2
                    }
                );
            }
        }
    }

    #[test]
    fn adjacent_anchors_and_swaps_apply_to_the_original_only() {
        let p = plan(b"start:AB", &[e("B", "A"), e("A", "B")]).unwrap();
        assert_eq!(p.candidate, b"start:BA");
        assert_eq!((p.removed_bytes, p.inserted_bytes), (2, 2));
        assert_eq!(
            plan(b"A", &[e("A", "B"), e("B", "C")]).unwrap_err(),
            MissingAnchor { edit: 2 }
        );
    }

    #[test]
    fn late_rejection_returns_no_candidate_and_does_not_change_the_snapshot() {
        let original = Vec::from(&b"first second"[..]);
        let copy = original.clone();
        assert_eq!(
            plan(&original, &[e("first", "🍵"), e("missing", "x")]).unwrap_err(),
            MissingAnchor { edit: 2 }
        );
        assert_eq!(original, copy);
    }

    #[test]
    fn empty_and_degenerate_requests_are_rejected() {
        assert_eq!(plan(b"", &[]).unwrap_err(), EmptyEdits);
        assert_eq!(
            plan(b"x", &[e("", "X")]).unwrap_err(),
            EmptyAnchor { edit: 1 }
        );
        assert_eq!(
            plan(b"x", &[e("x", "x")]).unwrap_err(),
            UnchangedFragment { edit: 1 }
        );
        assert_eq!(
            plan(b"ab", &[e("a", "ab"), e("b", "")]).unwrap_err(),
            NoNetChange
        );
        assert_eq!(
            plan(b"", &[e("x", "")]).unwrap_err(),
            MissingAnchor { edit: 1 }
        );
        assert_eq!(
            plan(b"x", &[e("x", ""); MAX_EDITS + 1]).unwrap_err(),
            TooManyEdits
        );
    }

    #[test]
    fn input_and_each_fragment_are_bounded_in_bytes() {
        let huge = vec![b'x'; MAX_SNAPSHOT_BYTES + 1];
        assert_eq!(plan(&huge, &[e("x", "")]).unwrap_err(), SnapshotTooLarge);
        let above_limit = "🌑".repeat(MAX_FRAGMENT_BYTES / 4 + 1);
        assert_eq!(
            plan(b"x", &[e(&above_limit, "")]).unwrap_err(),
            FragmentTooLarge { edit: 1 }
        );
        assert_eq!(
            plan(b"x", &[e("x", &above_limit)]).unwrap_err(),
            FragmentTooLarge { edit: 1 }
        );
        let exact = "o".repeat(MAX_FRAGMENT_BYTES);
        assert_eq!(
            plan(exact.as_bytes(), &[e(&exact, "z")]).unwrap().candidate,
            b"z"
        );
    }

    #[test]
    fn aggregate_budget_is_inclusive() {
        let a = "a".repeat(MAX_FRAGMENT_BYTES);
        let b = "b".repeat(MAX_FRAGMENT_BYTES);
        let c = "c".repeat(MAX_FRAGMENT_BYTES);
        let d = "d".repeat(MAX_FRAGMENT_BYTES);
        let input = format!("{a}{b}!");
        let yes = [e(&a, &c), e(&b, &d)];
        assert_eq!(
            plan(input.as_bytes(), &yes).unwrap().inserted_bytes,
            MAX_EDIT_BYTES / 2
        );
        assert_eq!(
            plan(input.as_bytes(), &[yes[0], yes[1], e("!", "")]).unwrap_err(),
            EditsTooLarge
        );
    }

    #[test]
    fn applies_final_size_limit_after_accounting_for_all_disjoint_edits() {
        let input = format!("x{}y", ".".repeat(MAX_SNAPSHOT_BYTES - 2));
        assert_eq!(
            plan(input.as_bytes(), &[e("x", "xx")]).unwrap_err(),
            ResultTooLarge
        );
        let p = plan(input.as_bytes(), &[e("x", "xx"), e("y", "")]).unwrap();
        assert_eq!(p.candidate.len(), MAX_SNAPSHOT_BYTES);
        assert!(p.candidate.starts_with(b"xx"));
        assert!(p.candidate.ends_with(b"."));
    }

    #[test]
    fn invalid_utf8_is_not_lossily_decoded_and_encoding_signature_is_preserved() {
        assert_eq!(
            plan(&[0xff, b'x'], &[e("x", "y")]).unwrap_err(),
            InvalidUtf8
        );
        let input = "\u{feff}one".as_bytes();
        assert_eq!(
            plan(input, &[e("\u{feff}", "")]).unwrap_err(),
            MissingAnchor { edit: 1 }
        );
        assert_eq!(
            plan(input, &[e("one", "")]).unwrap().candidate,
            "\u{feff}".as_bytes()
        );
    }

    #[test]
    fn multiline_anchors_count_lines_in_original_not_generated_output() {
        let p = plan(b"a\r\nb\r\nc\r\nd", &[e("d", "D"), e("a\r\nb", "A")]).unwrap();
        assert_eq!((p.matches[0].first_line, p.matches[1].first_line), (4, 1));
        assert_eq!(p.candidate, b"A\r\nc\r\nD");
    }

    #[test]
    fn maximum_number_of_edits_works_and_debug_does_not_expose_candidate() {
        let words: Vec<_> = (0..MAX_EDITS).map(|i| format!("[{i:02}]")).collect();
        let edits: Vec<_> = words.iter().map(|w| e(w, "private fixture text")).collect();
        let input = words.concat();
        let p = plan(input.as_bytes(), &edits).unwrap();
        assert_eq!(p.matches.len(), MAX_EDITS);
        assert_eq!(
            p.candidate,
            "private fixture text".repeat(MAX_EDITS).as_bytes()
        );
        let dbg = format!("{p:?}");
        assert!(!dbg.contains("fixture"));
        assert!(dbg.contains("edit_count"));
    }
}
