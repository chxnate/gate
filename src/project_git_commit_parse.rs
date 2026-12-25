//! Bounded, source-only parser for an *already inflated* conventional loose
//! Git commit object. No file I/O, decompressing, digests, helpers, or trust checks.
//! This is not a Git log, object lookup, signature verifier, or remote API.
//!
//! A future Windows caller must authorize the exact dedicated project and
//! refuse external/linked stores. Open only fixed .git/objects and ID-derived
//! components through the existing held-root/no-reparse provider. Never pass
//! data to git.exe, a shell, a network client, or config-selected filters.
//! A separately reviewed offline streaming zlib decoder would need strict
//! compressed/decompressed byte caps, one complete stream, exact consumption,
//! and an operation/job bound before passing bytes here. Packfiles, alternates,
//! commit traversal, and object identity verification are outside this parser.

pub(crate) const MAX_DECODED_COMMIT_BYTES: usize = 64 * 1024;
const MAX_ENVELOPE_BYTES: usize = 32;
const MAX_HEADER_BYTES: usize = 16 * 1024;
const MAX_HEADER_LINES: usize = 128;
const MAX_LINE_BYTES: usize = 2048;
const MAX_PARENTS: usize = 32;
const OBJECT_PREFIX_LEN: usize = 12;
const SECONDS_PER_DAY: u64 = 86_400;
const LATEST_SECOND: u64 = 253_402_300_799; // 9999-12-31T23:59:59Z.

/// Width of hexadecimal identifiers in the already selected object format.
/// Selecting this value does not calculate, compare, or check a digest.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum GitIdFormat {
    Sha1,
    Sha256,
}

impl GitIdFormat {
    const fn width(self) -> usize {
        match self {
            Self::Sha1 => 40,
            Self::Sha256 => 64,
        }
    }
}

/// Errors contain no header, message, name, address, or object bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ParseError {
    DecodedObjectTooLarge,
    Envelope,
    WrongObjectType,
    PayloadLengthMismatch,
    HeaderLimit,
    HeaderShape,
    UnsupportedHeader,
    ObjectIdShape,
    ParentLimit,
    DuplicateParent,
    IdentityShape,
    TimestampShape,
    MessageShape,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct CommitTime {
    unix_seconds: u64,
    recorded_offset_minutes: i16,
}

impl CommitTime {
    pub(crate) const fn unix_seconds(self) -> u64 {
        self.unix_seconds
    }

    pub(crate) const fn recorded_offset_minutes(self) -> i16 {
        self.recorded_offset_minutes
    }

    /// Convert the existing UTC epoch value, not a guessed local time. The
    /// separate offset is a field from the record and is not independently checked.
    pub(crate) fn iso8601_utc(self) -> String {
        let days = self.unix_seconds / SECONDS_PER_DAY;
        let seconds = self.unix_seconds % SECONDS_PER_DAY;
        // The Gregorian calendar has the same 146097-day span in any
        // consecutive complete 400-year period. This loop is bounded to 399 years.
        let mut year = 1970 + 400 * (days / 146_097);
        let mut day = days % 146_097;
        while day >= year_days(year) {
            day -= year_days(year);
            year += 1;
        }
        let month_sizes = [
            31,
            if leap(year) { 29 } else { 28 },
            31,
            30,
            31,
            30,
            31,
            31,
            30,
            31,
            30,
            31,
        ];
        let mut month = 1;
        for size in month_sizes {
            if day < size {
                break;
            }
            day -= size;
            month += 1;
        }
        let hour = seconds / 3600;
        let min = seconds / 60 % 60;
        let sec = seconds % 60;
        format!(
            "{year:04}-{month:02}-{:02}T{hour:02}:{min:02}:{sec:02}Z",
            day + 1
        )
    }
}

const fn leap(year: u64) -> bool {
    year.is_multiple_of(4) && (!year.is_multiple_of(100) || year.is_multiple_of(400))
}

const fn year_days(year: u64) -> u64 {
    if leap(year) { 366 } else { 365 }
}

/// A structural summary of this byte record, not proof of its identity or
/// provenance. No complete object IDs, name, email, message, signature, or tag data
/// are retained, even in the debug representation.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct CommitMetadata {
    pub(crate) format: GitIdFormat,
    pub(crate) tree_id_prefix: String,
    pub(crate) parent_count: u8,
    pub(crate) authored: CommitTime,
    pub(crate) committed: CommitTime,
    pub(crate) signature_header_present: bool,
    pub(crate) encoding_header_present: bool,
}

fn unsigned_decimal(input: &[u8], max_digits: usize) -> Option<u64> {
    if input.is_empty() || input.len() > max_digits || (input.len() > 1 && input[0] == b'0') {
        return None;
    }
    let mut n = 0u64;
    for &ch in input {
        if !ch.is_ascii_digit() {
            return None;
        }
        n = n.checked_mul(10)?.checked_add(u64::from(ch - b'0'))?;
    }
    Some(n)
}

fn payload_from_envelope(bytes: &[u8]) -> Result<&[u8], ParseError> {
    if bytes.len() > MAX_DECODED_COMMIT_BYTES {
        return Err(ParseError::DecodedObjectTooLarge);
    }
    let marker = bytes[..bytes.len().min(MAX_ENVELOPE_BYTES)]
        .iter()
        .position(|&byte| byte == 0)
        .ok_or(ParseError::Envelope)?;
    let prefix = &bytes[..marker];
    let middle = prefix
        .iter()
        .position(|&b| b == b' ')
        .ok_or(ParseError::Envelope)?;
    let kind = &prefix[..middle];
    if kind != b"commit" {
        return if matches!(kind, b"blob" | b"tree" | b"tag") {
            Err(ParseError::WrongObjectType)
        } else {
            Err(ParseError::Envelope)
        };
    }
    let declared = unsigned_decimal(&prefix[middle + 1..], 5).ok_or(ParseError::Envelope)?;
    let payload = &bytes[marker + 1..];
    if declared != payload.len() as u64 {
        return Err(ParseError::PayloadLengthMismatch);
    }
    Ok(payload)
}

fn valid_id(input: &[u8], format: GitIdFormat) -> bool {
    input.len() == format.width()
        && input
            .iter()
            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
        && input.iter().any(|&b| b != b'0')
}

fn field<'a>(line: Option<&'a [u8]>, key: &[u8]) -> Result<&'a [u8], ParseError> {
    line.and_then(|line| line.strip_prefix(key))
        .filter(|value| !value.is_empty())
        .ok_or(ParseError::HeaderShape)
}

fn timezone(input: &[u8]) -> Result<i16, ParseError> {
    let [sign, h1, h2, m1, m2] = input else {
        return Err(ParseError::TimestampShape);
    };
    if !matches!(sign, b'+' | b'-') || !input[1..].iter().all(u8::is_ascii_digit) {
        return Err(ParseError::TimestampShape);
    }
    let hours = i16::from((h1 - b'0') * 10 + h2 - b'0');
    let minutes = i16::from((m1 - b'0') * 10 + m2 - b'0');
    if hours > 23 || minutes > 59 {
        return Err(ParseError::TimestampShape);
    }
    let magnitude = hours * 60 + minutes;
    Ok(if *sign == b'-' { -magnitude } else { magnitude })
}

fn person_time(value: &[u8]) -> Result<CommitTime, ParseError> {
    let mut pieces = value.rsplitn(3, |&c| c == b' ');
    let zone = pieces.next().ok_or(ParseError::TimestampShape)?;
    let seconds = pieces.next().ok_or(ParseError::TimestampShape)?;
    let identity = pieces.next().ok_or(ParseError::IdentityShape)?;

    // Check the boundary only. Identity bytes need not be UTF-8, are never
    // parsed as a destination, and are not copied into the result.
    let inside = identity
        .strip_suffix(b">")
        .ok_or(ParseError::IdentityShape)?;
    let opening = inside
        .iter()
        .rposition(|&b| b == b'<')
        .ok_or(ParseError::IdentityShape)?;
    let name = inside[..opening]
        .strip_suffix(b" ")
        .ok_or(ParseError::IdentityShape)?;
    let addr = &inside[opening + 1..];
    if name.is_empty()
        || name.starts_with(b" ")
        || name.ends_with(b" ")
        || name.iter().any(|&b| matches!(b, b'<' | b'>'))
        || addr.is_empty()
        || addr.iter().any(|&b| matches!(b, b'<' | b'>' | b' '))
    {
        return Err(ParseError::IdentityShape);
    }

    let unix_seconds = unsigned_decimal(seconds, 12)
        .filter(|seconds| *seconds <= LATEST_SECOND)
        .ok_or(ParseError::TimestampShape)?;
    Ok(CommitTime {
        unix_seconds,
        recorded_offset_minutes: timezone(zone)?,
    })
}

#[derive(Default)]
struct Extras {
    encoding: bool,
    signature: bool,
    signature_sha256: bool,
    accepts_continuation: bool,
    merge_tags: usize,
}

impl Extras {
    fn add(&mut self, line: &[u8], format: GitIdFormat) -> Result<(), ParseError> {
        if line.starts_with(b" ") {
            return if self.accepts_continuation {
                Ok(())
            } else {
                Err(ParseError::HeaderShape)
            };
        }
        self.accepts_continuation = false;
        if let Some(value) = line.strip_prefix(b"encoding ") {
            if self.encoding
                || value.is_empty()
                || value.len() > 40
                || !value
                    .iter()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
            {
                return Err(ParseError::HeaderShape);
            }
            self.encoding = true;
        } else if let Some(value) = line.strip_prefix(b"gpgsig ") {
            if self.signature || !armor_header(value) {
                return Err(ParseError::HeaderShape);
            }
            self.signature = true;
            self.accepts_continuation = true;
        } else if let Some(value) = line.strip_prefix(b"gpgsig-sha256 ") {
            if self.signature_sha256 || !armor_header(value) {
                return Err(ParseError::HeaderShape);
            }
            self.signature_sha256 = true;
            self.accepts_continuation = true;
        } else if let Some(value) = line.strip_prefix(b"mergetag object ") {
            self.merge_tags += 1;
            if self.merge_tags > MAX_PARENTS || !valid_id(value, format) {
                return Err(ParseError::HeaderShape);
            }
            self.accepts_continuation = true;
        } else {
            return Err(ParseError::UnsupportedHeader);
        }
        Ok(())
    }
}

fn armor_header(input: &[u8]) -> bool {
    // Recognize conventional labels only; the flag never means the body is a
    // signature, that it is valid, or that any cryptography ran.
    matches!(
        input,
        b"-----BEGIN PGP SIGNATURE-----"
            | b"-----BEGIN SSH SIGNATURE-----"
            | b"-----BEGIN SIGNED MESSAGE-----"
    )
}

/// Parse [commit <size>\0][headers][blank line][message] from bounded bytes.
/// The caller selects the known object format; nothing is looked up by ID.
pub(crate) fn parse_decoded_loose_commit(
    bytes: &[u8],
    format: GitIdFormat,
) -> Result<CommitMetadata, ParseError> {
    let payload = payload_from_envelope(bytes)?;
    let available = payload.len().min(MAX_HEADER_BYTES + 2);
    let divider = payload[..available]
        .windows(2)
        .position(|pair| pair == b"\n\n")
        .ok_or(if payload.len() > MAX_HEADER_BYTES + 1 {
            ParseError::HeaderLimit
        } else {
            ParseError::HeaderShape
        })?;
    let headers = &payload[..divider];
    for (i, line) in headers.split(|&b| b == b'\n').enumerate() {
        if i == MAX_HEADER_LINES || line.len() > MAX_LINE_BYTES {
            return Err(ParseError::HeaderLimit);
        }
        // No CRLF, NUL or other ASCII control bytes in on-disk header fields.
        if line.is_empty() || line.iter().any(u8::is_ascii_control) {
            return Err(ParseError::HeaderShape);
        }
    }
    if payload[divider + 2..].contains(&0) {
        return Err(ParseError::MessageShape);
    }

    let mut lines = headers.split(|&b| b == b'\n').peekable();
    let tree = field(lines.next(), b"tree ")?;
    if !valid_id(tree, format) {
        return Err(ParseError::ObjectIdShape);
    }
    let mut parents = Vec::new();
    while let Some(line) = lines
        .peek()
        .copied()
        .and_then(|line| line.strip_prefix(b"parent "))
    {
        if parents.len() == MAX_PARENTS {
            return Err(ParseError::ParentLimit);
        }
        if !valid_id(line, format) {
            return Err(ParseError::ObjectIdShape);
        }
        if parents.contains(&line) {
            return Err(ParseError::DuplicateParent);
        }
        parents.push(line);
        lines.next();
    }

    let authored = person_time(field(lines.next(), b"author ")?)?;
    let committed = person_time(field(lines.next(), b"committer ")?)?;
    let mut extras = Extras::default();
    for line in lines {
        extras.add(line, format)?;
    }
    // The complete validated inputs never leave the parser.
    let tree_id_prefix = std::str::from_utf8(&tree[..OBJECT_PREFIX_LEN])
        .map_err(|_| ParseError::ObjectIdShape)?
        .to_owned();
    Ok(CommitMetadata {
        format,
        tree_id_prefix,
        parent_count: parents.len() as u8,
        authored,
        committed,
        signature_header_present: extras.signature || extras.signature_sha256,
        encoding_header_present: extras.encoding,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const TREE40: &str = "0123456789abcdef0123456789abcdef01234567";
    const TREE64: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    const PARENT40: &str = "abcdef0123456789abcdef0123456789abcdef01";
    const PARENT64: &str = "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789";
    const PEOPLE: &str = "author Fixture Author <fixture-author@example.test> 951827696 +0800\n\
                          committer Fixture Committer <fixture-committer@example.test> 4107542400 -0330";
    const MESSAGE: &str = "Private fixture-only summary\n\nPrivate fixture-only body.";

    fn envelope(payload: &[u8]) -> Vec<u8> {
        let mut bytes = format!("commit {}\0", payload.len()).into_bytes();
        bytes.extend(payload);
        bytes
    }

    fn data(tree: &str, parents: &[&str], extras: &str, message: &str) -> Vec<u8> {
        let mut payload = format!("tree {tree}\n");
        for parent in parents {
            payload += &format!("parent {parent}\n");
        }
        payload += PEOPLE;
        if !extras.is_empty() {
            payload += "\n";
            payload += extras;
        }
        payload += "\n\n";
        payload += message;
        envelope(payload.as_bytes())
    }

    #[test]
    fn parses_identity_free_root_metadata_and_valid_utc_times() {
        let result =
            parse_decoded_loose_commit(&data(TREE40, &[], "", MESSAGE), GitIdFormat::Sha1).unwrap();
        assert_eq!(result.format, GitIdFormat::Sha1);
        assert_eq!(result.tree_id_prefix, &TREE40[..12]);
        assert_eq!(result.parent_count, 0);
        assert_eq!(result.authored.unix_seconds(), 951_827_696);
        assert_eq!(result.authored.recorded_offset_minutes(), 480);
        assert_eq!(result.authored.iso8601_utc(), "2000-02-29T12:34:56Z");
        assert_eq!(result.committed.recorded_offset_minutes(), -210);
        assert_eq!(result.committed.iso8601_utc(), "2100-03-01T00:00:00Z");
        let out = format!("{result:?}");
        for phrase in [
            "Fixture Author",
            "Fixture Committer",
            "example.test",
            "Private fixture",
            TREE40,
        ] {
            assert!(
                !out.contains(phrase),
                "unexpected private value in metadata"
            );
        }
    }

    #[test]
    fn supports_explicit_sha256_width_and_bounds_signatures_to_presence() {
        let extras = "encoding latin1\n\
                      gpgsig-sha256 -----BEGIN SSH SIGNATURE-----\n\
                       fixture-only signature data\n\
                       -----END SSH SIGNATURE-----";
        // Rust string continuations remove indentation, so supply on-disk
        // continuation spaces explicitly as synthetic test bytes.
        let extra = extras
            .replace("\nfixture", "\n fixture")
            .replace("\n-----END", "\n -----END");
        let bytes = data(TREE64, &[PARENT64], &extra, "");
        let out = parse_decoded_loose_commit(&bytes, GitIdFormat::Sha256).unwrap();
        assert_eq!(out.format, GitIdFormat::Sha256);
        assert_eq!(out.parent_count, 1);
        assert!(out.signature_header_present);
        assert!(out.encoding_header_present);
        assert!(!format!("{out:?}").contains("signature data"));
        assert_eq!(
            parse_decoded_loose_commit(&bytes, GitIdFormat::Sha1),
            Err(ParseError::ObjectIdShape)
        );
    }

    #[test]
    fn exact_envelope_and_type_are_required() {
        for raw in [
            &b""[..],
            b"commit",
            b"commit 01\0x",
            b"commit -1\0x",
            b"class 1\0x",
            b"commit 999999\0x",
        ] {
            assert_eq!(
                parse_decoded_loose_commit(raw, GitIdFormat::Sha1),
                Err(ParseError::Envelope)
            );
        }
        assert_eq!(
            parse_decoded_loose_commit(b"blob 1\0x", GitIdFormat::Sha1),
            Err(ParseError::WrongObjectType)
        );
        assert_eq!(
            parse_decoded_loose_commit(b"commit 2\0x", GitIdFormat::Sha1),
            Err(ParseError::PayloadLengthMismatch)
        );
        let mut trailing = data(TREE40, &[], "", "");
        trailing.push(b'x');
        assert_eq!(
            parse_decoded_loose_commit(&trailing, GitIdFormat::Sha1),
            Err(ParseError::PayloadLengthMismatch)
        );
    }

    #[test]
    fn refuses_wrong_width_zero_ids_duplicate_parents_and_excess_parents() {
        for bad in [
            TREE64.to_owned(),
            "0".repeat(40),
            TREE40.to_ascii_uppercase(),
            "g".repeat(40),
        ] {
            assert_eq!(
                parse_decoded_loose_commit(&data(&bad, &[], "", ""), GitIdFormat::Sha1),
                Err(ParseError::ObjectIdShape)
            );
        }
        assert_eq!(
            parse_decoded_loose_commit(
                &data(TREE40, &[PARENT40, PARENT40], "", ""),
                GitIdFormat::Sha1
            ),
            Err(ParseError::DuplicateParent)
        );
        let ids: Vec<_> = (1..=MAX_PARENTS + 1).map(|n| format!("{n:040x}")).collect();
        let names: Vec<_> = ids.iter().map(String::as_str).collect();
        assert_eq!(
            parse_decoded_loose_commit(&data(TREE40, &names, "", ""), GitIdFormat::Sha1),
            Err(ParseError::ParentLimit)
        );
    }

    #[test]
    fn rejects_noncanonical_fields_controls_and_unknown_extensions() {
        let payload = format!("tree {TREE40}\ncommitter A <b> 0 +0000\nauthor B <a> 0 +0000\n\n");
        assert_eq!(
            parse_decoded_loose_commit(&envelope(payload.as_bytes()), GitIdFormat::Sha1),
            Err(ParseError::HeaderShape)
        );
        assert_eq!(
            parse_decoded_loose_commit(&data(TREE40, &[], " unknown", ""), GitIdFormat::Sha1),
            Err(ParseError::HeaderShape)
        );
        assert_eq!(
            parse_decoded_loose_commit(
                &data(TREE40, &[], "unknown caller-instruction", ""),
                GitIdFormat::Sha1
            ),
            Err(ParseError::UnsupportedHeader)
        );
        assert_eq!(
            parse_decoded_loose_commit(
                &data(TREE40, &[], "encoding utf8\r", ""),
                GitIdFormat::Sha1
            ),
            Err(ParseError::HeaderShape)
        );
        assert_eq!(
            parse_decoded_loose_commit(&data(TREE40, &[], "", "x\0y"), GitIdFormat::Sha1),
            Err(ParseError::MessageShape)
        );
    }

    #[test]
    fn identity_time_shape_and_gregorian_limits_are_explicit() {
        for bad in [
            &b"Name <private@example.test> -1 +0800"[..],
            b"Name <private@example.test> 00 +0800",
            b"Name <private@example.test> 2 0800",
            b"Name <private@example.test> 2 +9900",
            b"Name <private@example.test> 2 +0860",
            b"Name <private@example.test> 253402300800 +0000",
        ] {
            assert_eq!(person_time(bad), Err(ParseError::TimestampShape));
        }
        for bad in [
            &b"No Address 9 +0000"[..],
            b"Name<address> 9 +0000",
            b"Name <> 9 +0000",
            b"Name <space address> 9 +0000",
        ] {
            assert_eq!(person_time(bad), Err(ParseError::IdentityShape));
        }
        let start = person_time(b"Fixture <test> 0 +0000").unwrap();
        let end = person_time(b"Fixture <test> 253402300799 +0000").unwrap();
        assert_eq!(start.iso8601_utc(), "1970-01-01T00:00:00Z");
        assert_eq!(end.iso8601_utc(), "9999-12-31T23:59:59Z");
    }

    #[test]
    fn refuses_oversize_objects_headers_and_lines_without_external_io() {
        let object = data(TREE40, &[], "", &"z".repeat(MAX_DECODED_COMMIT_BYTES));
        assert_eq!(
            parse_decoded_loose_commit(&object, GitIdFormat::Sha1),
            Err(ParseError::DecodedObjectTooLarge)
        );
        let headers = data(TREE40, &[], &"x".repeat(MAX_HEADER_BYTES + 1), "");
        assert_eq!(
            parse_decoded_loose_commit(&headers, GitIdFormat::Sha1),
            Err(ParseError::HeaderLimit)
        );
        let one_line = data(TREE40, &[], &"x".repeat(MAX_LINE_BYTES + 1), "");
        assert_eq!(
            parse_decoded_loose_commit(&one_line, GitIdFormat::Sha1),
            Err(ParseError::HeaderLimit)
        );
        let many = "encoding utf8\n".repeat(MAX_HEADER_LINES + 1);
        assert_eq!(
            parse_decoded_loose_commit(&data(TREE40, &[], &many, ""), GitIdFormat::Sha1),
            Err(ParseError::HeaderLimit)
        );
    }
}
