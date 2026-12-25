//! Line-level credential redaction for everything that returns file or program text.
use regex::Regex;
use std::{borrow::Cow, sync::LazyLock};

pub(crate) const WITHHELD: &str = "[line withheld: looks like a credential]";

static KNOWN: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?x)
        -----BEGIN\ [A-Z\ ]*PRIVATE\ KEY
        | ://[^/\s:@'\x22]+:[^/\s@$<{%'\x22]{3,}@
        | \b(?:ghp_|gho_|ghs_|ghu_|ghr_|github_pat_|glpat-|hf_|xox[abeprs]-|sk[-_]live[-_]|rk_live_
             |sk-proj-|sk-ant-|AIza|AKIA|ASIA)[A-Za-z0-9_\-]{12,}
        | \beyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.
        ",
    )
    .expect("fixed pattern")
});
static ASSIGNED: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?i)(?:secret|token|password|passwd|api[_-]?key|authorization|credential|private[_-]?key|webhook[_-]?url)["']?\s*[:=]\s*["']?(?:bearer\s+|basic\s+)?([A-Za-z0-9+/_\-.=~!#%^&*:]{12,})"#,
    )
    .expect("fixed pattern")
});

// A Luau color constructor is an expression, never a quoted credential.
// Check all three numeric arguments, not just the identifier prefix.
static COLOR_CALL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^Color3\.(?:fromRGB|fromHSV|new)[ \t]*\([ \t]*(?:[0-9]+(?:\.[0-9]+)?[ \t]*,[ \t]*){2}[0-9]+(?:\.[0-9]+)?[ \t]*\)")
        .expect("fixed color expression")
});

/// True for text that carries a literal credential, not for code that merely handles one.
pub(crate) fn secret_line(line: &str) -> bool {
    KNOWN.is_match(line)
        || ASSIGNED.captures_iter(line).any(|c| {
            let value = &c[1];
            let start = c.get(1).unwrap().start();
            if value.starts_with("Color3.")
                && line[..start].trim_end().ends_with('=')
                && COLOR_CALL.is_match(&line[start..])
            {
                return false;
            }
            value.bytes().any(|b| b.is_ascii_digit())
                && value.bytes().any(|b| b.is_ascii_alphabetic())
        })
}

/// Replace credential lines and private-key blocks. The flag says whether anything was withheld.
pub(crate) fn redact(text: &str) -> (Cow<'_, str>, bool) {
    if !KNOWN.is_match(text) && !ASSIGNED.is_match(text) {
        return (Cow::Borrowed(text), false);
    }
    let (mut in_key, mut hit) = (false, false);
    let lines: Vec<_> = text
        .split('\n')
        .map(|line| {
            in_key |= line.contains("-----BEGIN ") && line.contains("PRIVATE KEY");
            let hide = in_key || secret_line(line);
            if line.contains("-----END ") {
                in_key = false;
            }
            hit |= hide;
            if hide { WITHHELD } else { line }
        })
        .collect();
    (Cow::Owned(lines.join("\n")), hit)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn color_expressions_and_literal_credentials() {
        for expr in ["SECRET=Color3.fromRGB(90,97,112)", "Token = Color3.fromHSV(0.1, 1, 0.7)"] {
            assert!(!redact(expr).1);
        }
        for literal in ["SECRET='Color3.fromRGB'", "SECRET=Color3.fromRGB1234",
            "SECRET=Color3.fromRGB(90,97,112), password='abcdefgh123456'",
            "SECRET=Color3.fromRGB(abc123,1,2)"] {
            assert!(redact(literal).1);
        }
    }

    #[test]
    fn literals_are_withheld_and_ordinary_code_is_not() {
        for bad in [
            "API_TOKEN=abcdefgh12345678",
            "  \"password\": \"hunter2hunter2\",",
            "Authorization: Bearer abc123def456ghi",
            "url = 'postgres://user:pa55word@db/x'",
            "x = \"ghp_0123456789abcdefABCD\"",
        ] {
            assert!(secret_line(bad), "{bad}");
        }
        for ok in [
            "token = os.environ.get(\"X\")",
            "def login(token: str, password: Optional[str]):",
            "checksum = \"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\"",
            "TOKEN_PATTERN = re.compile(r'a')",
            "see https://example.com/a:b@c",
        ] {
            assert!(!secret_line(ok), "{ok}");
        }
        let (text, hit) = redact("a\n-----BEGIN RSA PRIVATE KEY-----\nabc\n-----END RSA PRIVATE KEY-----\nb");
        assert!(hit && text.starts_with("a\n[") && text.ends_with("]\nb") && !text.contains("abc"));
    }
}
