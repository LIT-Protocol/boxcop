//! Narrow deterministic content classification, redaction, and metadata sanitization.

use percent_encoding::percent_decode_str;
use regex::Regex;
use std::sync::LazyLock;

static PRIVATE_KEY: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----[\s\S]*?(?:-----END (?:[A-Z0-9]+ )*PRIVATE KEY-----|$)").unwrap()
});
static SECRET_TOKEN: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\b(?:sk-(?:proj-)?[A-Za-z0-9_-]{12,}|gh[pousr]_[A-Za-z0-9]{16,}|github_pat_[A-Za-z0-9_]{16,}|AKIA[A-Z0-9]{16}|xox[baprs]-[A-Za-z0-9-]{12,})\b").unwrap()
});
static SECRET_ASSIGNMENT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)\b(?:aws_secret_access_key|aws_session_token|api[_ -]?key|access[_ -]?token|auth[_ -]?token|token|secret|password|passwd|authorization)["']?\s*[:=]\s*(?:"[^"\r\n]+"|'[^'\r\n]+'|(?:Bearer\s+)?[^\s;,]+)"#).unwrap()
});
static SSN: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\b\d{3}-\d{2}-\d{4}\b").unwrap());
static EMAIL: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b").unwrap());
static PHONE_CORE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?:\+1[ -]?)?\(?\d{3}\)?[ .-]\d{3}[ .-]\d{4}").unwrap());
static MEDICAL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)\b(?:patient\s+(?:record|name|id|diagnosis)|medical\s+(?:record|history|condition)|diagnosed\s+with|prescribed\s+(?:insulin|medication))\b|\bMRN\s*[:#=]?\s*\d{3,}\b",
    )
    .unwrap()
});
static CLINICAL_MARKERS: LazyLock<Vec<Regex>> = LazyLock::new(|| {
    [
        r"(?i)\b(?:DOB|date\s+of\s+birth)\b",
        r"(?i)\bDx\b",
        r"(?i)\bRx\b",
        r"(?i)\bMRN\b",
        r"(?i)\bICD-?10\b",
        r"(?i)\bdiagnosis\s*[:=]",
        r"(?i)\b(?:prescription|medication)s?\b",
        r"(?i)\bsymptoms?\b",
    ]
    .iter()
    .map(|p| Regex::new(p).unwrap())
    .collect()
});
static PATIENT_WORD: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?i)\bpatient\b").unwrap());
static PATIENT_CONTEXT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)\b(?:diagnosis|DOB|date\s+of\s+birth|MRN|prescription|medication|ICD-?10|symptom)\b",
    )
    .unwrap()
});
static HR: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)\b(?:employee\s+(?:salary|ssn|compensation)|performance\s+(?:review|improvement\s+plan)|personnel\s+(?:file|record)|confidential\s+(?:employee|payroll)|disciplinary\s+action|termination\s+letter|harassment\s+complaint)\b",
    )
    .unwrap()
});
static HR_EMPLOYEE_SALARY: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\bemployee\s+[^.!?\n]{1,100}\b(?:salary|compensation)\s*(?:of\s+|is\s+|[:=]\s*)?\$\s*\d").unwrap()
});
static SCHEME: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[a-zA-Z][a-zA-Z0-9+.-]*://").unwrap());
static OTP: LazyLock<Regex> = LazyLock::new(|| {
    let label = r"(?:one[- ]time(?:[A-Za-z -]{0,48})|sign[- ]?in |login |authentication |verification |security |MFA |2FA )code";
    let pat = format!(
        r"(?i)\b(?:{label})\s*(?:is\s*|[:=]\s*)?\d{{6,8}}\b|\b\d{{6,8}}\s+is\s+your\s+(?:{label})\b"
    );
    Regex::new(&pat).unwrap()
});
static BUSINESS_RESTRICTION: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b(?:confidential|board[- ]only|nonpublic|unannounced|embargoed|unreleased)\b")
        .unwrap()
});
static BUSINESS_DETAIL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b(?:acquisition|merger|takeover|offer|earnings|revenue forecast|financial results)\b").unwrap()
});
static BUSINESS_VALUE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\$\s*\d|\b\d+(?:\.\d+)?\s*(?:million|billion|percent)\b").unwrap()
});
static URL_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)(?:[a-zA-Z][a-zA-Z0-9+.-]*://|//)[^\s<>"']+|[^\s/:<>"']+:[^\s/<>"']+@[^\s<>"']+|[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}[/?#][^\s<>"']*"#).unwrap()
});
static CONTROL: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"[\x00-\x1f\x7f-\x9f]").unwrap());

static EQ_ONLY: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^[\w-]+[ \t]*={2,3}$").unwrap());
static JS_TYPE_CHECK: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^[\w-]+[ \t]*=[ \t]*typeof[ \t]+[A-Za-z_$][\w$]*[ \t]*={2,3}").unwrap()
});
static BEARER_REFERENCE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)^Authorization:\s*Bearer\s+\$(?:[A-Za-z_]\w*|\{[A-Za-z_]\w*\})(["'])$"#)
        .unwrap()
});
static BEARER_PREFIX: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?i)^Bearer\s+").unwrap());

fn is_digit_char(c: char) -> bool {
    c.is_numeric()
}

fn find_phones(text: &str) -> Vec<(usize, usize)> {
    let mut out = Vec::new();
    for m in PHONE_CORE.find_iter(text) {
        let before_ok = text[..m.start()]
            .chars()
            .next_back()
            .map(|c| !is_digit_char(c))
            .unwrap_or(true);
        let after_ok = text[m.end()..]
            .chars()
            .next()
            .map(|c| !is_digit_char(c))
            .unwrap_or(true);
        if before_ok && after_ok {
            out.push((m.start(), m.end()));
        }
    }
    out
}

fn replace_phones(text: &str, replacement: &str) -> String {
    let spans = find_phones(text);
    if spans.is_empty() {
        return text.to_string();
    }
    let mut out = String::with_capacity(text.len());
    let mut last = 0;
    for (start, end) in spans {
        out.push_str(&text[last..start]);
        out.push_str(replacement);
        last = end;
    }
    out.push_str(&text[last..]);
    out
}

pub fn restricted_business(text: &str) -> bool {
    text.split(['.', '!', '?', '\n']).any(|sentence| {
        sentence.chars().count() <= 500
            && BUSINESS_RESTRICTION.is_match(sentence)
            && BUSINESS_DETAIL.is_match(sentence)
            && BUSINESS_VALUE.is_match(sentence)
    })
}

fn redacted_assignment(matched: &str) -> bool {
    let Some((_, rhs)) = matched.split_once([':', '=']) else {
        return false;
    };
    let trimmed = rhs.trim().trim_matches(|c| c == '"' || c == '\'');
    let without_bearer = BEARER_PREFIX.replace(trimmed, "");
    let cleaned = without_bearer.trim_end_matches('.').to_ascii_lowercase();
    matches!(cleaned.as_str(), "[redacted]" | "<redacted>" | "[removed]")
}

fn literal_assignment(text: &str, m: regex::Match<'_>) -> bool {
    let matched = m.as_str();
    if EQ_ONLY.is_match(matched) {
        return false;
    }
    if JS_TYPE_CHECK.is_match(&text[m.start()..]) {
        return false;
    }
    if let Some(caps) = BEARER_REFERENCE.captures(matched) {
        if m.start() > 0 {
            if let Some(quote) = caps.get(1).map(|g| g.as_str()) {
                if text[..m.start()].ends_with(quote) {
                    return false;
                }
            }
        }
    }
    !redacted_assignment(matched)
}

pub fn classify(text: &str) -> Vec<String> {
    let mut labels = Vec::new();
    if PRIVATE_KEY.is_match(text) {
        labels.push("secret".to_string());
        labels.push("private-key".to_string());
    } else if SECRET_TOKEN.is_match(text)
        || SECRET_ASSIGNMENT
            .find_iter(text)
            .any(|m| literal_assignment(text, m))
        || OTP.is_match(text)
    {
        labels.push("secret".to_string());
    }
    if restricted_business(text) {
        labels.push("restricted-business".to_string());
    }
    if SSN.is_match(text) || EMAIL.is_match(text) || !find_phones(text).is_empty() {
        labels.push("pii".to_string());
    }
    if SSN.is_match(text) {
        labels.push("ssn".to_string());
    }
    let clinical_count = CLINICAL_MARKERS.iter().filter(|m| m.is_match(text)).count();
    if MEDICAL.is_match(text)
        || (PATIENT_WORD.is_match(text) && PATIENT_CONTEXT.is_match(text))
        || clinical_count >= 2
    {
        labels.push("medical".to_string());
    }
    if HR.is_match(text) || HR_EMPLOYEE_SALARY.is_match(text) {
        labels.push("hr-sensitive".to_string());
    }
    labels
}

pub fn redact(text: &str) -> String {
    let r = PRIVATE_KEY.replace_all(text, "[private key redacted]");
    let r = OTP.replace_all(&r, "[authentication code redacted]");
    let r = SECRET_ASSIGNMENT.replace_all(&r, "[credential redacted]");
    let r = SECRET_TOKEN.replace_all(&r, "[credential redacted]");
    let r = SSN.replace_all(&r, "[SSN redacted]");
    let r = EMAIL.replace_all(&r, "[email redacted]");
    replace_phones(&r, "[phone redacted]")
}

fn is_path_token(segment: &str) -> bool {
    if segment.len() < 16 {
        return false;
    }
    if !segment
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return false;
    }
    if segment.len() >= 32 {
        return true;
    }
    let has_alpha = segment.bytes().any(|b| b.is_ascii_alphabetic());
    let has_digit = segment.bytes().any(|b| b.is_ascii_digit());
    has_alpha && has_digit
}

fn parse_host_port(authority: &str) -> Result<(String, Option<u16>), ()> {
    if authority.is_empty() {
        return Err(());
    }
    // Strip any query/fragment attached directly to authority (no slash in URL).
    let authority = authority.split(['?', '#']).next().unwrap_or(authority);
    if authority.is_empty() {
        return Err(());
    }
    if let Some(rest) = authority.strip_prefix('[') {
        let Some((ipv6, tail)) = rest.split_once(']') else {
            return Err(());
        };
        if ipv6.is_empty() {
            return Err(());
        }
        // Validate IPv6 bracketed host.
        let host = ipv6.to_ascii_lowercase();
        let port = if tail.is_empty() {
            None
        } else if let Some(p) = tail.strip_prefix(':') {
            if p.is_empty() {
                None
            } else {
                Some(p.parse::<u16>().map_err(|_| ())?)
            }
        } else {
            return Err(());
        };
        Ok((format!("[{host}]"), port))
    } else {
        let (host, port) = if let Some((h, p)) = authority.rsplit_once(':') {
            if h.contains(':') {
                return Err(());
            }
            let port = if p.is_empty() {
                None
            } else {
                Some(p.parse::<u16>().map_err(|_| ())?)
            };
            (h, port)
        } else {
            (authority, None)
        };
        if host.is_empty() {
            return Err(());
        }
        Ok((host.to_ascii_lowercase(), port))
    }
}

fn safe_url(raw: &str) -> String {
    let prefix = SCHEME.find(raw).map(|m| m.as_str()).unwrap_or("");
    let body = if !prefix.is_empty() {
        &raw[prefix.len()..]
    } else {
        raw.strip_prefix("//").unwrap_or(raw)
    };
    let (authority_raw, path_raw) = match body.find('/') {
        Some(idx) => (&body[..idx], &body[idx..]),
        None => (body, ""),
    };
    // Remove through the last '@' BEFORE parsing authority.
    let authority = match authority_raw.rsplit_once('@') {
        Some((_, right)) => right,
        None => authority_raw,
    };
    let Ok((mut host, port)) = parse_host_port(authority) else {
        return "[URL omitted]".to_string();
    };
    if let Some(p) = port {
        host.push(':');
        host.push_str(&p.to_string());
    }
    // Drop ?query and #fragment from path.
    let clean_path = path_raw.split(['?', '#']).next().unwrap_or("");
    let safe_path = clean_path
        .split('/')
        .map(|segment| {
            let once = percent_decode_str(segment).decode_utf8_lossy().into_owned();
            let twice = percent_decode_str(&once).decode_utf8_lossy().into_owned();
            if is_path_token(&twice) {
                "[path-redacted]"
            } else {
                segment
            }
        })
        .collect::<Vec<_>>()
        .join("/");
    if !prefix.is_empty() {
        let scheme = prefix[..prefix.len() - 3].to_ascii_lowercase();
        format!("{scheme}://{host}{safe_path}")
    } else {
        format!("{host}{safe_path}")
    }
}

pub fn sanitize_metadata(text: &str, truncate: bool) -> String {
    let replaced = URL_RE.replace_all(text, |caps: &regex::Captures| safe_url(&caps[0]));
    let redacted = redact(&replaced);
    let cleaned = CONTROL.replace_all(&redacted, " ");
    if truncate {
        cleaned.chars().take(1024).collect()
    } else {
        cleaned.into_owned()
    }
}
