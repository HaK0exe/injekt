#![deny(unsafe_code)]

use serde::{Deserialize, Serialize};

/// Where a parameter lives.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[non_exhaustive]
pub enum ParameterLocation {
    Query,
    Body,
    Header(String),
    Cookie,
    /// URL path segment, by 0-based segment index
    /// (`/api/Products/1` → `Path(2)`). Only id-like segments are
    /// auto-collected (see [`collect_from_url_path`]).
    Path(usize),
}

impl core::fmt::Display for ParameterLocation {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Query => write!(f, "query"),
            Self::Body => write!(f, "body"),
            Self::Header(h) => write!(f, "header:{h}"),
            Self::Cookie => write!(f, "cookie"),
            Self::Path(index) => write!(f, "path:{index}"),
        }
    }
}

/// Single injectable parameter with original value preserved.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct TargetParameter {
    pub name: String,
    pub location: ParameterLocation,
    pub original_value: String,
}

impl TargetParameter {
    #[must_use]
    pub fn new(
        name: impl Into<String>,
        location: ParameterLocation,
        original_value: impl Into<String>,
    ) -> Self {
        Self {
            name: name.into(),
            location,
            original_value: original_value.into(),
        }
    }

    /// Unique key for reporting.
    #[must_use]
    pub fn key(&self) -> String {
        format!("{}@{}", self.name, self.location)
    }
}

/// Collect all parameter locations from URL + body + headers (helper).
#[must_use]
pub fn collect_from_url_query(url: &crate::target::url::TargetUrl) -> Vec<TargetParameter> {
    url.query_params()
        .into_iter()
        .map(|(k, v)| TargetParameter::new(k, ParameterLocation::Query, v))
        .collect()
}

/// Collect id-like URL path segments as injectable parameters.
///
/// REST routes carry the identifier in the path (`/api/Products/1`,
/// `/rest/track-order/5267-1234`); without this they were invisible to
/// `-p` selection and to the default scan. Only id-like segments are
/// collected — pure numbers, UUIDs, long hex, numeric groups
/// (`5267-1234`) and digit-dominant slugs — never static route words,
/// so existing scans do not explode in request count. Version
/// segments (`v2`), known technical words (`oauth2`, `sha256`,
/// `utf8`, …) and ISO dates (`2026-12-12`) are static.
///
/// Naming convention (stable, `-p` matching is case-insensitive): the
/// previous segment, lowercased, `-` → `_`, singularized by dropping a
/// trailing `s` (`Products` → `product_id`, `track-order` →
/// `track_order_id`); when there is no usable previous segment the name
/// is `path_<index>`. Every path param is also selectable as
/// `path:<index>` and by its full key (`product_id@path:2`).
#[must_use]
pub fn collect_from_url_path(url: &crate::target::url::TargetUrl) -> Vec<TargetParameter> {
    let segments: Vec<&str> = url
        .inner()
        .path_segments()
        .map_or_else(Vec::new, Iterator::collect);
    let mut out = Vec::new();
    for (index, segment) in segments.iter().enumerate() {
        if segment.is_empty() || !is_id_like_segment(segment) {
            continue;
        }
        let name = index
            .checked_sub(1)
            .and_then(|prev| segments.get(prev))
            .and_then(|prev| path_param_name(prev))
            .unwrap_or_else(|| format!("path_{index}"));
        out.push(TargetParameter::new(
            name,
            ParameterLocation::Path(index),
            (*segment).to_owned(),
        ));
    }
    out
}

/// `Products` → `product_id`; `None` when the previous segment is not a
/// usable resource word (empty, id-like itself, or punctuation only).
fn path_param_name(previous: &str) -> Option<String> {
    if previous.is_empty() || is_id_like_segment(previous) {
        return None;
    }
    let mut base: String = previous
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_lowercase()
            } else {
                '_'
            }
        })
        .collect();
    while base.starts_with('_') {
        base.remove(0);
    }
    while base.ends_with('_') {
        base.pop();
    }
    if base.is_empty() || !base.chars().next().is_some_and(|c| c.is_ascii_alphabetic()) {
        return None;
    }
    // Naive singularization: `products` → `product`, `categories` →
    // `category`; `status`/`class` keep their final `s` (`ss`/`us`),
    // and uncountables (`series`, `news`, `analysis`) are left alone
    // instead of becoming `sery`/`new`/`analysi`.
    if matches!(base.as_str(), "series" | "news" | "analysis") {
        // keep as-is
    } else if let Some(stem) = base.strip_suffix("ies") {
        base = format!("{stem}y");
    } else if base.len() > 3
        && base.ends_with('s')
        && !base.ends_with("ss")
        && !base.ends_with("us")
    {
        base.pop();
    }
    Some(format!("{base}_id"))
}

/// Static technical route words that carry a digit but are never ids.
/// Short, documented list; extend only with equally unambiguous words.
const STATIC_TECH_SEGMENTS: &[&str] = &[
    "oauth2", "sha1", "sha224", "sha256", "sha384", "sha512", "md5", "utf8", "utf16", "html5",
    "css3", "base64", "base32", "2fa", "http2", "http3", "ipv4", "ipv6",
];

/// ISO calendar date `YYYY-MM-DD` (plausible month/day): a blog/archive
/// route segment, not an identifier.
fn is_iso_date_segment(segment: &str) -> bool {
    let groups: Vec<&str> = segment.split('-').collect();
    if groups.len() != 3
        || groups[0].len() != 4
        || groups[1].len() != 2
        || groups[2].len() != 2
        || !groups.iter().all(|g| g.bytes().all(|b| b.is_ascii_digit()))
    {
        return false;
    }
    let month: u32 = groups[1].parse().unwrap_or(0);
    let day: u32 = groups[2].parse().unwrap_or(0);
    (1..=12).contains(&month) && (1..=31).contains(&day)
}

/// Id-like path segment: pure number, UUID, long hex (≥16), numeric
/// groups (`5267-1234`), or a digit-dominant slug (more digits than
/// letters, e.g. `1234abc`). Static words, version segments (`v2`),
/// known technical words (`oauth2`, `sha256`, `utf8`, `html5`,
/// `base64`, `2fa`, …) and ISO dates (`2026-12-12`) are not id-like:
/// collecting them would launch the full technique battery on static
/// routes and explode the request count of existing scans.
#[must_use]
pub fn is_id_like_segment(segment: &str) -> bool {
    if segment.is_empty() {
        return false;
    }
    if segment.bytes().all(|b| b.is_ascii_digit()) {
        return true;
    }
    // Version segment (`v1`, `v2`, …): static route, never an id.
    if segment.len() <= 4
        && segment.starts_with(['v', 'V'])
        && segment[1..].bytes().all(|b| b.is_ascii_digit())
    {
        return false;
    }
    if STATIC_TECH_SEGMENTS.contains(&segment.to_ascii_lowercase().as_str()) {
        return false;
    }
    if is_iso_date_segment(segment) {
        return false;
    }
    // UUID: 8-4-4-4-12 hex groups.
    let groups: Vec<&str> = segment.split('-').collect();
    if groups.len() == 5
        && groups
            .iter()
            .zip([8_usize, 4, 4, 4, 12])
            .all(|(g, len)| g.len() == len && g.bytes().all(|b| b.is_ascii_hexdigit()))
    {
        return true;
    }
    // Long hex token (object ids, hashes).
    if segment.len() >= 16 && segment.bytes().all(|b| b.is_ascii_hexdigit()) {
        return true;
    }
    // Slug: alphanumerics plus `-`/`_` only (dotted filenames like
    // `report2024.pdf` stay static).
    if segment.len() < 3
        || !segment
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return false;
    }
    // Numeric groups separated by `-`/`_` (`5267-1234`): every group
    // pure digits, at least two groups.
    let num_groups: Vec<&str> = segment.split(['-', '_']).collect();
    if num_groups.len() >= 2
        && num_groups
            .iter()
            .all(|g| !g.is_empty() && g.bytes().all(|b| b.is_ascii_digit()))
    {
        return true;
    }
    // Digit-dominant slug: strictly more digits than letters among the
    // alphanumerics (`1234abc`). Letter-dominant words with a digit
    // (`oauth2`-shaped, `order42`, `abc123def`) are static routes.
    let digits = segment.bytes().filter(u8::is_ascii_digit).count();
    let letters = segment.bytes().filter(u8::is_ascii_alphabetic).count();
    digits > letters && letters > 0
}

#[must_use]
pub fn collect_from_body(body: &str) -> Vec<TargetParameter> {
    collect_from_body_with_ct(body, None)
}

/// Same as [`collect_from_body`] but routed by `Content-Type` (JSON / XML /
// multipart) instead of body shape alone. Keeps the old top-level JSON
/// fast path for backwards compatibility, then falls back to the structured
/// helpers (`json_paths` for nested JSON, `xml_tags` for XML/SOAP,
/// multipart field names).
#[must_use]
pub fn collect_from_body_with_ct(body: &str, content_type: Option<&str>) -> Vec<TargetParameter> {
    if body.is_empty() {
        return Vec::new();
    }
    let kind = crate::target::structured::sniff_kind(content_type, body);
    match kind {
        crate::target::structured::StructuredKind::Json => {
            // Nested JSON: `json:/a/0/b` paths (round-trip via `inject_json_path`).
            // Top-level keys keep their bare names (`a`, not `json:/a`) for
            // backwards compatibility (`-p a`, existing tests); deeper paths
            // stay prefixed so `inject_json_path` can round-trip them.
            let paths = crate::target::structured::json_paths(body);
            if !paths.is_empty() {
                return paths
                    .into_iter()
                    .map(|(k, v)| {
                        let name = k
                            .strip_prefix("json:/")
                            .filter(|rest| !rest.is_empty() && !rest.contains('/'))
                            .map_or(k.clone(), |bare| {
                                // Unescape `~1`/`~0` for display parity with old keys.
                                bare.replace("~1", "/").replace("~0", "~")
                            });
                        TargetParameter::new(name, ParameterLocation::Body, v)
                    })
                    .collect();
            }
            // Fall through to form parsing for non-object JSON (e.g. root array).
        }
        crate::target::structured::StructuredKind::Xml => {
            let tags = crate::target::structured::xml_tags(body);
            if !tags.is_empty() {
                return tags
                    .into_iter()
                    .map(|(k, v)| TargetParameter::new(k, ParameterLocation::Body, v))
                    .collect();
            }
            return Vec::new();
        }
        crate::target::structured::StructuredKind::Form => {
            // Multipart: extract `name="field"` parts as body params.
            if content_type
                .is_some_and(|ct| ct.to_ascii_lowercase().contains("multipart/form-data"))
                || looks_multipart(body)
            {
                let parts = multipart_field_names(body);
                if !parts.is_empty() {
                    return parts
                        .into_iter()
                        .map(|(k, v)| TargetParameter::new(k, ParameterLocation::Body, v))
                        .collect();
                }
            }
        }
    }
    let trimmed = body.trim();
    // JSON bodies (`--data '{"a":1}'`): expose top-level keys as body params.
    // Urlencoded parsing would otherwise yield a single aberrant `{"a":1}` key.
    if trimmed.starts_with('{')
        && trimmed.ends_with('}')
        && let Ok(value) = serde_json::from_str::<serde_json::Value>(trimmed)
        && let Some(obj) = value.as_object()
    {
        return obj
            .iter()
            .map(|(k, v)| {
                let s = match v {
                    serde_json::Value::String(s) => s.clone(),
                    serde_json::Value::Null => String::new(),
                    _ => v.to_string(),
                };
                TargetParameter::new(k.clone(), ParameterLocation::Body, s)
            })
            .collect();
    }
    url::form_urlencoded::parse(body.as_bytes())
        .map(|(k, v)| TargetParameter::new(k.into_owned(), ParameterLocation::Body, v.into_owned()))
        .collect()
}

/// Heuristic: `--` boundary lines + `Content-Disposition` without needing the
/// `Content-Type` header (raw files sometimes drop it).
fn looks_multipart(body: &str) -> bool {
    body.contains("Content-Disposition:") && body.contains("name=\"")
}

/// Minimal multipart field scan: `name="field"` → value = first line after
/// the blank line following the part headers (truncated to 512 chars).
/// Pure, never panics, caps at 500 pairs like the structured helpers.
fn multipart_field_names(body: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for (idx, part) in body.split("Content-Disposition:").enumerate() {
        if idx == 0 {
            continue;
        }
        if out.len() >= crate::target::structured::MAX_STRUCTURED_PAIRS {
            break;
        }
        let Some(name_start) = part.find("name=\"") else {
            continue;
        };
        let rest = &part[name_start + 6..];
        let Some(name_end) = rest.find('"') else {
            continue;
        };
        let name = &rest[..name_end];
        if name.is_empty() {
            continue;
        }
        // Value: after the part-header blank line (`\n\n` or `\r\n\r\n`).
        let value = part
            .find("\r\n\r\n")
            .map(|i| &part[i + 4..])
            .or_else(|| part.find("\n\n").map(|i| &part[i + 2..]))
            .map(|v| {
                let line = v.lines().next().unwrap_or_default();
                line.chars().take(512).collect::<String>()
            })
            .unwrap_or_default();
        out.push((name.to_owned(), value));
    }
    out
}

#[must_use]
pub fn collect_from_raw_request(
    req: &crate::target::raw_request::RawRequest,
) -> Vec<TargetParameter> {
    let mut out = Vec::new();
    if let Some(body) = &req.body {
        out.extend(collect_from_body_with_ct(body, req.content_type()));
    }
    // `Cookie` pairs become Cookie params (`--cookies` merges into the same
    // header via `merged_raw_request`, so CLI cookies are covered too).
    if let Some(cookie) = req.headers.get("cookie") {
        for part in cookie.split(';') {
            if let Some((k, v)) = part.trim().split_once('=') {
                let name = k.trim();
                if !name.is_empty() {
                    out.push(TargetParameter::new(
                        name.to_owned(),
                        ParameterLocation::Cookie,
                        v.trim().to_owned(),
                    ));
                }
            }
        }
    }
    // Headers as injectable params (`--headers` merges here as well).
    // Transport + secret headers are never fuzzed: `host`/`content-length`
    // would break framing, `authorization`/`proxy-authorization` would spray
    // credentials across hundreds of probes (OPSEC). Everything else —
    // `user-agent`, `referer`, `x-forwarded-for`, custom `x-*` — is fair
    // game (sqlmap tests UA/Referer at level 3; ghauri claims header inj).
    for (k, v) in &req.headers {
        if is_nontestable_header(k) {
            continue;
        }
        out.push(TargetParameter::new(
            k.clone(),
            ParameterLocation::Header(k.clone()),
            v.clone(),
        ));
    }
    out
}

/// Headers excluded from auto-discovery (framing breakage or secret spray).
/// Compared case-insensitively: `RawRequest::parse` lowercases keys, but
/// synthetic raws may carry any case.
#[must_use]
pub fn is_nontestable_header(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "host"
            | "content-length"
            | "content-type"
            | "connection"
            | "transfer-encoding"
            | "authorization"
            | "proxy-authorization"
            | "cookie"
            | "accept"
            | "accept-encoding"
    )
}

/// Emplacements exotiques souvent oubliés : `User-Agent`, `Referer` et
/// `X-Forwarded-For` (plus `X-Real-IP` en bonus) sont parfois loggés
/// directement en base sans sanitisation → second-order via header.
///
/// Ces synthétiques ne sont ajoutés qu'à partir du `--level 2` (comportement
/// L1 byte-identique : aucune requête extra par défaut) quand le header
/// correspondant est absent des params déjà collectés (comparaison
/// insensible à la casse). Valeur d'origine bénigne (`injekt`), jamais
/// loggée en clair dans les findings (seul le nom `header:<Nom>` apparaît).
pub const EXOTIC_HEADERS: &[&str] = &["User-Agent", "Referer", "X-Forwarded-For", "X-Real-IP"];

/// Complète `existing` avec les [`EXOTIC_HEADERS`] manquants (comparaison
/// insensible à la casse sur les params `Header`). Pure, jamais de doublon.
#[must_use]
pub fn synthetic_exotic_headers(existing: &[TargetParameter]) -> Vec<TargetParameter> {
    let mut out = Vec::new();
    for name in EXOTIC_HEADERS {
        let present = existing.iter().any(|p| match &p.location {
            ParameterLocation::Header(h) => h.eq_ignore_ascii_case(name),
            _ => false,
        });
        if !present {
            out.push(TargetParameter::new(
                (*name).to_owned(),
                ParameterLocation::Header((*name).to_owned()),
                "injekt",
            ));
        }
    }
    out
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn raw_with(
        headers: &[(&str, &str)],
        body: Option<&str>,
    ) -> crate::target::raw_request::RawRequest {
        crate::target::raw_request::RawRequest {
            method: "GET".to_owned(),
            path: "/".to_owned(),
            headers: headers
                .iter()
                .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                .collect::<HashMap<_, _>>(),
            body: body.map(str::to_owned),
            http_version: "HTTP/1.1".to_owned(),
        }
    }

    fn url(input: &str) -> crate::target::url::TargetUrl {
        crate::target::url::TargetUrl::parse(input, true).expect("url")
    }

    #[test]
    fn collects_numeric_path_segment_named_after_resource() {
        let params = collect_from_url_path(&url("http://127.0.0.1/api/Products/1"));
        assert_eq!(params.len(), 1, "got {params:?}");
        assert_eq!(params[0].name, "product_id");
        assert_eq!(params[0].location, ParameterLocation::Path(2));
        assert_eq!(params[0].original_value, "1");
        assert_eq!(params[0].key(), "product_id@path:2");
    }

    #[test]
    fn collects_uuid_and_digit_slug_path_segments() {
        let params = collect_from_url_path(&url(
            "http://127.0.0.1/users/550e8400-e29b-41d4-a716-446655440000",
        ));
        assert_eq!(params.len(), 1, "got {params:?}");
        assert_eq!(params[0].name, "user_id");
        let params = collect_from_url_path(&url("http://127.0.0.1/rest/track-order/5267-1234"));
        assert_eq!(params.len(), 1, "got {params:?}");
        assert_eq!(params[0].name, "track_order_id");
        assert_eq!(params[0].location, ParameterLocation::Path(2));
    }

    #[test]
    fn static_route_segments_are_not_collected() {
        for input in [
            "http://127.0.0.1/api/v2/users",
            "http://127.0.0.1/rest/products/search",
            "http://127.0.0.1/files/report2024.pdf",
            "http://127.0.0.1/oauth2/callback",
            "http://127.0.0.1/blog/2026-12-12/hello",
            "http://127.0.0.1/api/sha256/utf8/html5",
            "http://127.0.0.1/auth/2fa/base64",
            "http://127.0.0.1/",
        ] {
            assert!(
                collect_from_url_path(&url(input)).is_empty(),
                "static route collected: {input}"
            );
        }
    }

    #[test]
    fn digit_dominant_slug_collected_letter_dominant_not() {
        assert!(is_id_like_segment("5267-1234"));
        assert!(is_id_like_segment("1234abc"));
        assert!(!is_id_like_segment("oauth2"));
        assert!(!is_id_like_segment("sha256"));
        assert!(!is_id_like_segment("2026-12-12"));
        assert!(!is_id_like_segment("order42"));
        assert!(!is_id_like_segment("abc123def"));
    }

    #[test]
    fn uncountable_resource_names_keep_their_s() {
        for (input, name) in [
            ("http://127.0.0.1/series/1", "series_id"),
            ("http://127.0.0.1/news/1", "news_id"),
            ("http://127.0.0.1/analysis/1", "analysis_id"),
        ] {
            let params = collect_from_url_path(&url(input));
            assert_eq!(params.len(), 1, "got {params:?}");
            assert_eq!(params[0].name, name);
        }
    }

    #[test]
    fn collects_cookie_pairs() {
        let req = raw_with(&[("cookie", "sess=1; theme=dark")], None);
        let params = collect_from_raw_request(&req);
        let cookies: Vec<_> = params
            .iter()
            .filter(|p| p.location == ParameterLocation::Cookie)
            .collect();
        assert_eq!(cookies.len(), 2);
        assert!(
            cookies
                .iter()
                .any(|p| p.name == "sess" && p.original_value == "1")
        );
    }

    #[test]
    fn collects_testable_headers_skips_denylist() {
        let req = raw_with(
            &[
                ("host", "x"),
                ("authorization", "Bearer secret"),
                ("content-type", "application/json"),
                ("x-user-id", "1"),
                ("user-agent", "bench"),
            ],
            None,
        );
        let params = collect_from_raw_request(&req);
        let headers: Vec<_> = params
            .iter()
            .filter_map(|p| match &p.location {
                ParameterLocation::Header(h) => Some(h.clone()),
                _ => None,
            })
            .collect();
        assert!(headers.contains(&"x-user-id".to_owned()), "got {headers:?}");
        assert!(
            headers.contains(&"user-agent".to_owned()),
            "got {headers:?}"
        );
        assert!(
            !headers.iter().any(|h| h == "authorization"),
            "secret spray: {headers:?}"
        );
        assert!(!headers.iter().any(|h| h == "host"), "got {headers:?}");
    }

    #[test]
    fn denylist_is_case_insensitive() {
        assert!(is_nontestable_header("Authorization"));
        assert!(is_nontestable_header("CONTENT-TYPE"));
        assert!(!is_nontestable_header("x-user-id"));
    }

    #[test]
    fn exotic_headers_cover_ua_referer_xff() {
        assert!(EXOTIC_HEADERS.contains(&"User-Agent"));
        assert!(EXOTIC_HEADERS.contains(&"Referer"));
        assert!(EXOTIC_HEADERS.contains(&"X-Forwarded-For"));
    }

    #[test]
    fn synthetic_exotic_skips_present_case_insensitive() {
        let existing = vec![TargetParameter::new(
            "user-agent",
            ParameterLocation::Header("user-agent".to_owned()),
            "bench",
        )];
        let synth = synthetic_exotic_headers(&existing);
        assert!(
            !synth
                .iter()
                .any(|p| p.name.eq_ignore_ascii_case("user-agent")),
            "got {synth:?}"
        );
        assert!(
            synth.iter().any(|p| p.name == "X-Forwarded-For"),
            "got {synth:?}"
        );
        assert_eq!(synth.len(), EXOTIC_HEADERS.len() - 1);
    }

    #[test]
    fn synthetic_exotic_empty_gives_all() {
        let synth = synthetic_exotic_headers(&[]);
        assert_eq!(synth.len(), EXOTIC_HEADERS.len());
        for p in &synth {
            assert!(matches!(p.location, ParameterLocation::Header(_)));
        }
    }
}
