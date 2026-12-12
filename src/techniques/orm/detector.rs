#![deny(unsafe_code)]

use crate::techniques::boolean::detector::{BooleanDetector, BooleanResult};
use regex::Regex;

#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct OrmResult {
    pub is_vulnerable: bool,
    pub confidence: f64,
    pub matched_pattern: Option<String>,
}

#[derive(Debug)]
pub struct OrmDetector {
    boolean: BooleanDetector,
}

impl Default for OrmDetector {
    fn default() -> Self {
        Self::new()
    }
}

impl OrmDetector {
    #[must_use]
    pub fn new() -> Self {
        Self {
            boolean: BooleanDetector::new(),
        }
    }

    #[must_use]
    #[allow(clippy::too_many_arguments)]
    pub fn evaluate_boolean_with_match_ratio(
        &self,
        baseline_body: &str,
        true_body: &str,
        false_body: &str,
        baseline_ms: f64,
        true_ms: f64,
        false_ms: f64,
        match_ratio: Option<f64>,
    ) -> BooleanResult {
        self.boolean.evaluate_with_match_ratio(
            baseline_body,
            true_body,
            false_body,
            baseline_ms,
            true_ms,
            false_ms,
            match_ratio,
        )
    }

    #[must_use]
    pub fn evaluate_error(&self, body: &str) -> OrmResult {
        let patterns: &[(&str, &str)] = &[
            (r"(?i)hibernate", "hibernate"),
            (r"(?i)prisma", "prisma"),
            (r"(?i)django", "django"),
            (r"(?i)sqlalchemy", "sqlalchemy"),
            (r"(?i)sequelize", "sequelize"),
            (r"(?i)typeorm", "typeorm"),
            (r"(?i)knex", "knex"),
            (r"(?i)raw query", "raw_query"),
            (r"(?i)sql syntax", "sql_syntax"),
            (r"(?i)exception", "exception"),
        ];
        for (pattern, name) in patterns {
            if let Ok(re) = Regex::new(pattern)
                && re.is_match(body)
            {
                let lowered = body.to_ascii_lowercase();
                if lowered.contains("error")
                    || lowered.contains("exception")
                    || lowered.contains("invalid")
                    || lowered.contains("syntax")
                {
                    return OrmResult {
                        is_vulnerable: true,
                        confidence: 0.8,
                        matched_pattern: Some((*name).to_owned()),
                    };
                }
            }
        }
        OrmResult {
            is_vulnerable: false,
            confidence: 0.0,
            matched_pattern: None,
        }
    }

    /// Error-channel verdict gated on a junk control response.
    ///
    /// A healthy app that leaks its ORM name in validation errors (e.g.
    /// Prisma rejecting a non-Int id) matches the vendor patterns for
    /// *any* malformed value, SQL syntax or not. A junk control value
    /// with no SQL syntax draws the identical error, so a pattern that
    /// also fires on the control is not probe-specific and must not
    /// become a finding.
    #[must_use]
    pub fn evaluate_error_with_control(&self, body: &str, control_body: &str) -> OrmResult {
        let probe = self.evaluate_error(body);
        if probe.is_vulnerable {
            let control = self.evaluate_error(control_body);
            if control.is_vulnerable && control.matched_pattern == probe.matched_pattern {
                return OrmResult {
                    is_vulnerable: false,
                    confidence: 0.0,
                    matched_pattern: None,
                };
            }
        }
        probe
    }

    /// Status-aware variant: fail closed when the control request did
    /// not produce a usable response.
    ///
    /// A control that times out / errors (`status == 0`, empty body) or
    /// lands on an ignored status (e.g. a WAF 403 in `ignore_codes`)
    /// proves nothing about the probe: keeping the 0.8 finding would
    /// reintroduce the false positive the control exists to gate, and
    /// evaluating an ignored body could veto a true positive. The
    /// error-channel verdict is dropped instead of emitted.
    #[must_use]
    pub fn evaluate_error_with_control_status(
        &self,
        body: &str,
        control_body: &str,
        control_status: u16,
        ignore_codes: &[u16],
    ) -> OrmResult {
        let probe = self.evaluate_error(body);
        if probe.is_vulnerable && (control_status == 0 || ignore_codes.contains(&control_status)) {
            return OrmResult {
                is_vulnerable: false,
                confidence: 0.0,
                matched_pattern: None,
            };
        }
        self.evaluate_error_with_control(body, control_body)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PRISMA_VALIDATION: &str = r#"{"statusCode":400,"message":"Invalid `prisma.user.findUnique()` invocation: Argument `id`: Invalid value provided. Expected Int, provided String.","error":"Bad Request"}"#;

    #[test]
    fn vendor_validation_error_also_on_control_is_not_vuln() {
        let d = OrmDetector::new();
        // Regression: healthy Prisma app was reported at 0.8.
        assert!(d.evaluate_error(PRISMA_VALIDATION).is_vulnerable);
        let r = d.evaluate_error_with_control(PRISMA_VALIDATION, PRISMA_VALIDATION);
        assert!(!r.is_vulnerable, "{r:?}");
    }

    #[test]
    fn sql_error_with_vendor_validation_control_stays_vuln() {
        // Different patterns must not veto: probe draws a SQL syntax
        // error (pattern `sql_syntax`), junk control draws the Prisma
        // validation error (pattern `prisma`).
        let d = OrmDetector::new();
        let probe = "error: you have an error in your sql syntax near extractvalue";
        assert_eq!(
            d.evaluate_error(probe).matched_pattern.as_deref(),
            Some("sql_syntax")
        );
        assert_eq!(
            d.evaluate_error(PRISMA_VALIDATION)
                .matched_pattern
                .as_deref(),
            Some("prisma")
        );
        let r = d.evaluate_error_with_control(probe, PRISMA_VALIDATION);
        assert!(r.is_vulnerable, "{r:?}");
        assert_eq!(r.confidence, 0.8);
    }

    #[test]
    fn failed_or_ignored_control_fails_closed() {
        let d = OrmDetector::new();
        let probe = "error: you have an error in your sql syntax near extractvalue";
        // Control timeout: status 0, empty body. No 0.8 finding.
        let r = d.evaluate_error_with_control_status(probe, "", 0, &[]);
        assert!(!r.is_vulnerable, "{r:?}");
        assert_eq!(r.confidence, 0.0);
        // Control on an ignored status: body never evaluated, so it
        // neither vetoes via its pattern nor lets the finding through.
        let r = d.evaluate_error_with_control_status(probe, PRISMA_VALIDATION, 403, &[403]);
        assert!(!r.is_vulnerable, "{r:?}");
        // Usable clean control: finding stands.
        let r = d.evaluate_error_with_control_status(probe, r#"{"data":{}}"#, 200, &[403]);
        assert!(r.is_vulnerable, "{r:?}");
    }

    #[test]
    fn orm_sql_error_with_clean_control_stays_vuln() {
        let d = OrmDetector::new();
        let probe = "prisma error: raw query failed, sql syntax error near extractvalue";
        let control = r#"{"data":{"id":1,"name":"alice"}}"#;
        let r = d.evaluate_error_with_control(probe, control);
        assert!(r.is_vulnerable, "{r:?}");
        assert_eq!(r.confidence, 0.8);
    }
}
