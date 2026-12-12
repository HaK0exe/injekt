#![deny(unsafe_code)]

use crate::techniques::boolean::detector::{BooleanDetector, BooleanResult};
use regex::Regex;

#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct GraphqlResult {
    pub is_vulnerable: bool,
    pub confidence: f64,
    pub matched_pattern: Option<String>,
}

#[derive(Debug)]
pub struct GraphqlDetector {
    boolean: BooleanDetector,
}

impl Default for GraphqlDetector {
    fn default() -> Self {
        Self::new()
    }
}

impl GraphqlDetector {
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
    pub fn evaluate_error(&self, body: &str) -> GraphqlResult {
        let patterns: &[(&str, &str)] = &[
            (r"(?i)graphql", "graphql"),
            (r"(?i)sql", "sql"),
            (r"(?i)syntax", "syntax"),
            (r"(?i)exception", "exception"),
            (r"(?i)invalid", "invalid"),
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
                    return GraphqlResult {
                        is_vulnerable: true,
                        confidence: 0.8,
                        matched_pattern: Some((*name).to_owned()),
                    };
                }
            }
        }
        GraphqlResult {
            is_vulnerable: false,
            confidence: 0.0,
            matched_pattern: None,
        }
    }

    /// Error-channel verdict gated on a benign control response.
    ///
    /// A healthy endpoint without a `node` field answers the probe with a
    /// standard validation error (`Cannot query field "node" ...`,
    /// `GRAPHQL_VALIDATION_FAILED`), which matches the generic patterns
    /// above. The same control envelope with a benign value draws the
    /// identical error, so the *same* pattern firing on the control is
    /// not probe-specific and must not become a finding. A different
    /// pattern on the control (e.g. a validation error next to a SQL
    /// error on the probe) does not veto: the probe signal stands.
    #[must_use]
    pub fn evaluate_error_with_control(&self, body: &str, control_body: &str) -> GraphqlResult {
        let probe = self.evaluate_error(body);
        if probe.is_vulnerable {
            let control = self.evaluate_error(control_body);
            if control.is_vulnerable && control.matched_pattern == probe.matched_pattern {
                return GraphqlResult {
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
    ) -> GraphqlResult {
        let probe = self.evaluate_error(body);
        if probe.is_vulnerable && (control_status == 0 || ignore_codes.contains(&control_status)) {
            return GraphqlResult {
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

    const VALIDATION_ERROR: &str = r#"{"errors":[{"message":"Cannot query field \"node\" on type \"Query\".","extensions":{"code":"GRAPHQL_VALIDATION_FAILED"}}]}"#;

    #[test]
    fn validation_error_also_on_control_is_not_vuln() {
        let d = GraphqlDetector::new();
        // Regression: healthy endpoint without `node` was reported at 0.8.
        assert!(d.evaluate_error(VALIDATION_ERROR).is_vulnerable);
        let r = d.evaluate_error_with_control(VALIDATION_ERROR, VALIDATION_ERROR);
        assert!(!r.is_vulnerable, "{r:?}");
    }

    #[test]
    fn sql_error_with_validation_error_control_stays_vuln() {
        // Different patterns must not veto: probe draws a SQL error
        // (pattern `sql`), benign control draws a validation error
        // (pattern `graphql`) on a real but strict `node` field.
        let d = GraphqlDetector::new();
        let probe =
            r#"{"errors":[{"message":"You have an error in your SQL syntax; check the manual"}]}"#;
        assert_eq!(
            d.evaluate_error(probe).matched_pattern.as_deref(),
            Some("sql")
        );
        assert_eq!(
            d.evaluate_error(VALIDATION_ERROR)
                .matched_pattern
                .as_deref(),
            Some("graphql")
        );
        let r = d.evaluate_error_with_control(probe, VALIDATION_ERROR);
        assert!(r.is_vulnerable, "{r:?}");
        assert_eq!(r.confidence, 0.8);
    }

    #[test]
    fn failed_or_ignored_control_fails_closed() {
        let d = GraphqlDetector::new();
        let probe =
            r#"{"errors":[{"message":"You have an error in your SQL syntax; check the manual"}]}"#;
        // Control timeout: status 0, empty body. No 0.8 finding.
        let r = d.evaluate_error_with_control_status(probe, "", 0, &[]);
        assert!(!r.is_vulnerable, "{r:?}");
        assert_eq!(r.confidence, 0.0);
        // Control on an ignored status: body never evaluated, so it
        // neither vetoes via its pattern nor lets the finding through.
        let r = d.evaluate_error_with_control_status(probe, VALIDATION_ERROR, 403, &[403]);
        assert!(!r.is_vulnerable, "{r:?}");
        // Usable clean control: finding stands.
        let r = d.evaluate_error_with_control_status(probe, r#"{"data":{}}"#, 200, &[403]);
        assert!(r.is_vulnerable, "{r:?}");
    }

    #[test]
    fn sql_error_with_clean_control_stays_vuln() {
        let d = GraphqlDetector::new();
        let probe =
            r#"{"errors":[{"message":"You have an error in your SQL syntax; check the manual"}]}"#;
        let control = r#"{"data":{"node":{"id":"1"}}}"#;
        let r = d.evaluate_error_with_control(probe, control);
        assert!(r.is_vulnerable, "{r:?}");
        assert_eq!(r.confidence, 0.8);
    }
}
