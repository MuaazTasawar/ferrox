//! Turns a baseline/protected [`Metrics`] pair into a transparent scorecard.
//!
//! The score is a deliberately simple, explainable 0-100: it is a red-team
//! *sanity signal* ("did the protection measurably change the binary, and are
//! the secrets gone?"), not a claim of cryptographic strength. Every dimension
//! reports its own inputs so a reader can see exactly why it scored as it did.

use serde::Serialize;

use crate::metrics::Metrics;

/// Points a dimension can contribute. They sum to 100.
const SECRET_WEIGHT: u32 = 40;
const BLOCK_WEIGHT: u32 = 30;
const COMPLEXITY_WEIGHT: u32 = 30;

/// Ratio at which control-flow/complexity inflation earns full marks (3x the
/// baseline). Chosen as a plain, defensible target, not tuned to any sample.
const INFLATION_TARGET: f64 = 3.0;

/// Overall verdict bucket.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum Verdict {
    Strong,
    Moderate,
    Weak,
    Minimal,
}

impl Verdict {
    pub fn as_str(self) -> &'static str {
        match self {
            Verdict::Strong => "STRONG",
            Verdict::Moderate => "MODERATE",
            Verdict::Weak => "WEAK",
            Verdict::Minimal => "MINIMAL",
        }
    }

    fn from_score(score: u32) -> Verdict {
        match score {
            75..=u32::MAX => Verdict::Strong,
            50..=74 => Verdict::Moderate,
            25..=49 => Verdict::Weak,
            _ => Verdict::Minimal,
        }
    }
}

/// One scored axis of the comparison.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Dimension {
    pub name: String,
    pub baseline: f64,
    pub protected: f64,
    pub ratio: f64,
    pub points: u32,
    pub max_points: u32,
}

/// The full comparison result.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Scorecard {
    pub dimensions: Vec<Dimension>,
    /// Secrets that were visible in the baseline but not in the protected build.
    pub secrets_hidden: Vec<String>,
    /// Secrets still visible in the protected build -- a hard failure.
    pub secrets_leaked: Vec<String>,
    /// Protected binary size / baseline binary size (informational).
    pub size_overhead_ratio: f64,
    pub score: u32,
    pub verdict: Verdict,
}

/// `p / b`, treating a zero baseline as "no signal" (ratio 1.0) rather than a
/// division by zero.
fn ratio(protected: f64, baseline: f64) -> f64 {
    if baseline == 0.0 {
        1.0
    } else {
        protected / baseline
    }
}

/// Maps an inflation ratio (>= 1 means the protected build grew) to a fraction
/// of this dimension's points, full at [`INFLATION_TARGET`].
fn inflation_fraction(ratio: f64) -> f64 {
    ((ratio - 1.0) / (INFLATION_TARGET - 1.0)).clamp(0.0, 1.0)
}

fn points(weight: u32, fraction: f64) -> u32 {
    (weight as f64 * fraction).round() as u32
}

/// Scores `protected` against `baseline`. `secrets` are cleartext strings the
/// caller expects to be hidden (e.g. the literals passed to `enc!`); each one
/// present in the baseline must be absent from the protected build.
pub fn score(baseline: &Metrics, protected: &Metrics, secrets: &[String]) -> Scorecard {
    // --- Secret protection ---
    let mut secrets_hidden = Vec::new();
    let mut secrets_leaked = Vec::new();
    let mut baseline_present = 0u32;
    for secret in secrets {
        if baseline.exposes(secret) {
            baseline_present += 1;
            if protected.exposes(secret) {
                secrets_leaked.push(secret.clone());
            } else {
                secrets_hidden.push(secret.clone());
            }
        } else if protected.exposes(secret) {
            // Not in the baseline but somehow in the protected build: still a leak.
            secrets_leaked.push(secret.clone());
        }
    }

    let secret_fraction = if baseline_present > 0 {
        secrets_hidden.len() as f64 / baseline_present as f64
    } else {
        // No named secrets to track: fall back to overall visible-string
        // reduction as a proxy for Layer 1 string encryption.
        let b = baseline.num_strings as f64;
        let p = protected.num_strings as f64;
        if b == 0.0 {
            0.0
        } else {
            (1.0 - p / b).clamp(0.0, 1.0)
        }
    };
    let secret_points = points(SECRET_WEIGHT, secret_fraction);

    // --- Control-flow inflation ---
    let block_ratio = ratio(
        protected.total_basic_blocks as f64,
        baseline.total_basic_blocks as f64,
    );
    let block_points = points(BLOCK_WEIGHT, inflation_fraction(block_ratio));

    // --- Cyclomatic complexity inflation ---
    let complexity_ratio = ratio(
        protected.total_cyclomatic as f64,
        baseline.total_cyclomatic as f64,
    );
    let complexity_points = points(COMPLEXITY_WEIGHT, inflation_fraction(complexity_ratio));

    let dimensions = vec![
        Dimension {
            name: "secret protection".to_string(),
            baseline: baseline_present as f64,
            protected: secrets_leaked.len() as f64,
            ratio: secret_fraction,
            points: secret_points,
            max_points: SECRET_WEIGHT,
        },
        Dimension {
            name: "basic-block inflation".to_string(),
            baseline: baseline.total_basic_blocks as f64,
            protected: protected.total_basic_blocks as f64,
            ratio: block_ratio,
            points: block_points,
            max_points: BLOCK_WEIGHT,
        },
        Dimension {
            name: "cyclomatic inflation".to_string(),
            baseline: baseline.total_cyclomatic as f64,
            protected: protected.total_cyclomatic as f64,
            ratio: complexity_ratio,
            points: complexity_points,
            max_points: COMPLEXITY_WEIGHT,
        },
    ];

    let score = secret_points + block_points + complexity_points;
    let mut verdict = Verdict::from_score(score);
    // A leaked secret is a hard failure: never rate such a build above Weak,
    // no matter how much the control flow was inflated.
    if !secrets_leaked.is_empty() && matches!(verdict, Verdict::Strong | Verdict::Moderate) {
        verdict = Verdict::Weak;
    }

    Scorecard {
        dimensions,
        secrets_hidden,
        secrets_leaked,
        size_overhead_ratio: ratio(protected.binary_size as f64, baseline.binary_size as f64),
        score,
        verdict,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn metrics(strings: &[&str], bbs: u64, cc: u64, size: u64) -> Metrics {
        Metrics {
            strings: strings.iter().map(|s| s.to_string()).collect(),
            num_strings: strings.len() as u64,
            total_basic_blocks: bbs,
            total_cyclomatic: cc,
            binary_size: size,
            ..Metrics::default()
        }
    }

    #[test]
    fn identical_builds_score_minimal() {
        let m = metrics(&["hello", "SECRET"], 10, 5, 1000);
        let card = score(&m, &m, &[]);
        assert_eq!(card.score, 0);
        assert_eq!(card.verdict, Verdict::Minimal);
    }

    #[test]
    fn hidden_secret_plus_heavy_inflation_scores_strong() {
        let baseline = metrics(&["banner", "LICENSE-SECRET"], 10, 6, 1000);
        // Secret gone, 3x basic blocks, 3x complexity.
        let protected = metrics(&["banner"], 30, 18, 1400);
        let card = score(&baseline, &protected, &["LICENSE-SECRET".to_string()]);

        assert_eq!(card.secrets_hidden, vec!["LICENSE-SECRET".to_string()]);
        assert!(card.secrets_leaked.is_empty());
        assert_eq!(card.score, 100, "full marks: secret hidden + 3x inflation");
        assert_eq!(card.verdict, Verdict::Strong);
        assert!((card.size_overhead_ratio - 1.4).abs() < 1e-9);
    }

    #[test]
    fn a_leaked_secret_caps_the_verdict_at_weak() {
        let baseline = metrics(&["LICENSE-SECRET"], 10, 6, 1000);
        // Massive inflation, but the secret is still in cleartext.
        let protected = metrics(&["LICENSE-SECRET"], 40, 24, 1400);
        let card = score(&baseline, &protected, &["LICENSE-SECRET".to_string()]);

        assert_eq!(card.secrets_leaked, vec!["LICENSE-SECRET".to_string()]);
        // Inflation alone would be Moderate+, but the leak forces Weak.
        assert_eq!(card.verdict, Verdict::Weak);
    }

    #[test]
    fn without_named_secrets_it_uses_string_count_reduction() {
        let baseline = metrics(&["a", "b", "c", "d"], 8, 4, 1000);
        let protected = metrics(&["a"], 8, 4, 1000); // 75% fewer strings
        let card = score(&baseline, &protected, &[]);
        let secret_dim = &card.dimensions[0];
        assert!((secret_dim.ratio - 0.75).abs() < 1e-9);
        assert_eq!(
            secret_dim.points,
            (SECRET_WEIGHT as f64 * 0.75).round() as u32
        );
    }

    #[test]
    fn zero_baseline_blocks_do_not_divide_by_zero() {
        let baseline = metrics(&[], 0, 0, 0);
        let protected = metrics(&[], 5, 3, 10);
        let card = score(&baseline, &protected, &[]);
        // No signal from a zero baseline -> ratio 1.0, zero inflation points.
        assert_eq!(card.dimensions[1].ratio, 1.0);
        assert_eq!(card.dimensions[1].points, 0);
    }
}
