//! Turns a baseline/protected [`Metrics`] pair into a transparent scorecard.
//!
//! The score is a deliberately simple, explainable 0-100: it is a red-team
//! *sanity signal* ("did the protection measurably change the binary, and are
//! the secrets gone?"), not a claim of cryptographic strength. Every dimension
//! reports its own inputs so a reader can see exactly why it scored as it did.
//!
//! Control flow is scored by **divergence**, not one-directional inflation:
//! how much the disassembler's recovered structure (basic blocks, cyclomatic
//! complexity) of the protected function differs from the baseline. Flattening
//! does not reliably produce *more* blocks in a disassembler's view -- the
//! dispatcher defeats the tool's linear sweep, so it may recover *fewer* clean
//! blocks and a different complexity. What matters for a red-team signal is
//! that the recovered CFG no longer matches the clean baseline.
//!
//! Divergence is measured over the **functions protection actually touched**
//! -- the functions present in both binaries, matched by stable symbol name,
//! whose block or complexity count changed -- not the whole binary. A real
//! binary links far more unchanged library and `std` code than user code, so
//! whole-binary totals would dilute a heavily-obfuscated function to "ratio
//! 1.00". When no per-function data is available (an engine that cannot provide
//! it, or a binary with no stable symbols), the scorer falls back to
//! whole-binary totals.

use serde::Serialize;

use crate::metrics::Metrics;

/// Points a dimension can contribute. They sum to 100.
const SECRET_WEIGHT: u32 = 40;
const BLOCK_WEIGHT: u32 = 30;
const COMPLEXITY_WEIGHT: u32 = 30;

/// Fractional change in a control-flow metric that earns full marks: a 50%
/// divergence from the baseline (in either direction). A plain, defensible
/// target, not tuned to any sample.
const DIVERGENCE_TARGET: f64 = 0.5;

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

/// A function that changed between the two binaries (used for reporting).
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ChangedFunction {
    pub name: String,
    pub baseline_blocks: u64,
    pub protected_blocks: u64,
}

/// The full comparison result.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Scorecard {
    pub dimensions: Vec<Dimension>,
    /// Secrets that were visible in the baseline but not in the protected build.
    pub secrets_hidden: Vec<String>,
    /// Secrets still visible in the protected build -- a hard failure.
    pub secrets_leaked: Vec<String>,
    /// Number of functions whose control flow changed between the builds.
    pub changed_functions: usize,
    /// The single function whose basic-block count changed the most (in either
    /// direction), if any.
    pub most_diverged: Option<ChangedFunction>,
    /// Whether inflation was scored function-level (true) or, lacking
    /// per-function data, over whole-binary totals (false).
    pub function_level: bool,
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

/// Maps a baseline/protected metric pair to a fraction of this dimension's
/// points, by absolute relative divergence, full at [`DIVERGENCE_TARGET`].
/// Direction-agnostic: a function that shrank to an opaque blob diverged just
/// as much as one that ballooned.
fn divergence_fraction(baseline: f64, protected: f64) -> f64 {
    if baseline == 0.0 {
        return if protected > 0.0 { 1.0 } else { 0.0 };
    }
    ((protected - baseline).abs() / baseline / DIVERGENCE_TARGET).clamp(0.0, 1.0)
}

fn points(weight: u32, fraction: f64) -> u32 {
    (weight as f64 * fraction).round() as u32
}

/// Summed basic blocks and cyclomatic complexity over the functions that
/// changed, plus the count and the most-inflated function.
struct ChangeSummary {
    baseline_blocks: u64,
    protected_blocks: u64,
    baseline_cyclomatic: u64,
    protected_cyclomatic: u64,
    changed: usize,
    most_diverged: Option<ChangedFunction>,
}

/// Whether a function name is stable enough to match the *same* function across
/// two independent builds. Disassemblers invent a name from the address for
/// unsymbolized functions (radare2 `fcn.14002abe0` / `loc.*` / `case.*`, Ghidra
/// `FUN_*` / `LAB_*`); those addresses shift between builds, so matching by them
/// compares unrelated functions. Only real symbols (exports, `sym.*`, import
/// thunks, `main`) are matchable.
fn is_matchable_symbol(name: &str) -> bool {
    const AUTO_PREFIXES: [&str; 7] = ["fcn.", "loc.", "case.", "FUN_", "LAB_", "SUB_", "UNK_"];
    !name.is_empty() && !AUTO_PREFIXES.iter().any(|p| name.starts_with(p))
}

/// Compares the two function maps and sums the deltas over matchable functions
/// present in both whose block or complexity count differs. Returns `None` when
/// neither binary carried usable (symbolized) per-function data, so the caller
/// falls back to whole-binary totals.
fn summarize_changes(baseline: &Metrics, protected: &Metrics) -> Option<ChangeSummary> {
    let base_map: std::collections::HashMap<&str, (u64, u64)> = baseline
        .function_map()
        .into_iter()
        .filter(|(name, _)| is_matchable_symbol(name))
        .collect();
    let prot_map: std::collections::HashMap<&str, (u64, u64)> = protected
        .function_map()
        .into_iter()
        .filter(|(name, _)| is_matchable_symbol(name))
        .collect();

    if base_map.is_empty() && prot_map.is_empty() {
        return None;
    }

    let mut summary = ChangeSummary {
        baseline_blocks: 0,
        protected_blocks: 0,
        baseline_cyclomatic: 0,
        protected_cyclomatic: 0,
        changed: 0,
        most_diverged: None,
    };
    let mut best_delta = 0i64;

    for (name, (pb, pc)) in &prot_map {
        if let Some((bb, bc)) = base_map.get(name) {
            if pb != bb || pc != bc {
                summary.changed += 1;
                summary.baseline_blocks += bb;
                summary.protected_blocks += pb;
                summary.baseline_cyclomatic += bc;
                summary.protected_cyclomatic += pc;

                let delta = (*pb as i64 - *bb as i64).abs();
                if delta > best_delta {
                    best_delta = delta;
                    summary.most_diverged = Some(ChangedFunction {
                        name: (*name).to_string(),
                        baseline_blocks: *bb,
                        protected_blocks: *pb,
                    });
                }
            }
        }
    }

    Some(summary)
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

    // --- Control-flow inflation, over the functions that changed ---
    let changes = summarize_changes(baseline, protected);
    let function_level = changes.is_some();
    let (base_blocks, prot_blocks, base_cc, prot_cc, changed_functions, most_diverged) =
        match changes {
            Some(s) => (
                s.baseline_blocks,
                s.protected_blocks,
                s.baseline_cyclomatic,
                s.protected_cyclomatic,
                s.changed,
                s.most_diverged,
            ),
            None => (
                baseline.total_basic_blocks,
                protected.total_basic_blocks,
                baseline.total_cyclomatic,
                protected.total_cyclomatic,
                0,
                None,
            ),
        };

    let block_ratio = ratio(prot_blocks as f64, base_blocks as f64);
    let block_points = points(
        BLOCK_WEIGHT,
        divergence_fraction(base_blocks as f64, prot_blocks as f64),
    );
    let complexity_ratio = ratio(prot_cc as f64, base_cc as f64);
    let complexity_points = points(
        COMPLEXITY_WEIGHT,
        divergence_fraction(base_cc as f64, prot_cc as f64),
    );

    let block_name = if function_level {
        "basic-block divergence (changed fns)"
    } else {
        "basic-block divergence (whole binary)"
    };
    let cc_name = if function_level {
        "cyclomatic divergence (changed fns)"
    } else {
        "cyclomatic divergence (whole binary)"
    };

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
            name: block_name.to_string(),
            baseline: base_blocks as f64,
            protected: prot_blocks as f64,
            ratio: block_ratio,
            points: block_points,
            max_points: BLOCK_WEIGHT,
        },
        Dimension {
            name: cc_name.to_string(),
            baseline: base_cc as f64,
            protected: prot_cc as f64,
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
        changed_functions,
        most_diverged,
        function_level,
        size_overhead_ratio: ratio(protected.binary_size as f64, baseline.binary_size as f64),
        score,
        verdict,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::metrics::FunctionMetric;

    fn func(name: &str, bb: u64, cc: u64) -> FunctionMetric {
        FunctionMetric {
            name: name.to_string(),
            basic_blocks: bb,
            cyclomatic: cc,
        }
    }

    fn metrics(strings: &[&str], funcs: Vec<FunctionMetric>, size: u64) -> Metrics {
        let total_bb = funcs.iter().map(|f| f.basic_blocks).sum();
        let total_cc = funcs.iter().map(|f| f.cyclomatic).sum();
        Metrics {
            strings: strings.iter().map(|s| s.to_string()).collect(),
            num_strings: strings.len() as u64,
            total_basic_blocks: total_bb,
            total_cyclomatic: total_cc,
            binary_size: size,
            functions: funcs,
            ..Metrics::default()
        }
    }

    #[test]
    fn identical_builds_score_minimal() {
        let m = metrics(&["hello", "SECRET"], vec![func("validate", 4, 3)], 1000);
        let card = score(&m, &m, &[]);
        assert_eq!(card.score, 0);
        assert_eq!(card.verdict, Verdict::Minimal);
        assert_eq!(card.changed_functions, 0);
    }

    #[test]
    fn inflation_is_measured_only_over_changed_functions() {
        // Both binaries share a big, unchanged library function; only `validate`
        // is protected (4 -> 40 blocks). Whole-binary totals would hide it; the
        // function-level scorer must not.
        let lib = func("library_fn", 500, 300);
        let baseline = metrics(&["banner"], vec![lib.clone(), func("validate", 4, 3)], 1000);
        let protected = metrics(&["banner"], vec![lib, func("validate", 40, 30)], 1400);
        let card = score(&baseline, &protected, &[]);

        assert!(card.function_level);
        assert_eq!(card.changed_functions, 1);
        // The block dimension sees 4 -> 40, not 504 -> 540.
        let block = &card.dimensions[1];
        assert_eq!(block.baseline, 4.0);
        assert_eq!(block.protected, 40.0);
        assert_eq!(block.points, BLOCK_WEIGHT, "900% divergence -> full marks");
        assert_eq!(card.most_diverged.as_ref().unwrap().name, "validate");
    }

    #[test]
    fn address_named_functions_are_ignored_when_matching() {
        // Only `validate` is a real symbol; `fcn.*` names are address-based and
        // must never be matched across independent builds.
        let baseline = metrics(
            &[],
            vec![func("validate", 3, 2), func("fcn.1400", 5, 3)],
            1000,
        );
        let protected = metrics(
            &[],
            vec![func("validate", 9, 6), func("fcn.1400", 50, 40)],
            1000,
        );
        let card = score(&baseline, &protected, &[]);
        assert!(card.function_level);
        assert_eq!(card.changed_functions, 1, "only validate is matchable");
        assert_eq!(card.dimensions[1].baseline, 3.0);
        assert_eq!(card.dimensions[1].protected, 9.0);
    }

    #[test]
    fn hidden_secret_plus_heavy_inflation_scores_strong() {
        let baseline = metrics(
            &["banner", "LICENSE-SECRET"],
            vec![func("validate", 3, 2)],
            1000,
        );
        let protected = metrics(&["banner"], vec![func("validate", 9, 6)], 1400); // 3x
        let card = score(&baseline, &protected, &["LICENSE-SECRET".to_string()]);

        assert_eq!(card.secrets_hidden, vec!["LICENSE-SECRET".to_string()]);
        assert!(card.secrets_leaked.is_empty());
        assert_eq!(card.score, 100, "secret hidden + 3x inflation = full marks");
        assert_eq!(card.verdict, Verdict::Strong);
        assert!((card.size_overhead_ratio - 1.4).abs() < 1e-9);
    }

    #[test]
    fn a_leaked_secret_caps_the_verdict_at_weak() {
        let baseline = metrics(&["LICENSE-SECRET"], vec![func("validate", 3, 2)], 1000);
        let protected = metrics(&["LICENSE-SECRET"], vec![func("validate", 30, 20)], 1400);
        let card = score(&baseline, &protected, &["LICENSE-SECRET".to_string()]);

        assert_eq!(card.secrets_leaked, vec!["LICENSE-SECRET".to_string()]);
        assert_eq!(card.verdict, Verdict::Weak);
    }

    #[test]
    fn without_named_secrets_it_uses_string_count_reduction() {
        let baseline = metrics(&["a", "b", "c", "d"], vec![func("f", 2, 1)], 1000);
        let protected = metrics(&["a"], vec![func("f", 2, 1)], 1000); // 75% fewer strings
        let card = score(&baseline, &protected, &[]);
        let secret_dim = &card.dimensions[0];
        assert!((secret_dim.ratio - 0.75).abs() < 1e-9);
        assert_eq!(
            secret_dim.points,
            (SECRET_WEIGHT as f64 * 0.75).round() as u32
        );
    }

    #[test]
    fn falls_back_to_whole_binary_without_per_function_data() {
        let baseline = Metrics {
            total_basic_blocks: 10,
            total_cyclomatic: 6,
            binary_size: 1000,
            ..Metrics::default()
        };
        let protected = Metrics {
            total_basic_blocks: 30,
            total_cyclomatic: 18,
            binary_size: 1000,
            ..Metrics::default()
        };
        let card = score(&baseline, &protected, &[]);
        assert!(!card.function_level);
        assert!(card.dimensions[1].name.contains("whole binary"));
        assert_eq!(card.dimensions[1].ratio, 3.0);
    }
}
