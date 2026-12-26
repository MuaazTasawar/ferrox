//! The metrics a disassembly engine extracts from one binary, and the shape
//! the analysis scripts emit as JSON.
//!
//! Both engines (`scripts/analyze.py` for radare2, `scripts/ghidra_analyze.py`
//! for Ghidra headless) write exactly this object to stdout, so the Rust side
//! consumes either identically. Keeping the contract here -- one struct, with
//! the same field names the scripts use -- is what lets the scoring code stay
//! engine-agnostic.

use std::collections::HashMap;

use serde::{Deserialize, Serialize};

/// Control-flow metrics for one function, keyed by symbol name. This is what
/// lets the scorer compare the *functions protection actually touched* instead
/// of drowning them in a binary's unchanged library and `std` code.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct FunctionMetric {
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub basic_blocks: u64,
    #[serde(default)]
    pub cyclomatic: u64,
}

/// Static-analysis metrics for a single binary.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct Metrics {
    /// Path to the analyzed binary (informational).
    #[serde(default)]
    pub binary: String,
    /// Which engine produced these ("radare2" or "ghidra").
    #[serde(default)]
    pub engine: String,
    /// Size of the executable code section (`.text`) in bytes.
    #[serde(default)]
    pub text_size: u64,
    /// Total file size in bytes.
    #[serde(default)]
    pub binary_size: u64,
    /// Number of distinct strings the engine recovered from the binary.
    #[serde(default)]
    pub num_strings: u64,
    /// The recovered strings themselves, used to check for exposed secrets.
    #[serde(default)]
    pub strings: Vec<String>,
    /// Number of functions the engine identified.
    #[serde(default)]
    pub num_functions: u64,
    /// Total basic blocks across all functions -- the headline control-flow
    /// complexity signal that flattening inflates.
    #[serde(default)]
    pub total_basic_blocks: u64,
    /// Summed cyclomatic complexity across all functions.
    #[serde(default)]
    pub total_cyclomatic: u64,
    /// The most basic blocks in any single function (flattening concentrates
    /// blocks into the protected function's dispatcher).
    #[serde(default)]
    pub max_basic_blocks: u64,
    /// Per-function metrics, keyed by symbol name, for function-level diffing.
    /// Optional: an engine that cannot provide it leaves this empty and the
    /// scorer falls back to whole-binary totals.
    #[serde(default)]
    pub functions: Vec<FunctionMetric>,
}

impl Metrics {
    /// Whether `needle` appears as, or inside, any recovered string. Used to
    /// decide if a secret the caller named leaked into the binary in cleartext.
    pub fn exposes(&self, needle: &str) -> bool {
        self.strings.iter().any(|s| s.contains(needle))
    }

    /// Map of function name -> (basic_blocks, cyclomatic), for comparing the
    /// same function across two binaries.
    pub fn function_map(&self) -> HashMap<&str, (u64, u64)> {
        self.functions
            .iter()
            .map(|f| (f.name.as_str(), (f.basic_blocks, f.cyclomatic)))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deserializes_an_analysis_script_payload() {
        let json = r#"{
            "binary": "a.exe",
            "engine": "radare2",
            "text_size": 4096,
            "binary_size": 10240,
            "num_strings": 2,
            "strings": ["hello", "SECRET-KEY-123"],
            "num_functions": 3,
            "total_basic_blocks": 12,
            "total_cyclomatic": 7,
            "max_basic_blocks": 5
        }"#;
        let metrics: Metrics = serde_json::from_str(json).expect("valid metrics JSON");
        assert_eq!(metrics.text_size, 4096);
        assert_eq!(metrics.num_functions, 3);
        assert!(metrics.exposes("SECRET-KEY-123"));
        assert!(!metrics.exposes("absent"));
    }

    #[test]
    fn missing_fields_default_rather_than_failing() {
        // An engine on an older version may omit fields; the harness should
        // still parse what it can instead of erroring out entirely.
        let metrics: Metrics = serde_json::from_str(r#"{"binary":"x"}"#).expect("lenient parse");
        assert_eq!(metrics.binary, "x");
        assert_eq!(metrics.total_basic_blocks, 0);
        assert!(metrics.strings.is_empty());
    }
}
