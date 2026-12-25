//! Drives a disassembly engine over one binary and parses its [`Metrics`].
//!
//! Two engines are supported, both via scripts in this crate's `scripts/`
//! directory:
//! - **radare2** (`analyze.py`): run as `python analyze.py <binary>`; the
//!   script shells out to `rabin2`/`r2` and writes the metrics JSON to stdout.
//! - **Ghidra** (`ghidra_analyze.py`): run under Ghidra's headless analyzer
//!   (`analyzeHeadless`, located via the `GHIDRA_HEADLESS` env var), which
//!   invokes the post-script; it writes the JSON to a file the harness then
//!   reads, since Ghidra floods stdout with its own logging.
//!
//! Only the JSON parsing is unit-tested here; running the engines needs the
//! external tools installed, so that path is exercised by actually running
//! `ferrox-redteam` against a built binary.

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::metrics::Metrics;

/// Which disassembler backs the analysis.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Engine {
    Radare2,
    Ghidra,
}

impl Engine {
    pub fn parse(name: &str) -> Option<Engine> {
        match name.to_ascii_lowercase().as_str() {
            "radare2" | "r2" => Some(Engine::Radare2),
            "ghidra" => Some(Engine::Ghidra),
            _ => None,
        }
    }

    fn script_name(self) -> &'static str {
        match self {
            Engine::Radare2 => "analyze.py",
            Engine::Ghidra => "ghidra_analyze.py",
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Engine::Radare2 => "radare2",
            Engine::Ghidra => "ghidra",
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum AnalyzeError {
    #[error("could not locate the analysis scripts directory (tried: {tried})")]
    ScriptsNotFound { tried: String },

    #[error(
        "failed to launch `{program}` for {binary} -- is it installed and on PATH? ({source})"
    )]
    Spawn {
        program: String,
        binary: String,
        #[source]
        source: std::io::Error,
    },

    #[error("Ghidra analysis requires the GHIDRA_HEADLESS environment variable to point at analyzeHeadless")]
    GhidraHeadlessUnset,

    #[error("analysis of {binary} via {engine} failed:\n{stderr}")]
    EngineFailed {
        binary: String,
        engine: String,
        stderr: String,
    },

    #[error("could not read Ghidra output file {path}: {source}")]
    OutputRead {
        path: String,
        #[source]
        source: std::io::Error,
    },

    #[error("could not parse {engine} metrics for {binary}: {source}")]
    Parse {
        binary: String,
        engine: String,
        #[source]
        source: serde_json::Error,
    },
}

/// Resolves the directory holding the analysis scripts, trying, in order: the
/// `FERROX_REDTEAM_SCRIPTS` env var, a `scripts/` dir beside the running
/// binary, then this crate's source `scripts/` (dev builds).
pub fn scripts_dir() -> Result<PathBuf, AnalyzeError> {
    let mut tried = Vec::new();

    if let Some(dir) = std::env::var_os("FERROX_REDTEAM_SCRIPTS") {
        let path = PathBuf::from(dir);
        if path.is_dir() {
            return Ok(path);
        }
        tried.push(path.display().to_string());
    }

    if let Some(exe_dir) = std::env::current_exe()
        .ok()
        .and_then(|exe| exe.parent().map(Path::to_path_buf))
    {
        let path = exe_dir.join("scripts");
        if path.is_dir() {
            return Ok(path);
        }
        tried.push(path.display().to_string());
    }

    let dev = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("scripts");
    if dev.is_dir() {
        return Ok(dev);
    }
    tried.push(dev.display().to_string());

    Err(AnalyzeError::ScriptsNotFound {
        tried: tried.join(", "),
    })
}

/// Runs `engine` over `binary` and returns its metrics. `python` is the
/// interpreter to run the radare2 script (default "python").
pub fn analyze(
    engine: Engine,
    binary: &Path,
    scripts: &Path,
    python: &str,
) -> Result<Metrics, AnalyzeError> {
    let script = scripts.join(engine.script_name());
    let binary_display = binary.display().to_string();

    match engine {
        Engine::Radare2 => {
            let output = Command::new(python)
                .arg(&script)
                .arg(binary)
                .output()
                .map_err(|source| AnalyzeError::Spawn {
                    program: python.to_string(),
                    binary: binary_display.clone(),
                    source,
                })?;
            if !output.status.success() {
                return Err(AnalyzeError::EngineFailed {
                    binary: binary_display,
                    engine: engine.as_str().to_string(),
                    stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
                });
            }
            parse_metrics(&String::from_utf8_lossy(&output.stdout), binary, engine)
        }
        Engine::Ghidra => analyze_with_ghidra(binary, &script, &binary_display, engine),
    }
}

fn analyze_with_ghidra(
    binary: &Path,
    script: &Path,
    binary_display: &str,
    engine: Engine,
) -> Result<Metrics, AnalyzeError> {
    let headless = std::env::var_os("GHIDRA_HEADLESS").ok_or(AnalyzeError::GhidraHeadlessUnset)?;

    // Ghidra needs a throwaway project dir and writes metrics to a file we
    // hand it, because its stdout is full of analyzer logging.
    let out_file = std::env::temp_dir().join(format!("ferrox-redteam-{}.json", std::process::id()));
    let project_dir = std::env::temp_dir().join(format!("ferrox-ghidra-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&project_dir);

    let script_dir = script.parent().map(Path::to_path_buf).unwrap_or_default();
    let script_name = script
        .file_name()
        .map(|n| n.to_os_string())
        .unwrap_or_else(|| OsString::from("ghidra_analyze.py"));

    let output = Command::new(&headless)
        .arg(&project_dir)
        .arg("ferrox_redteam")
        .arg("-import")
        .arg(binary)
        .arg("-scriptPath")
        .arg(&script_dir)
        .arg("-postScript")
        .arg(&script_name)
        .arg(&out_file)
        .arg("-deleteProject")
        .output()
        .map_err(|source| AnalyzeError::Spawn {
            program: headless.to_string_lossy().into_owned(),
            binary: binary_display.to_string(),
            source,
        })?;

    if !output.status.success() {
        return Err(AnalyzeError::EngineFailed {
            binary: binary_display.to_string(),
            engine: engine.as_str().to_string(),
            stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
        });
    }

    let json = std::fs::read_to_string(&out_file).map_err(|source| AnalyzeError::OutputRead {
        path: out_file.display().to_string(),
        source,
    })?;
    let _ = std::fs::remove_file(&out_file);
    let _ = std::fs::remove_dir_all(&project_dir);

    parse_metrics(&json, binary, engine)
}

/// Parses engine JSON into [`Metrics`], stamping the binary path and engine
/// name so the scorecard can report them even if the script omitted them.
pub fn parse_metrics(json: &str, binary: &Path, engine: Engine) -> Result<Metrics, AnalyzeError> {
    let mut metrics: Metrics =
        serde_json::from_str(json.trim()).map_err(|source| AnalyzeError::Parse {
            binary: binary.display().to_string(),
            engine: engine.as_str().to_string(),
            source,
        })?;
    if metrics.binary.is_empty() {
        metrics.binary = binary.display().to_string();
    }
    if metrics.engine.is_empty() {
        metrics.engine = engine.as_str().to_string();
    }
    Ok(metrics)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn engine_names_parse_case_insensitively() {
        assert_eq!(Engine::parse("radare2"), Some(Engine::Radare2));
        assert_eq!(Engine::parse("R2"), Some(Engine::Radare2));
        assert_eq!(Engine::parse("Ghidra"), Some(Engine::Ghidra));
        assert_eq!(Engine::parse("ida"), None);
    }

    #[test]
    fn parse_metrics_stamps_binary_and_engine_when_absent() {
        let json = r#"{"text_size": 10, "num_functions": 2}"#;
        let metrics =
            parse_metrics(json, Path::new("target/release/app.exe"), Engine::Radare2).unwrap();
        assert_eq!(metrics.text_size, 10);
        assert_eq!(metrics.engine, "radare2");
        assert!(metrics.binary.contains("app.exe"));
    }

    #[test]
    fn parse_metrics_reports_bad_json() {
        let err = parse_metrics("not json", Path::new("x"), Engine::Radare2).unwrap_err();
        assert!(matches!(err, AnalyzeError::Parse { .. }));
    }
}
