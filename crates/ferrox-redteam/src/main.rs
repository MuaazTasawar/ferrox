//! `ferrox-redteam` -- compares a protected binary against its unprotected
//! baseline using a disassembly engine (radare2 or Ghidra) and prints a
//! scorecard: are the secrets gone, and did the control flow measurably
//! inflate?
//!
//! Example:
//! ```text
//! ferrox-redteam baseline.exe protected.exe \
//!     --engine radare2 --secret "LICENSE-SECRET" --format markdown
//! ```
//! Exits non-zero if a named secret leaked into the protected build, so it can
//! gate CI.

mod analyze;
mod metrics;
mod scoring;

use std::path::PathBuf;
use std::process::ExitCode;

use clap::Parser;

use analyze::{analyze, scripts_dir, Engine};
use metrics::Metrics;
use scoring::{score, Scorecard};

#[derive(Parser, Debug)]
#[command(
    name = "ferrox-redteam",
    about = "Red-team scorecard (secret exposure + control-flow divergence): protected vs baseline binary, via radare2/Ghidra"
)]
struct Cli {
    /// The unprotected (baseline) binary.
    baseline: PathBuf,
    /// The protected binary to evaluate against the baseline.
    protected: PathBuf,
    /// Disassembly engine: radare2 (default) or ghidra.
    #[arg(long, default_value = "radare2")]
    engine: String,
    /// A cleartext secret that must not survive in the protected binary
    /// (e.g. a literal passed to `enc!`). Repeatable.
    #[arg(long = "secret")]
    secrets: Vec<String>,
    /// Output format: text (default), json, or markdown.
    #[arg(long, default_value = "text")]
    format: String,
    /// Directory holding the analysis scripts (defaults to the resolved
    /// scripts dir -- see `FERROX_REDTEAM_SCRIPTS`).
    #[arg(long)]
    scripts: Option<PathBuf>,
    /// Python interpreter used to run the radare2 script.
    #[arg(long, default_value = "python")]
    python: String,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(&cli) {
        Ok(leaked) if leaked => {
            eprintln!("ferrox-redteam: FAIL -- a named secret leaked into the protected binary");
            ExitCode::from(2)
        }
        Ok(_) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("ferrox-redteam: {message}");
            ExitCode::FAILURE
        }
    }
}

/// Returns whether any secret leaked (for the exit code).
fn run(cli: &Cli) -> Result<bool, String> {
    let engine = Engine::parse(&cli.engine).ok_or_else(|| {
        format!(
            "unknown engine `{}` (expected radare2 or ghidra)",
            cli.engine
        )
    })?;

    let scripts = match &cli.scripts {
        Some(dir) => dir.clone(),
        None => scripts_dir().map_err(|e| e.to_string())?,
    };

    let baseline =
        analyze(engine, &cli.baseline, &scripts, &cli.python).map_err(|e| e.to_string())?;
    let protected =
        analyze(engine, &cli.protected, &scripts, &cli.python).map_err(|e| e.to_string())?;

    let card = score(&baseline, &protected, &cli.secrets);

    match cli.format.as_str() {
        "json" => {
            let json = serde_json::to_string_pretty(&card)
                .map_err(|e| format!("failed to serialize scorecard: {e}"))?;
            println!("{json}");
        }
        "markdown" => println!("{}", render_markdown(&baseline, &protected, &card)),
        "text" => println!("{}", render_text(&baseline, &protected, &card)),
        other => {
            return Err(format!(
                "unknown format `{other}` (expected text, json or markdown)"
            ))
        }
    }

    Ok(!card.secrets_leaked.is_empty())
}

fn render_text(baseline: &Metrics, protected: &Metrics, card: &Scorecard) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "Ferrox red-team scorecard ({} engine)\n",
        if protected.engine.is_empty() {
            "unknown"
        } else {
            &protected.engine
        }
    ));
    out.push_str(&format!(
        "  baseline : {}\n  protected: {}\n\n",
        baseline.binary, protected.binary
    ));

    out.push_str("  dimension               baseline   protected      ratio   points\n");
    out.push_str("  ----------------------------------------------------------------\n");
    for d in &card.dimensions {
        out.push_str(&format!(
            "  {:<22} {:>9.0} {:>11.0} {:>10.2} {:>5}/{}\n",
            d.name, d.baseline, d.protected, d.ratio, d.points, d.max_points
        ));
    }

    if card.function_level {
        out.push_str(&format!(
            "\n  changed functions: {}  (whole binary: {} -> {} basic blocks)\n",
            card.changed_functions, baseline.total_basic_blocks, protected.total_basic_blocks
        ));
        if let Some(mi) = &card.most_diverged {
            out.push_str(&format!(
                "  most diverged    : {} ({} -> {} blocks)\n",
                mi.name, mi.baseline_blocks, mi.protected_blocks
            ));
        }
    }

    out.push_str(&format!(
        "\n  .text size : {} -> {} bytes\n  binary size: {} -> {} bytes ({:.2}x)\n",
        baseline.text_size,
        protected.text_size,
        baseline.binary_size,
        protected.binary_size,
        card.size_overhead_ratio
    ));

    if !card.secrets_hidden.is_empty() {
        out.push_str(&format!(
            "  secrets hidden: {}\n",
            card.secrets_hidden.join(", ")
        ));
    }
    if !card.secrets_leaked.is_empty() {
        out.push_str(&format!(
            "  !! secrets LEAKED: {}\n",
            card.secrets_leaked.join(", ")
        ));
    }

    out.push_str(&format!(
        "\n  SCORE: {}/100  -- {}\n",
        card.score,
        card.verdict.as_str()
    ));
    out
}

fn render_markdown(baseline: &Metrics, protected: &Metrics, card: &Scorecard) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "### Red-team scorecard ({} engine)\n\n",
        if protected.engine.is_empty() {
            "unknown"
        } else {
            &protected.engine
        }
    ));
    out.push_str(&format!(
        "**Score: {}/100 ({})**\n\n",
        card.score,
        card.verdict.as_str()
    ));
    out.push_str("| Dimension | Baseline | Protected | Ratio | Points |\n");
    out.push_str("|---|--:|--:|--:|--:|\n");
    for d in &card.dimensions {
        out.push_str(&format!(
            "| {} | {:.0} | {:.0} | {:.2} | {}/{} |\n",
            d.name, d.baseline, d.protected, d.ratio, d.points, d.max_points
        ));
    }
    out.push_str(&format!(
        "| .text size (bytes) | {} | {} | {:.2} | — |\n",
        baseline.text_size,
        protected.text_size,
        if baseline.text_size == 0 {
            1.0
        } else {
            protected.text_size as f64 / baseline.text_size as f64
        }
    ));
    out.push_str(&format!(
        "| binary size (bytes) | {} | {} | {:.2} | — |\n",
        baseline.binary_size, protected.binary_size, card.size_overhead_ratio
    ));
    if card.function_level {
        out.push_str(&format!(
            "\n_Divergence scored over {} changed function(s); whole binary {} → {} basic blocks._\n",
            card.changed_functions, baseline.total_basic_blocks, protected.total_basic_blocks
        ));
        if let Some(mi) = &card.most_diverged {
            out.push_str(&format!(
                "_Most diverged: `{}` ({} → {} blocks)._\n",
                mi.name, mi.baseline_blocks, mi.protected_blocks
            ));
        }
    }
    if !card.secrets_leaked.is_empty() {
        out.push_str(&format!(
            "\n> ⚠️ Secrets leaked: {}\n",
            card.secrets_leaked.join(", ")
        ));
    }
    out
}
