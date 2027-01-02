//! Boundary verification ensuring `src/core/` stays free of external I/O and backend dependencies.

use anyhow::Context;
use anyhow::Result;
use std::fs;
use std::path::Path;
use std::path::PathBuf;

const FORBIDDEN_PATHS: &[&str] = &["crate::backends", "std::fs", "std::net"];

const FORBIDDEN_CRATES: &[&str] = &[
    "monitoring_ffi",
    "socket2",
    "nix",
    "rustix",
    "ureq",
    "tonic",
];

fn collect_rust_files(dir: &Path, out: &mut Vec<PathBuf>) -> Result<()> {
    for entry in fs::read_dir(dir).with_context(|| format!("read {}", dir.display()))? {
        let entry = entry?;
        let path = entry.path();
        if path.is_dir() {
            collect_rust_files(&path, out)?;
        } else if path.extension().is_some_and(|ext| ext == "rs") {
            out.push(path);
        }
    }
    Ok(())
}

fn contains_crate_token(line: &str, token: &str) -> bool {
    line.split(|ch: char| !ch.is_ascii_alphanumeric() && ch != '_')
        .any(|part| part == token)
}

#[test]
fn core_modules_do_not_reference_forbidden_io_or_backends() -> Result<()> {
    let core_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/core");
    let mut files = Vec::new();
    collect_rust_files(&core_dir, &mut files)?;
    files.sort();
    assert!(
        !files.is_empty(),
        "expected Rust source files under {}",
        core_dir.display()
    );

    let mut violations = Vec::new();
    for path in files {
        let content =
            fs::read_to_string(&path).with_context(|| format!("read {}", path.display()))?;
        for (idx, line) in content.lines().enumerate() {
            let line_no = idx + 1;
            for forbidden in FORBIDDEN_PATHS {
                if line.contains(forbidden) {
                    violations.push(format!(
                        "{}:{line_no}: forbidden path `{forbidden}`",
                        path.display()
                    ));
                }
            }
            for forbidden in FORBIDDEN_CRATES {
                if contains_crate_token(line, forbidden) {
                    violations.push(format!(
                        "{}:{line_no}: forbidden crate `{forbidden}`",
                        path.display()
                    ));
                }
            }
        }
    }

    assert!(
        violations.is_empty(),
        "src/core boundary violations:\n{}",
        violations.join("\n")
    );
    Ok(())
}
