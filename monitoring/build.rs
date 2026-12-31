use std::env;
use std::path::PathBuf;
use std::process::Command;

type BuildResult<T> = std::result::Result<T, Box<dyn std::error::Error>>;

fn monitoring_revision() -> String {
    let manifest_dir = match env::var_os("CARGO_MANIFEST_DIR") {
        Some(dir) => PathBuf::from(dir),
        None => return String::from("unknown"),
    };
    let repo_root = match manifest_dir.parent() {
        Some(parent) => parent,
        None => return String::from("unknown"),
    };
    let output = match Command::new("git")
        .args(["log", "-1", "--format=%H", "--", "monitoring"])
        .current_dir(repo_root)
        .output()
    {
        Ok(out) if out.status.success() => out,
        _ => return String::from("unknown"),
    };
    let revision = String::from_utf8_lossy(&output.stdout).trim().to_owned();
    if revision.is_empty() {
        String::from("unknown")
    } else {
        revision
    }
}

#[cfg(feature = "grpc")]
fn compile_protos() -> BuildResult<()> {
    if env::var_os("CARGO_FEATURE_GRPC").is_some() {
        println!("cargo::rerun-if-changed=../proto/mwan/v1/mwan.proto");
        tonic_prost_build::configure()
            .build_server(true)
            .compile_protos(&["../proto/mwan/v1/mwan.proto"], &["../proto"])?;
    }
    Ok(())
}

#[cfg(not(feature = "grpc"))]
fn compile_protos() -> BuildResult<()> {
    Ok(())
}

fn main() -> BuildResult<()> {
    println!("cargo::rerun-if-changed=build.rs");
    println!(
        "cargo::rustc-env=MONITORING_REVISION={}",
        monitoring_revision()
    );
    compile_protos()?;
    Ok(())
}
