use std::env;
use std::process::ExitCode;

const REVISION: &str = env!("MONITORING_REVISION");

fn print_version() {
    println!("mwan-monitoring {REVISION}");
}

fn print_help() {
    println!("mwan-monitoring {REVISION}");
    println!("Usage: mwan-monitoring [--help | --version | --check-libraries]");
}

fn check_libraries() -> ExitCode {
    match monitoring_ffi::librrd::Rrd::open() {
        Ok(rrd) => {
            println!("librrd: {}", rrd.abi_name());
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("library check failed: {err:#}");
            ExitCode::FAILURE
        }
    }
}

fn main() -> ExitCode {
    let mut args = env::args().skip(1);
    match args.next().as_deref() {
        Some("--version" | "-V") => {
            print_version();
            ExitCode::SUCCESS
        }
        Some("--check-libraries") => check_libraries(),
        Some("--help" | "-h") | None => {
            print_help();
            ExitCode::SUCCESS
        }
        Some(other) => {
            eprintln!("unknown argument: {other}");
            print_help();
            ExitCode::FAILURE
        }
    }
}
