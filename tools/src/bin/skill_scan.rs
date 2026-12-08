//! Scan an explicit local skill bundle without installing or running it.

#![forbid(unsafe_code)]

use std::path::Path;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.len() != 1 || args[0].starts_with('-') {
        eprintln!("Usage: boxcop-skill-scan <root>");
        std::process::exit(2);
    }
    let report = boxcop_engine::skill_security::scan(Path::new(&args[0]));
    println!(
        "{}",
        serde_json::to_string_pretty(&report).unwrap_or_else(|_| "{}".to_string())
    );
    let code = if report.incomplete {
        2
    } else {
        i32::from(!report.findings.is_empty())
    };
    std::process::exit(code);
}
