//! Offline inventory CLI; shared with the main app's automatic collector.

#![forbid(unsafe_code)]

fn main() {
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    // Preserve the original explicit-root positional CLI.
    if !args.is_empty() && !args[0].starts_with('-') {
        args.insert(0, "--root".to_string());
    }
    std::process::exit(boxcop_engine::software_inventory::main(&args));
}
