#![forbid(unsafe_code)]

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    std::process::exit(boxcop_tools::package_feed::cli_main(&args));
}
