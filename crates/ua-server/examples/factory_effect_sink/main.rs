//! A disposable release target for the software factory drill.
//! See docs/software-factory-status.md. No hub or network access.
mod sink;

fn main() -> std::io::Result<()> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    let words: Vec<_> = args.iter().map(String::as_str).collect();
    let output = sink::execute(&words)?;
    print!("{output}");
    Ok(())
}
