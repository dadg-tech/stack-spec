use clap::Parser;
use stack_spec::cli::Cli;
use stack_spec::error::SpecError;

fn main() {
    let cli = Cli::parse();
    match cli.execute() {
        Ok(output) => {
            if !output.is_empty() {
                println!("{output}");
            }
        }
        Err(SpecError::AuditFailed(card)) => {
            println!("{card}");
            std::process::exit(2);
        }
        Err(err) => {
            eprintln!("error: {err}");
            std::process::exit(1);
        }
    }
}
