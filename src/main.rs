use clap::Parser;
use stack_spec::cli::Cli;

fn main() {
    let cli = Cli::parse();
    match cli.execute() {
        Ok(output) => {
            if !output.is_empty() {
                println!("{output}");
            }
        }
        Err(err) => {
            eprintln!("error: {err}");
            std::process::exit(1);
        }
    }
}
