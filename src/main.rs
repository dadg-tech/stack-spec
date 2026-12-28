use clap::Parser;
use std::path::PathBuf;

/// stack-spec: specification and evidence store for agent-assisted work.
#[derive(Debug, Parser)]
#[command(name = "stack-spec", version, about)]
struct Cli {
    /// Workspace root directory (defaults to the current directory)
    #[arg(long)]
    workspace: Option<PathBuf>,
    /// Explicit SQLite database path (overrides the per-workspace default)
    #[arg(long)]
    db: Option<PathBuf>,
}

fn main() -> stack_spec::error::Result<()> {
    let cli = Cli::parse();
    // Full subcommands arrive in later stages; resolve and report the CLI shape.
    let workspace = cli
        .workspace
        .unwrap_or_else(|| std::env::current_dir().unwrap_or_default());
    let db = cli.db;
    if let Some(db) = db {
        println!("stack-spec {} (workspace: {}, db: {})", env!("CARGO_PKG_VERSION"), workspace.display(), db.display());
    } else {
        println!("stack-spec {} (workspace: {})", env!("CARGO_PKG_VERSION"), workspace.display());
    }
    Ok(())
}
