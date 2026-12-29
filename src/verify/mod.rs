//! Verification ledger: contract approval, digests, runner, optional Git adapter, audit, close.

pub mod approval;
pub mod audit;
pub mod digest;
pub mod git;
mod process;
pub mod runner;

pub use audit::{
    AuditCard, AuditException, AuditExceptionKind, AuditVerdict, CloseResult, audit, close,
    render_close_text,
};
pub use digest::{compute_input_digest, refresh_staleness};
pub use git::{GitReport, inspect_git};
pub use runner::{DEFAULT_TIMEOUT_SECS, RegressionDelta, VerifyOutcome, VerifyRequest, render_verify_report, render_verify_text, verify};
