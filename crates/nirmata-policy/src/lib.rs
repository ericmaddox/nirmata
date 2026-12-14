//! Fail-closed, argument-aware policy engine for Nirmata.

pub mod approval;
pub mod command;
pub mod engine;
pub mod error;
pub mod path;

pub use approval::{compute_proposal_hash, ApprovalStore, ApprovalToken, ToolProposal};
pub use command::{classify_argv, restricted_argv_violation, BlastRadius, CommandClassification};
pub use engine::{PolicyContext, PolicyEngine};
pub use error::PolicyError;
pub use path::resolve_and_check_path;
