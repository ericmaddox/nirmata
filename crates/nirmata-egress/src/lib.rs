//! Single local egress proxy with named-host allowlist enforcement and vault secret injection.

pub mod allowlist;
pub mod error;
pub mod keychain;
pub mod proxy;
pub mod vault;

pub use allowlist::{
    is_blocked_link_local_or_metadata_ip, is_private_or_reserved_ip, HostAllowlist,
};
pub use error::EgressError;
pub use keychain::{InMemoryKeychain, KeychainStore, OsKeychain, KEYCHAIN_SERVICE};
pub use proxy::{EgressClient, EgressProxy, EgressResponse};
pub use vault::{SecretRule, SecretVault};
