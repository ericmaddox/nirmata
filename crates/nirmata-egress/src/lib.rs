//! Single local egress proxy with named-host allowlist enforcement and vault secret injection.

pub mod allowlist;
pub mod dlp;
pub mod error;
pub mod keychain;
pub mod proxy;
pub mod vault;

pub use allowlist::{
    is_blocked_link_local_or_metadata_ip, is_private_or_reserved_ip, HostAllowlist,
};
pub use dlp::{
    scan_outbound_request, EgressRateLimiter, DEFAULT_MAX_DISTINCT_HOSTS_PER_MINUTE,
    DEFAULT_MAX_OUTBOUND_BODY_BYTES, DEFAULT_MAX_REQUESTS_PER_MINUTE,
};
pub use error::EgressError;
pub use keychain::{InMemoryKeychain, KeychainStore, OsKeychain, KEYCHAIN_SERVICE};
pub use proxy::{EgressClient, EgressProxy, EgressResponse};
pub use vault::{SecretRule, SecretVault};
