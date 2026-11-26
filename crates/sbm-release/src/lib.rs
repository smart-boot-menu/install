//! Phase 4 prototype: development-signed TUF release manifests, Spec 07
//! compatibility checks, and A/B recovery slot update & rollback on ordinary
//! disk image files.

pub mod ab;
pub mod compat;
pub mod error;
pub mod tuf;

pub use ab::{
    RollbackReport, UPDATE_PLAN_SCHEMA, UpdateOptions, UpdatePlan, UpdateReport,
    execute_ab_rollback, execute_ab_update, plan_ab_update,
};
pub use compat::{CompatReport, CompatRequest, check_manifest_compat};
pub use error::{ReleaseError, Result};
pub use tuf::{
    DEV_KEY_WARNING, DevTufPublishRequest, DevTufRepo, KeyScope, VerifiedTufRelease,
    publish_dev_tuf, verify_tuf_release,
};
