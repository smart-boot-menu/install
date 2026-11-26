//! Read-only disk discovery, ESP inspection and install/uninstall planning for
//! Smart Boot Menu.
//!
//! By construction, this crate contains no file-writing or disk-modifying
//! APIs. Discovery opens only ordinary image files read-only through
//! [`sbm_media::safety::open_regular_input`]; every write happens in the
//! separate `sbm-exec` crate after operator confirmation.

pub mod detect;
pub mod discover;
pub mod esp_scan;
pub mod gates;
pub mod install;
pub mod receipt;
pub mod release;
pub mod uninstall;

pub use discover::{DiscoveredDisk, DiscoveredPartition, discover};
pub use gates::{Gate, GateStatus, acks};
pub use install::{InstallOptions, InstallPlan, SecureBootInput, plan_install};
pub use receipt::{InstallReceipt, RECEIPT_PATH, RECEIPT_SCHEMA, RUNTIME_DIRS};
pub use release::{MediaCheck, VerifiedMedia, verify_media};
pub use uninstall::{UninstallOptions, UninstallPlan, plan_uninstall};
