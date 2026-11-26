//! Deterministic fault injection for rollback and power-loss testing.

use crate::error::{ExecError, Result};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FaultPoint {
    AfterBackup,
    AfterPartitionCopy,
    AfterGptWrite,
    AfterEspWriteFile(usize),
    BeforeReceipt,
    AfterReceipt,
}

impl std::fmt::Display for FaultPoint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            FaultPoint::AfterBackup => write!(f, "after-backup"),
            FaultPoint::AfterPartitionCopy => write!(f, "after-partition-copy"),
            FaultPoint::AfterGptWrite => write!(f, "after-gpt-write"),
            FaultPoint::AfterEspWriteFile(i) => write!(f, "after-esp-write-file-{i}"),
            FaultPoint::BeforeReceipt => write!(f, "before-receipt"),
            FaultPoint::AfterReceipt => write!(f, "after-receipt"),
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum FaultInjection {
    #[default]
    None,
    /// Trigger an error that exercises automatic rollback from backup.
    FailAfter(FaultPoint),
    /// Simulate an abrupt crash / power loss without running rollback.
    CrashAfter(FaultPoint),
}

impl FaultInjection {
    pub fn check(self, at: FaultPoint) -> Result<()> {
        match self {
            FaultInjection::FailAfter(p) if p == at => Err(ExecError::FaultInjected {
                step: at.to_string(),
                kind: "fail-after".into(),
            }),
            FaultInjection::CrashAfter(p) if p == at => Err(ExecError::FaultInjected {
                step: at.to_string(),
                kind: "crash-after".into(),
            }),
            _ => Ok(()),
        }
    }

    pub fn is_crash(self, err: &ExecError) -> bool {
        matches!(
            (self, err),
            (
                FaultInjection::CrashAfter(_),
                ExecError::FaultInjected { kind, .. }
            ) if kind == "crash-after"
        )
    }
}
