//! Safety gates: every check a plan passed, warned about or was blocked by.
//!
//! A `Block` makes the plan non-executable. A `Warn` with an `ack` makes it
//! executable only when the operator passes that acknowledgement to the
//! executor (`--ack <id>`); the executor refuses otherwise.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum GateStatus {
    Pass,
    Warn,
    Block,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Gate {
    pub id: String,
    pub status: GateStatus,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ack: Option<String>,
}

/// Well-known acknowledgement identifiers.
pub mod acks {
    pub const BITLOCKER: &str = "bitlocker-recovery-key";
    pub const FIXTURE: &str = "fixture-media";
    pub const SECURE_BOOT_UNKNOWN: &str = "secure-boot-unknown";
    pub const DELETE_PARTITIONS: &str = "delete-sbm-partitions";
}

#[derive(Debug, Default, Clone)]
pub struct Gates(pub Vec<Gate>);

impl Gates {
    fn push(
        &mut self,
        id: &str,
        status: GateStatus,
        message: impl Into<String>,
        ack: Option<&str>,
    ) {
        self.0.push(Gate {
            id: id.into(),
            status,
            message: message.into(),
            ack: ack.map(str::to_string),
        });
    }

    pub fn pass(&mut self, id: &str, message: impl Into<String>) {
        self.push(id, GateStatus::Pass, message, None);
    }

    pub fn warn(&mut self, id: &str, message: impl Into<String>) {
        self.push(id, GateStatus::Warn, message, None);
    }

    pub fn warn_ack(&mut self, id: &str, message: impl Into<String>, ack: &str) {
        self.push(id, GateStatus::Warn, message, Some(ack));
    }

    pub fn block(&mut self, id: &str, message: impl Into<String>) {
        self.push(id, GateStatus::Block, message, None);
    }

    pub fn blocked(&self) -> bool {
        self.0.iter().any(|g| g.status == GateStatus::Block)
    }

    pub fn required_acks(&self) -> Vec<String> {
        let mut out: Vec<String> = self.0.iter().filter_map(|g| g.ack.clone()).collect();
        out.sort();
        out.dedup();
        out
    }

    pub fn summary(&self) -> Vec<String> {
        self.0
            .iter()
            .filter(|g| g.status != GateStatus::Pass)
            .map(|g| {
                format!(
                    "{}: {}{}",
                    match g.status {
                        GateStatus::Block => "BLOCKED",
                        GateStatus::Warn => "WARNING",
                        GateStatus::Pass => "ok",
                    },
                    g.message,
                    g.ack
                        .as_ref()
                        .map(|a| format!(" [requires --ack {a}]"))
                        .unwrap_or_default()
                )
            })
            .collect()
    }
}

/// UUIDv7 (RFC 9562) from a Unix millisecond timestamp and 10 bytes of
/// entropy. Plan identifiers derive the entropy from the plan's inputs, so
/// the same inputs at the same millisecond give the same identifier.
pub fn uuid_v7(unix_ms: u64, entropy: &[u8]) -> String {
    let mut b = [0u8; 16];
    b[..6].copy_from_slice(&unix_ms.to_be_bytes()[2..]);
    for (i, byte) in entropy.iter().take(10).enumerate() {
        b[6 + i] = *byte;
    }
    b[6] = 0x70 | (b[6] & 0x0f);
    b[8] = 0x80 | (b[8] & 0x3f);
    let h = hex::encode(b);
    format!(
        "{}-{}-{}-{}-{}",
        &h[0..8],
        &h[8..12],
        &h[12..16],
        &h[16..20],
        &h[20..32]
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uuid_v7_layout() {
        let id = uuid_v7(0x0192_3456_789a, &[0xff; 10]);
        assert_eq!(id, "01923456-789a-7fff-bfff-ffffffffffff");
        let id = uuid_v7(1, &[0; 10]);
        assert_eq!(id, "00000000-0001-7000-8000-000000000000");
    }

    #[test]
    fn acks_and_blocks() {
        let mut g = Gates::default();
        g.pass("a", "fine");
        assert!(!g.blocked());
        g.warn_ack("b", "careful", acks::FIXTURE);
        g.warn_ack("c", "careful", acks::FIXTURE);
        assert_eq!(g.required_acks(), vec![acks::FIXTURE.to_string()]);
        g.block("d", "no");
        assert!(g.blocked());
        assert_eq!(g.summary().len(), 3);
    }
}
