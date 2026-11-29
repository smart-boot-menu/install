use anyhow::{Context, Result, ensure};

pub(crate) const ALIGN: u64 = 2048;

#[derive(Clone, Copy)]
#[cfg_attr(
    target_os = "linux",
    derive(serde::Deserialize),
    serde(rename_all = "snake_case")
)]
pub(crate) enum Edge {
    Start,
    End,
}

#[derive(Clone, Copy)]
#[cfg_attr(target_os = "linux", derive(serde::Deserialize))]
pub(crate) struct Placement {
    pub(crate) first_lba: u64,
    pub(crate) last_lba: u64,
    pub(crate) edge: Edge,
}

impl Placement {
    pub(crate) fn range(&self, free: &[(u64, u64)], sectors: u64) -> Result<(u64, u64)> {
        let region = (self.first_lba, self.last_lba);
        ensure!(
            free.contains(&region),
            "The selected free region changed. Inspect the drive again."
        );
        if sectors == 0 {
            return Ok(region);
        }
        let start = self.first_lba.div_ceil(ALIGN) * ALIGN;
        let end = self
            .last_lba
            .checked_add(1)
            .context("Invalid free region")?
            / ALIGN
            * ALIGN;
        ensure!(
            end.saturating_sub(start) >= sectors,
            "This region has {} MiB of aligned space and the plan needs {} MiB. Choose a larger region or prepare space. Moving or resizing a filesystem can take a long time.",
            end.saturating_sub(start) / ALIGN,
            sectors / ALIGN,
        );
        let first = match self.edge {
            Edge::Start => start,
            Edge::End => end - sectors,
        };
        Ok((first, first + sectors - 1))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn respects_both_edges_of_the_selected_extent() {
        let free = [(34, 2047), (6145, 20_000)];
        let mut choice = Placement {
            first_lba: 6145,
            last_lba: 20_000,
            edge: Edge::Start,
        };
        assert_eq!(choice.range(&free, 4096).expect("start"), (8192, 12_287));
        choice.edge = Edge::End;
        assert_eq!(choice.range(&free, 4096).expect("end"), (14_336, 18_431));
        assert!(choice.range(&free, 12_288).is_err());
        assert!(choice.range(&[(6145, 18_000)], 4096).is_err());
    }
}
