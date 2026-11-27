# AGENTS.md — `install`

## Canonical Organization Policy (Read First)

Before designing or implementing changes, read the canonical organization-wide engineering rules in [`smart-boot-menu/.github/AGENTS.md`](https://github.com/smart-boot-menu/.github/blob/main/AGENTS.md) (local workspace: `../.github/AGENTS.md`), the operational checklists in [`.github/agent-reference.md`](https://github.com/smart-boot-menu/.github/blob/main/agent-reference.md) (`../.github/agent-reference.md`), and the **Open-Source Reuse & Engineering Principles** in [`ADR-010`](https://github.com/smart-boot-menu/docs/blob/main/architecture-decisions/ADR-010-open-source-reuse-and-engineering-principles.md) (`../docs/architecture-decisions/ADR-010-open-source-reuse-and-engineering-principles.md`).

> **Standalone / Single-Repo Agents:** If you were launched inside this repository alone and `../.github/AGENTS.md` is not present locally, fetch and follow the GitHub URLs above before proceeding. Do not recreate inferior versions of existing software; apply proportional build-versus-reuse evaluation for new components, major dependencies, architectural changes, or replacements.

## Assigned Repository & Role

- **Repository:** `smart-boot-menu/install`
- **Primary Dependencies & Specs:** `sbm-common`, `sbm-uefi`, `sbm-core`, `sbm-as`, `docs/specifications/04, 07`, `docs/threat-model/README.md`

## Responsibilities (What You Own)

- Create deterministic, dual-arch (`x86_64` + `aarch64`) bootable SBM removable USB/disk images for QEMU testing and physical laptops.
- Install, A/B update (TUF-verified via `tough`), and cleanly uninstall SBM on UEFI systems while preserving existing OS bootloaders.
- Enforce mandatory pre-flight safety gates: Windows BitLocker detection + Recovery Key backup warning before `BootOrder` edits; Apple Silicon delegation to `sbm-as`.

## Strict Boundaries (Do NOT Duplicate or Violate)

Do NOT implement general OS installation (Windows/Linux/BSD installs belong strictly in `sbm-core`). Never modify host disks during automated tests.

## Engineering & Performance Targets

Deterministic image generation; 100% clean uninstall preserving original `BootOrder`.

*(Targets are goals, not claims; follow `../docs/testing/benchmarks.md` and archive real measurements in `../research/validation/evidence/`.)*

## Security, Testing & Interface Coordination

- Enforce all invariants in `../docs/threat-model/README.md` (offline-first, no secrets committed, bounded timeouts, safe storage plans).
- Run formatting, clippy, unit tests, and integration hooks before committing.
- Never silently diverge from `sbm-common` types or `docs/specifications/`; follow the Interface Change Protocol in `../.github/agent-reference.md`.
