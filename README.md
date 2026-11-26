# Cross-Platform SBM Installer, Updater & Media Creator (`install`)

Cross-platform Rust CLI (`sbm-install`) for installing, updating, and uninstalling Smart Boot Menu itself, and creating bootable dual-architecture SBM USB media.

> **Project Status:** Phase 0 initialized — ready for dedicated engineering agent implementation targeting **SBM 0.1**.

## Scope & Responsibilities

- Create deterministic, dual-arch (`x86_64` + `aarch64`) bootable SBM removable USB/disk images for QEMU testing and physical laptops.
- Install, A/B update (TUF-verified via `tough`), and cleanly uninstall SBM on UEFI systems while preserving existing OS bootloaders.
- Enforce mandatory pre-flight safety gates: Windows BitLocker detection + Recovery Key backup warning before `BootOrder` edits; Apple Silicon delegation to `sbm-as`. The Apple workflow, which is not executed from this repo, is [docs/apple-silicon.md](docs/apple-silicon.md).

## Canonical Documentation & Contracts

- Central coordination & roadmap: [`smart-boot-menu/sbm`](https://github.com/smart-boot-menu/sbm)
- Normative specifications & ADRs: [`smart-boot-menu/docs`](https://github.com/smart-boot-menu/docs)
- Primary-source technical research: [`smart-boot-menu/research`](https://github.com/smart-boot-menu/research)
- Shared Rust types & JSON Schemas: [`smart-boot-menu/sbm-common`](https://github.com/smart-boot-menu/sbm-common)
- Agent guide: [AGENTS.md](AGENTS.md)

## License

Original code and documentation in this repository are dual-licensed under [MIT](LICENSE-MIT) OR [Apache-2.0](LICENSE-APACHE), subject to third-party licensing requirements for bundled external components.
