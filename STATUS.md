# SigmaOS-cp — Current Working & Connection Status

## Component

- **Name:** SigmaOS-cp
- **Description:** Copy files and directories
- **Manifest:** `COMPONENT.toml`
- **Agent rules:** `AGENTS.md`

## Working status

- Implementation: Rust crate (`src/lib.rs` + `src/main.rs` driver, `src/engine.rs`
  copy.c port, plus `options`/`quotearg`/`sets`/`util`/`xattr`/`acl`/`backup`
  helper modules), real working code — no stubs.
- Fidelity: byte-identical observable behaviour vs GNU coreutils 9.7 `cp`
  (Ubuntu 9.7-3ubuntu2.1 oracle) — getopt_long replica, diagnostics, prompts,
  backups, sparse/reflink copies, ACL/xattr preservation, `--parents`,
  `--update` modes, and exit codes verified by a differential harness
  (stdout/stderr/exit code + full filesystem-tree comparison).
- Verification gates: `cargo build`, `cargo test`, `cargo clippy --all-targets --all-features -- -D warnings`, `cargo fmt --all -- --check`.
- Tests: 7 AAA-pattern integration tests under `tests/` driving the built
  `cp` binary (`CARGO_BIN_EXE_cp`).

## Contract

- Provides:  `cp`
depends_on = 

maturity
status = Implemented
test_evidence = cargo test
next_milestone = Maintained
- Depends on:  

maturity
status = Implemented
test_evidence = cargo test
next_milestone = Maintained
- Interconnect hook: `tools-sigmaos.sh`

## Connection status

- Part of the SigmaOS multi-repository component ecosystem; single `main` branch per repository.
- Cross-component wiring is declared in `COMPONENT.toml` ([contract] provides/depends_on) and exercised through `tools-sigmaos.sh`.
- Gaps and next milestones are tracked in `COMPONENT.toml` ([maturity]) and the project wiki.

## AI agent rules for future development

See `AGENTS.md` — it is the authoritative rule set (build/test gates, no-unsafe, AAA tests,
GPL-3.0-or-later, SigmaOS identity, no upstream references, fail-fast, secure defaults).

## Debian-Track Readiness (Debian/Mint-style stability)

`sigmaos-cp` copies files used by Debian-track packaging and ISO flows:

- [ ] Signed `.deb` publish into `trixie-sigmaos` via `SigmaOS-pkgs-deb/scripts/publish-deb.sh` (maintainer GPG key `SIGMAOS_DEB_SIGN_KEY` from CI secrets).
- [ ] Repo served over HTTPS at `SIGMAOS_DEB_REPO_URL`; referenced when building the Debian live image.
- [ ] Installed-system verification on clean trixie: `apt install sigmaos-cp`; `piuparts` install/upgrade and `autopkgtest` smoke green in CI.
- [ ] cp behavior byte-identical to Debian `coreutils` cp on trixie (-a/-r/-d/-l/-s, preserve attributes, exit codes).

## Maintenance & R&D (Debian-like stability)

- Track Debian `coreutils` stable releases and backport safe copy semantics compatible with SigmaOS identity.
- Maintain a compatibility matrix: every cp flag vs. Debian reference behavior, with exit-code fidelity notes.
- Regression watch: run cp tests on every Debian point release in CI; record results in `wiki/Regression-matrix.md`.
- Research: reproducible copy output for deterministic rootfs/overlay fixtures.

<!-- sigmaos-whats-next:begin -->

## What's next

- **Declared maturity:** `Implemented`
- **Test evidence:** cargo test
- Harden edge cases, extend differential tests against the reference behavior, and wire the component into the ISO image / dependent suites.
- Agent entry points: `AGENTS.md` (rules), `STATUS.md` (current state + fleet connections), `COMPONENT.toml` (contract), `wiki/` (full docs).

<!-- sigmaos-whats-next:end -->
