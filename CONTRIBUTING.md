# Contributing to Neutron Drive

Thank you for your interest in contributing to Neutron Drive (an unofficial third-party Linux client for Proton Drive). This document covers development prerequisites, local verification gates, and data-safety testing rules.

## Prerequisites

- **C++17 Compiler:** GCC 10+ or Clang 11+
- **CMake:** 3.22 or newer
- **Qt6:** `Core`, `Gui`, `Widgets`, `Network`, and `Test`
- **Rust & Cargo:** 1.70 or newer (with `rustfmt` and `clippy` components)
- **FUSE:** `fuse3` (`fusermount3`) or `fuse` (`fusermount`)

See [`README.md`](README.md) for distribution-specific package installation commands on Debian/Ubuntu, Fedora, and Arch Linux.

## Repository Layout

- `crates/proton-drive-daemon/` - Authoritative pure-Rust FUSE daemon, SQLite metadata store, sync engine, IPC server, and Proton Drive protocol/crypto stack (`src/native/`).
- `src/gui-cpp/` - C++17 Qt6 desktop client and system tray (`MainWindow`, `ActivityTableModel`, `SpinnerWidget`, `IpcClient`, `TrayCoordinator`, `PreferencesDialog`, `OnboardingDialog`, `QuotaWidget`).
- `tests/test_ipc_async.cpp`, `tests/test_onboarding.cpp` - Qt6 asynchronous IPC, UI event-loop, and guided onboarding test suites.
- `bin/neutron-drive`, `install.sh`, `desktop/`, `packaging/` - Unified launcher, installer, systemd user unit, and distribution packaging recipes.
- `docs/` - Technical reference documentation (`data-safety-fixes.md`, `third-party-artifacts.md`).

## Verification Gates

All contributions touching the Rust daemon or C++/Qt6 frontend must pass the release verification gates before submission:

1. **Rust formatting check:**
   ```bash
   cargo fmt --manifest-path crates/proton-drive-daemon/Cargo.toml --all -- --check
   ```
2. **Rust strict lint check:**
   ```bash
   cargo clippy --manifest-path crates/proton-drive-daemon/Cargo.toml --all-targets --all-features -- -D warnings
   ```
3. **Rust unit and integration test suites:**
   ```bash
   cargo test --manifest-path crates/proton-drive-daemon/Cargo.toml --all-targets
   ```
4. **CMake build and headless CTest suite (Rust + Qt6 IPC tests):**
   ```bash
   cmake -S . -B build -DBUILD_TESTS=ON
   cmake --build build -j"$(nproc)"
   QT_QPA_PLATFORM=offscreen ctest --test-dir build --output-on-failure
   ```

## Mock vs. Live Test Boundaries

- **Automated Suites Run Against Isolated Mocks:** All default unit and integration tests execute against `FakeRemoteDrive` and isolated temporary directories (`TempDir`). They must never touch real user XDG directories (`~/.config`, `~/.local`, `~/.cache`) or live Proton accounts.
- **What Automated Tests Do Not Prove:** Passing local mocked tests does not prove live Proton server compatibility, live OpenPGP/SRP-6a authentication flows, token refresh behavior, or kernel FUSE mount durability under real workloads.
- **Live Validation Rules:**
  - The three `#[ignore]` live interoperability tests in `crates/proton-drive-daemon/tests/native_client.rs` require a dedicated, disposable Proton Drive test account with non-sensitive data.
  - Never test unverified changes, FUSE mount experiments, or manual sync runs against personal or critical Proton Drive data.

## Code & Data-Safety Expectations

- Preserve owner-only file and directory permissions (`0700` directories, `0600` files and Unix domain sockets) and `SO_PEERCRED` caller UID verification on IPC connections.
- Never allow background uploads or cache eviction to touch files with open writable handles (`ActivityRegistry`) or stale generations.
- Execute SQLite schema migrations and subtree namespace updates inside explicit transactions so failures roll back cleanly.
- Document known filesystem/sync trade-offs accurately in `docs/data-safety-fixes.md` and `CHANGELOG.md` if behavior changes.

## AI-Assisted and AI-Authored Contributions

Contributions written with the help of an AI tool, or by an AI agent acting on behalf of a person, are welcome on the same terms as any other. What we review is the change, not who or what typed it. Three expectations apply:

- **Disclose it.** If an AI tool or agent wrote the PR or is responding in a thread, say so in the PR description or at the top of the comment (for example, "written with X" or "this comment was drafted with an AI assistant on behalf of Y"). Disclosure is never held against a contribution; omitting it is.
- **A person is accountable.** The [DCO certification](#license-and-sign-off-dco) can only be made by a person. The human behind the account certifies the contribution, answers review questions, and remains responsible if something goes wrong. An agent may help with the work; it cannot carry the responsibility.
- **The bar does not move.** Every claim in a PR must be verifiable by a reviewer: the failing test, the command that was run, the environment, and the actual output. "The model says it works" is not evidence, and a confident summary does not replace a test that fails without the fix. Per [Mock vs. Live Test Boundaries](#mock-vs-live-test-boundaries), mocked `FakeRemoteDrive` tests do not prove live Proton server compatibility, SRP-6a/OpenPGP flows, or kernel FUSE mount durability.

Two practical notes:

- `Co-authored-by:` trailers naming a tool are fine. Links to private chat or agent sessions are not - they are inaccessible to reviewers and do not belong in permanent history.
- High-volume, low-effort submissions (near-identical PRs, unrun changes, or replies that do not engage with review feedback) will be closed regardless of how they were produced.

### Who Speaks for the Project

Only the maintainer account ([@CheckForUpdates](https://github.com/CheckForUpdates)) speaks for this project. Reviews, approvals, or statements about project decisions from any other account represent that person's opinion - helpful community reviews are welcome, and that is what they are.

Impersonating a maintainer is not acceptable, whether by a person or an agent: do not present yourself as part of the maintainer team, post approvals styled as official project decisions, or tell other contributors what the project has decided.

## License and Sign-Off (DCO)

All contributions are licensed under the project's **GNU General Public License v3.0 or later (`GPL-3.0-or-later`)** (inbound = outbound); see [`LICENSE`](LICENSE).

To certify your right to submit each contribution, pull requests must confirm the [Developer Certificate of Origin 1.1](https://developercertificate.org/) using the checkbox in [`.github/PULL_REQUEST_TEMPLATE.md`](.github/PULL_REQUEST_TEMPLATE.md). Commit-level `Signed-off-by:` trailers are not required; the PR checkbox is the certification mechanism. By checking that box, you certify all four clauses of [DCO 1.1](https://developercertificate.org/) in full for the changes submitted in the PR.

(Independently of the DCO, submitting a contribution to this repository on GitHub is also subject to GitHub's Terms of Service inbound = outbound provision, under which contributions are licensed under this repository's `GPL-3.0-or-later` license.)
