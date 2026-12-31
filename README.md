# Neutron Drive - Unofficial Proton Drive Client for Linux

A native Linux desktop client and kernel FUSE virtual filesystem for [Proton Drive](https://proton.me/drive), written in **Rust** (`neutron-drive-daemon`) and **C++17 / Qt6** (`neutron-drive-gui`).

Instead of wrapping Proton's web app inside Electron or a browser engine, **Neutron Drive** speaks the Proton Drive protocol directly in pure Rust and mounts your cloud storage as a real POSIX filesystem with strong local data-safety guarantees.

> **Pre-Release & Third-Party Notice:** Neutron Drive (`0.1.0` pre-release) is an independent, unofficial open-source project and is **not** affiliated with, endorsed by, or supported by Proton AG. Automated CI suites validate filesystem and sync invariants against isolated local mocks (`FakeRemoteDrive`); the three opt-in live interoperability tests run manually against a disposable Proton Drive account. Evaluate live FUSE mounts with a dedicated, disposable test account and non-sensitive data before using personal files.

---

## Why Neutron Drive

- **Pure-Rust Files-on-Demand (`/dev/fuse`):** Mounts Proton Drive at `~/NeutronDrive` using `fuser` (`default-features = false`, no C `libfuse` linkage) with instant metadata browsing and on-demand streaming hydration.
- **No Browser Memory Caps:** Streams 4 MiB encrypted/decrypted chunks directly via `pgp 0.21` and `reqwest`/`rustls`, avoiding web-app file-size limits and heavy renderer overhead.
- **Data-Safety First:** Persists dirty intent in transactional SQLite WAL before mutating cached files, protects open writers and in-flight transfers via a shared `ActivityRegistry`, propagates real `fsync`/`flush` durability errors, and recovers interrupted uploads on restart.
- **Everyday Desktop Features:** Offline pinning (with Dolphin & Nautilus context-menu actions), trash restore, transactional conflict resolution (`keep-local`, `keep-remote`, `keep-both`), quota bar, activity view, and guided onboarding.
- **Hardened Local Boundaries:** Owner-only permissions (`0700` dirs / `0600` files & sockets), Unix domain socket IPC gated by Linux `SO_PEERCRED` caller UID verification, `zeroize` secret scrubbing, and Linux Secret Service (`zbus`) / encrypted `SessionVault` storage.
- **Honest Protocol Identification:** Identifies as `external-drive-neutron_drive@0.1.0-alpha+linux` with exponential backoff on `429` and transient `5xx` responses following [`ProtonDriveApps/sdk`](https://github.com/ProtonDriveApps/sdk) usage guidelines.

---

## Architecture

```text
┌────────────────────────────────────────────────────────────────┐
│                  Linux Desktop & User Entrypoints              │
│   Qt6 Desktop / System Tray   ·   CLI   ·   Dolphin / Nautilus │
└───────────────────────────────┬────────────────────────────────┘
                                │ Unix Domain Socket IPC
                                │ (0600, SO_PEERCRED UID check)
                                ▼
┌────────────────────────────────────────────────────────────────┐
│               neutron-drive-daemon (Pure Rust)                 │
│  ┌──────────────────┐  ┌──────────────────┐  ┌──────────────┐  │
│  │  ProtonDriveFUSE │  │    SyncEngine    │  │  Native API  │  │
│  │  /dev/fuse ABI   │  │  Upload / Retry  │  │ SRP-6a / SSO │  │
│  └────────┬─────────┘  └────────┬─────────┘  │ OpenPGP/4MiB │  │
│           └──────────┬──────────┘            └──────┬───────┘  │
│                      ▼                              ▼          │
│         ActivityRegistry (open writers)    RateLimitGate       │
│         SQLite MetadataDB (WAL, atomic)    SessionVault (zbus) │
└────────────────────────────────────────────────────────────────┘
```

### Repository Layout

```text
neutron-drive/
├── CMakeLists.txt                  # CMake build, CTest runner, CPack, and install rules
├── install.sh                      # Installer supporting --prefix, --check, --update, DESTDIR, --uninstall, --purge-data
├── bin/
│   └── neutron-drive               # Unified launcher resolving native binaries
├── desktop/
│   ├── neutron-drive.desktop       # XDG desktop application entry
│   └── neutron-drive.service       # Systemd user service unit for headless operation
├── assets/icons/                   # Original Neutron Drive SVG and PNG icon set (16px to 512px)
├── packaging/
│   ├── arch/PKGBUILD               # Arch Linux PKGBUILD recipe
│   ├── rpm/neutron-drive.spec      # Fedora / RHEL RPM spec
│   ├── flatpak/                    # Experimental Flatpak manifest (see sandbox caveat in docs)
│   ├── dolphin/                    # KDE Dolphin offline-pinning service menu
│   └── nautilus/                   # GNOME Files (Nautilus) pin/unpin scripts
├── .github/workflows/              # CI gates and release packaging
├── docs/
│   ├── data-safety-fixes.md        # Core storage, durability, and concurrency invariants
│   ├── live-testing.md             # Disposable-account live interop and FUSE smoke checklist
│   ├── packaging-and-desktop.md    # Distro packaging, Wayland tray, and file-manager integration
│   ├── third-party-artifacts.md    # SDK compliance, dependency provenance, and crypto migration note
│   └── agent-workflow.md           # Repository agent workflow notes
├── crates/
│   └── proton-drive-daemon/        # Native Rust backend daemon & CLI
│       ├── Cargo.toml              # Rust manifest (fuser, rusqlite, pgp, reqwest, zbus, tokio, clap)
│       ├── src/
│       │   ├── lib.rs              # Library exports and public interfaces
│       │   ├── main.rs             # Daemon and CLI entrypoint
│       │   ├── client.rs           # RemoteDrive trait and FakeRemoteDrive test double
│       │   ├── config.rs           # Atomic configuration management (0700/0600)
│       │   ├── daemon.rs           # Session lifecycle, IPC handlers, and cached status
│       │   ├── fuse_fs.rs          # Kernel FUSE filesystem, inode map, and ActivityRegistry
│       │   ├── ipc.rs              # Unix domain socket IPC server/client with SO_PEERCRED
│       │   ├── metadata_db.rs      # SQLite WAL metadata store, migrations, and crash recovery
│       │   ├── sync_engine.rs      # Upload coordinator with open-writer and pause protection
│       │   └── native/             # Pure-Rust Proton API, SRP-6a, SSO fork, OpenPGP, events, transfers
│       └── tests/                  # Authoritative Rust integration test suites
│           ├── daemon_control.rs   # Daemon lifecycle, configuration, and graceful stop
│           ├── data_safety.rs      # Open-writer coordination and durability error tests
│           ├── installer.rs        # Installer, upgrade, uninstall, and purge safety tests
│           ├── migration.rs        # Transactional schema migrations and path safety
│           ├── namespace.rs        # Move, rename, overwrite, and subtree atomicity tests
│           ├── native_client.rs    # SRP, OpenPGP, transfer, event recovery, and 3 #[ignore] live tests
│           ├── reconciliation.rs   # Remote reconciliation, refresh, and offline recovery
│           ├── security.rs         # IPC peer UID, framing, cache eviction, and vault tests
│           └── test_ipc.rs         # Basic IPC ping/echo round-trip test
├── src/
│   └── gui-cpp/                    # Native C++17 Qt6 desktop & system tray client
│       ├── main.cpp                # GUI application entrypoint
│       ├── MainWindow.hpp / .cpp   # Main status window and activity table view
│       ├── ActivityTableModel.*    # Qt model backing transfer/sync activity history
│       ├── SpinnerWidget.*         # Sync activity indicator widget
│       ├── IpcClient.hpp / .cpp    # Asynchronous non-blocking Qt IPC client
│       ├── TrayCoordinator.*       # Tray icon, notifications, menu actions, and gated polling
│       ├── PreferencesDialog.*     # Login, conflict resolution, error recovery, mount, and cache controls
│       ├── OnboardingDialog.*      # First-run guided onboarding wizard
│       └── QuotaWidget.hpp / .cpp  # Storage quota progress widget
└── tests/
    ├── test_ipc_async.cpp          # Qt event-loop non-blocking IPC, notification, and UI tests
    └── test_onboarding.cpp         # Qt guided onboarding wizard tests
```

---

## Prerequisites

- **C++17 Compiler:** GCC 10+ or Clang 11+
- **CMake:** 3.22 or newer
- **Qt6:** `Core`, `Gui`, `Widgets`, `Network`, and `Test`
- **Rust & Cargo:** 1.70 or newer
- **FUSE:** `fuse3` or `fuse` (`fusermount3` or `fusermount`)
- **Desktop Environment:** X11 or Wayland (KDE Plasma, GNOME with AppIndicator, XFCE, Sway, Hyprland, etc.)

### Debian / Ubuntu
```bash
sudo apt update
sudo apt install build-essential cmake qt6-base-dev qt6-base-dev-tools cargo rustc fuse3 libfuse3-dev
```

### Fedora
```bash
sudo dnf install gcc-c++ cmake qt6-qtbase-devel qt6-qtbase-gui cargo rust fuse3 fuse3-devel
```

### Arch Linux
```bash
sudo pacman -S base-devel cmake qt6-base cargo rust fuse3
```

---

## Building & Testing

```bash
# Configure and build daemon + Qt6 client
cmake -S . -B build -DBUILD_TESTS=ON
cmake --build build -j"$(nproc)"

# Run all authoritative headless test suites (Rust + Qt6)
QT_QPA_PLATFORM=offscreen ctest --test-dir build --output-on-failure
```

CTest executes three suites:
1. `rust_backend_tests` - Rust unit and integration tests (`FakeRemoteDrive` + temp directories)
2. `qt_ipc_async_tests` - Qt non-blocking IPC, notifications, error recovery, and UI tests
3. `qt_onboarding_tests` - Qt guided onboarding wizard tests

You can also run the Rust suite directly:
```bash
cargo test --manifest-path crates/proton-drive-daemon/Cargo.toml --all-targets
```

### Automated vs. Live Verification

- **Automated CI (mocked):** Default suites validate filesystem, concurrency, SQLite recovery, IPC security, and protocol logic against `FakeRemoteDrive`. They never touch your personal files or Proton account.
- **Live interoperability (manual, disposable account):** Three `#[ignore]` tests in `crates/proton-drive-daemon/tests/native_client.rs` verify real Browser SSO login, quota/listing, multi-block (`> 4 MiB`) transfer round-trips, FUSE write/upload, and event polling against Proton Drive servers. See [`docs/live-testing.md`](docs/live-testing.md) for instructions and the desktop smoke checklist.

---

## Installation & Packaging

### Source Installer (`install.sh`)
Compiles native binaries, installs executables to `~/.local/bin` (or `/usr/local/bin` as root), installs desktop entry and icons, and registers the systemd user unit:
```bash
./install.sh
```

Supported flags:
- `--prefix <dir>`: Install prefix (default `~/.local` for unprivileged user, `/usr/local` for root)
- `--check`: Validate Linux, FUSE, Rust, CMake, C++ compiler, and Qt6 prerequisites without writing files
- `--update`: Rebuild native components, stop the running daemon, replace binaries atomically, clear stale mounts/caches cleanly, and restart the daemon if active
- `DESTDIR=<dir>`: Staged package installs without touching host desktop/session state
- `--uninstall`: Remove Neutron Drive binaries/assets under the prefix while preserving config, credentials, metadata, cache, and mount data
- `--purge-data`: Delete local config, credentials, metadata DB, and cache after explicit confirmation (`PURGE` prompt or `--confirm-purge`); never implied by `--uninstall` and never deletes the mount folder or cloud files

### Package-Manager Removal
`install.sh --uninstall` is for source-checkout installs only. Remove distribution packages with your package manager:
- **Debian / Ubuntu (`.deb`):** `sudo apt remove neutron-drive`
- **Fedora / RHEL (`.rpm`):** `sudo dnf remove neutron-drive`
- **Arch Linux:** `sudo pacman -R neutron-drive`

### Distribution Packages & Desktop Integration
```bash
cmake --install build --prefix ~/.local
cpack --config build/CPackConfig.cmake -G DEB -B build/packages
cpack --config build/CPackConfig.cmake -G RPM -B build/packages
cpack --config build/CPackConfig.cmake -G TGZ -B build/packages
```
See [`docs/packaging-and-desktop.md`](docs/packaging-and-desktop.md) for Arch `PKGBUILD`, Fedora RPM/COPR, experimental Flatpak caveats, Wayland tray/Secret Service notes, and KDE Dolphin / GNOME Nautilus offline-pinning actions.

---

## Usage

The unified `neutron-drive` launcher manages the daemon, GUI, and CLI.

### 1. Authenticate
```bash
neutron-drive login
```
Opens Proton sign-in in your browser. Passwords are never stored; session secrets are kept in Linux Secret Service (`org.freedesktop.secrets`) or encrypted local `SessionVault` fallback (`0600`).

### 2. Launch the Desktop Client & Tray
```bash
neutron-drive gui
```
Provides live status badges (*Synced*, *Syncing*, *Paused*, *Offline*, *Error*), storage quota bar, transfer activity window, desktop error/auth notifications, conflict resolution, offline pinning/cache controls, and a direct shortcut to `~/NeutronDrive`.

### 3. CLI Reference

| Command | Action |
|---|---|
| `neutron-drive start` | Start the background daemon |
| `neutron-drive stop` | Cleanly unmount and stop the daemon |
| `neutron-drive status [--json]` | Show daemon, auth, sync, and quota status |
| `neutron-drive mount [path]` | Mount the virtual drive (default: `~/NeutronDrive`) |
| `neutron-drive unmount` | Cleanly unmount the virtual drive |
| `neutron-drive refresh` | Force a metadata resync with cloud |
| `neutron-drive pause` | Pause background uploads |
| `neutron-drive resume` | Resume background uploads |
| `neutron-drive retry-errors` | Re-queue failed sync uploads for retry |
| `neutron-drive clear-errors` | Clear stale sync error diagnostics |
| `neutron-drive clear-cache` | Evict clean downloaded blocks (respects pinned items) |
| `neutron-drive pin <path>` | Pin a file or folder for offline access |
| `neutron-drive unpin <path>` | Unpin a file or folder so it can be evicted |
| `neutron-drive pinned` | List pinned files and folders |
| `neutron-drive resolve-conflict <path> [--strategy ...]` | Resolve a sync error (`keep-local`, `keep-remote`, `keep-both`) |
| `neutron-drive restore-trash <link_id>` | Restore a trashed file or folder in Proton Drive |
| `neutron-drive update` | Run full native rebuild and update (`install.sh --update`) |
| `neutron-drive logout` | Sign out and clear stored credentials |

### 4. Background Systemd User Service
```bash
systemctl --user enable --now neutron-drive.service
```

---

## Data Safety & Security Guarantees

- **Private Permissions:** Mount and metadata directories use mode `0700`; cached/virtual files and IPC sockets use mode `0600`.
- **Authenticated Local IPC:** `$XDG_RUNTIME_DIR/neutron-drive.sock` (fallback `~/.local/share/neutron-drive/daemon.sock`) verifies caller UID via `SO_PEERCRED` before parsing bounded 64 KB frames.
- **Open-Writer & In-Flight Safety:** `ActivityRegistry` blocks background upload and cache eviction for any file with an open writable handle or active transfer. Multi-handle writes use positional offsets without clobbering.
- **Durability & Crash Recovery:** Dirty intent is committed to SQLite WAL before mutating file contents; `fsync`/`flush` surface real sync failures; interrupted `syncing` rows revert to `modified` on restart with their stable `cache_id` preserved.
- **Recoverable Namespace Operations:** Atomic overwrite validation (`ENOTDIR`/`EISDIR`/`ENOTEMPTY`/`EBUSY`), atomic SQLite subtree transactions, and native cross-parent move+rename via Proton Drive's `move-multiple` endpoint.
- **SDK Compliance & Upstream Crypto Migration:** Sends `external-drive-neutron_drive@0.1.0-alpha+linux` on API requests (with `cli-drive@0.9.0` scoped solely to `/auth/v4/sessions/forks*` SSO initiation/polling) and enforces per-family exponential backoff. Proton has announced an upcoming cryptographic model migration (targeted late 2026 / early 2027); see [`docs/third-party-artifacts.md`](docs/third-party-artifacts.md) for current v1 compatibility tracking and the full dependency provenance audit.

---

## Contributing & Security

- Development workflow and verification gates: [`CONTRIBUTING.md`](CONTRIBUTING.md)
- Private vulnerability reporting: [`SECURITY.md`](SECURITY.md)
- Release history: [`CHANGELOG.md`](CHANGELOG.md)

## Disclaimer & License

Neutron Drive is an independent community open-source project and is not officially affiliated with, endorsed by, or operated by Proton AG. Proton Drive is a registered trademark of Proton AG.

Licensed under the **GNU General Public License v3.0 or later (GPL-3.0-or-later)**. See [`LICENSE`](LICENSE) for details.
