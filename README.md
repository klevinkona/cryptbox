<div align="center">

<img src="packaging/cryptbox-256.png" alt="CryptBox Logo" width="96" />

# CryptBox

**Open-source encrypted cloud storage — merge free or paid cloud accounts into one big private drive.**

Connect your free or paid cloud accounts (MEGA, Google Drive, OneDrive, Dropbox, pCloud, S3, WebDAV, or NAS/local), **merge them into one large folder**, and keep every file and filename **encrypted locally** before syncing across **Linux**, **Windows**, and **Android**.

[![Release v1.4.0](https://img.shields.io/badge/release-v1.4.0-0EA5E9?style=flat-square)](https://github.com/klevinkona/cryptbox/releases/tag/v1.4.0)
[![Built with Rust](https://img.shields.io/badge/built%20with-Rust-DEA584?style=flat-square&logo=rust&logoColor=white)](https://www.rust-lang.org/)
[![Platforms](https://img.shields.io/badge/platforms-Linux%20%7C%20Windows%20%7C%20Android-22C58B?style=flat-square)](#downloads)
[![License: MIT](https://img.shields.io/badge/license-MIT-94A3B8?style=flat-square)](LICENSE)

[Why CryptBox](#why-cryptbox) · [Screenshots](#screenshots) · [Downloads](#downloads) · [How It Works](#how-it-works) · [Quick Start](#quick-start) · [Security](#security)

<br />

<img src="design/screenshot-encrypted-vs-local.png" alt="Encrypted in the Cloud vs. Decrypted Locally" width="860" />

*Files stay normal and readable inside `~/CryptBox` on your device — cloud providers only store scrambled ciphertext spread across your merged accounts.*

</div>

---

## Why CryptBox

<table>
<tr>
<td width="33%" valign="top">

**Encrypted on Your Device**

Files, filenames, and folder names are encrypted locally (`XSalsa20/Poly1305` + `AES-256-EME`) before upload. Cloud providers only see unreadable ciphertext.

</td>
<td width="33%" valign="top">

**Merge Accounts Into One Big Drive**

Add multiple free or paid accounts and pool their space into one unified folder (e.g. `20 GB + 15 GB + 10 GB = 45 GB`). Add more accounts anytime to grow storage, with optional **2x Mirror** for important folders.

</td>
<td width="33%" valign="top">

**Free & Paid Cloud Support**

Mix and match MEGA, Google Drive, OneDrive, Dropbox, pCloud, Proton Drive, WebDAV/Nextcloud, S3/B2/R2/MinIO, SFTP, or local/NAS folders — or 1-click import `rclone.conf`.

</td>
</tr>
</table>

---

## Screenshots

### Home & Merged Storage Pool
Combined storage capacity across all merged accounts, quick **Sync Now** / **Open Folder** actions, and live activity.

![Home and Merged Storage Pool](design/screenshot-dashboard.png)

### Merge Cloud Accounts
Combine multiple free or paid providers (MEGA, Google Drive, pCloud, S3, NAS, etc.) into one encrypted drive.

![Merge Multiple Cloud Accounts](design/mockup-accounts.jpg)

### Guided Setup Wizard
Create a new encrypted vault or connect an existing device over LAN / `.cryptbox` bundle.

![Guided Setup Wizard](design/screenshot-wizard.png)

### App Icon & Tray Status
Live system tray status indicators for Up to Date, Syncing, Paused, and Error.

![App Icon and Tray Status](design/mockup-icon.jpg)

---

## Downloads

Pre-built binaries are published on the [**v1.4.0 GitHub Release**](https://github.com/klevinkona/cryptbox/releases/tag/v1.4.0):

| Platform | Package | Notes |
| :--- | :--- | :--- |
| **Linux** (Debian / Ubuntu) | [`cryptbox_1.4.0_amd64.deb`](https://github.com/klevinkona/cryptbox/releases/download/v1.4.0/cryptbox_1.4.0_amd64.deb) | Bundles `rclone v1.73.5`, Nautilus extension, system tray & systemd user services |
| **Linux** (Fedora / RHEL) | [`cryptbox-1.4.0-1.x86_64.rpm`](https://github.com/klevinkona/cryptbox/releases/download/v1.4.0/cryptbox-1.4.0-1.x86_64.rpm) | RPM package with desktop entry, tray & systemd user units |
| **Linux** (Portable) | [`cryptbox-1.4.0-linux-x64.tar.gz`](https://github.com/klevinkona/cryptbox/releases/download/v1.4.0/cryptbox-1.4.0-linux-x64.tar.gz) | Portable x86_64 tarball |
| **Windows** (x64 Installer) | [`CryptBox-1.4.0-windows-x64-setup.exe`](https://github.com/klevinkona/cryptbox/releases/download/v1.4.0/CryptBox-1.4.0-windows-x64-setup.exe) | Bundles `rclone.exe`, Explorer context menu, tray autostart & uninstaller |
| **Windows** (x64 Portable) | [`CryptBox-1.4.0-windows-x64-portable.zip`](https://github.com/klevinkona/cryptbox/releases/download/v1.4.0/CryptBox-1.4.0-windows-x64-portable.zip) | Extract and run `cryptbox.exe` |
| **macOS** (Apple Silicon) | [`CryptBox-1.4.0-macos-arm64.dmg`](https://github.com/klevinkona/cryptbox/releases/download/v1.4.0/CryptBox-1.4.0-macos-arm64.dmg) | `.app` bundle + `rclone` inside a DMG |
| **Android** (ARM64 APK) | [`CryptBox-1.4.0-android-arm64.apk`](https://github.com/klevinkona/cryptbox/releases/download/v1.4.0/CryptBox-1.4.0-android-arm64.apk) | Signed APK bundling `rclone v1.73.5`, Camera Upload & Memories |
| **Checksums** | [`SHA256SUMS.txt`](https://github.com/klevinkona/cryptbox/releases/download/v1.4.0/SHA256SUMS.txt) | SHA-256 hashes for all release packages |

---

## How It Works

```mermaid
flowchart LR
    Local["~/CryptBox<br/>(Decrypted Locally)"] <-->|"rclone bisync"| Crypt["rclone crypt<br/>(XSalsa20 + AES-256-EME)"]
    Crypt <--> Union["rclone union<br/>(Most Free Space)"]
    Union <--> A1["MEGA"]
    Union <--> A2["Google Drive"]
    Union <--> A3["pCloud / S3 / WebDAV / NAS"]
```

- **`crypt` sits above `union`**: every account shares one encryption key and zero plaintext filenames or contents ever leave your device.
- **`create_policy = mfs`**: new uploads automatically go to whichever account currently has the most free space.
- **Automatic background sync**: `cryptbox daemon` watches local edits (`inotify` / `ReadDirectoryChangesW`), syncs deltas via `rclone bisync`, and uses encrypted P2P LAN Sync when peer devices are on the same Wi-Fi.

---

## Quick Start

### Linux (Debian / Ubuntu)

```bash
sudo apt install ./cryptbox_1.4.0_amd64.deb
cryptbox gui
```

To enable background sync on login:

```bash
systemctl --user daemon-reload
systemctl --user enable --now cryptbox-daemon.service
```

### Windows & Android

- **Windows**: Run `CryptBox-1.4.0-windows-x64-setup.exe` (or unzip the portable archive) and follow the Setup Wizard.
- **Android**: Install `CryptBox-1.4.0-android-arm64.apk` (Android 7.0+ ARM64) and follow the Setup Wizard.

### Add Another Device

1. On your first machine, open **Multi-Device** and start **LAN Pairing** (6-digit code / QR) or export an encrypted `.cryptbox` bundle (`cryptbox export --out my-vault.cryptbox --passphrase '...'`).
2. On your second machine (Linux, Windows, or Android), choose **Connect Existing Vault** during setup to pair over LAN (`ML-KEM-1024 + X25519`) or import the `.cryptbox` file.
3. Click **Sync Now** to pull and decrypt your vault.

---

<details>
<summary><strong>CLI Reference</strong> (click to expand)</summary>

| Command | Description |
| :--- | :--- |
| `cryptbox` / `cryptbox gui` | Launch the desktop GUI |
| `cryptbox daemon` / `tray` | Run the background sync daemon or system tray indicator |
| `cryptbox init [--save-recovery FILE]` | Create a new encrypted vault from the CLI |
| `cryptbox account add-mega \| add-oauth \| add-local \| add-custom` | Add cloud or local/NAS accounts to the merged pool |
| `cryptbox account list \| test \| quota \| remove \| rebalance` | Inspect, rebalance, or safely migrate & remove accounts |
| `cryptbox sync [--resync] [--dry-run]` | Run an immediate bidirectional encrypted sync |
| `cryptbox pull [--raw-account NAME]` | Pull cloud vault files (or plain files from a raw account) locally |
| `cryptbox selective [list \| exclude \| include \| only]` | Keep specific folders cloud-only on this machine |
| `cryptbox mirror [add \| remove \| list]` | Mirror important folders across 2 separate cloud accounts |
| `cryptbox versions [list \| cloud-list \| restore \| rewind]` | Browse encrypted Trash & point-in-time Vault Rewind |
| `cryptbox share [create \| open \| web \| pubkey \| open-pq]` | Share encrypted `.cbshare`, `.cbshare.html#key`, or passwordless PQ shares |
| `cryptbox webdav [start \| stop \| status]` | Local authenticated WebDAV gateway (`127.0.0.1:8085`) |
| `cryptbox relay-server [--bind ADDR]` | Built-in zero-knowledge WAN push relay server |
| `cryptbox doctor [--json]` / `cryptbox security` | Self-diagnostics and post-quantum security audit |
| `cryptbox export` / `import` | Export or import Argon2id + AES-256-GCM `.cryptbox` bundles |

</details>

<details>
<summary><strong>Build from Source</strong> (click to expand)</summary>

```bash
cargo test && cargo clippy --all-targets -- -D warnings
./packaging/build-deb.sh       # Linux .deb
./packaging/build-rpm.sh       # Linux .rpm
./packaging/build-windows.sh   # Windows NSIS + Portable zip
./packaging/build-android.sh   # Android ARM64 signed APK
```

</details>

---

## Security

- **Cloud Data (`rclone crypt`)**: `XSalsa20 + Poly1305` for file contents and `AES-256-EME` for filenames & directories.
- **Device Pairing & LAN Sync**: Downgrade-proof **NIST FIPS 203 `ML-KEM-1024` + `X25519`** hybrid key exchange with `HKDF-SHA512` and dual-cipher (`XChaCha20-Poly1305` + `AES-256-GCM`).
- **Local Secrets & Integrity**: `config.toml` and `rclone.conf` encrypted at rest via OS Keyring (GNOME Keyring / Windows DPAPI / Android Keystore) or RAM-only passphrase mode, with `ML-DSA-87 + Ed25519` signed cloud manifests. See [SECURITY.md](SECURITY.md) for details.
- **Redundancy Note**: `rclone union` pools capacity like JBOD by default; enable **2x Mirror** for critical folders and never rely on a single free cloud account as your only copy.

---

## License

Released under the [MIT License](LICENSE).
