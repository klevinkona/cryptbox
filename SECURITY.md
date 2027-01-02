# Security Policy

## Supported Versions

Only the latest release of **CryptBox** (`v1.3.x`) receives security updates.

## Cryptographic Design Summary

- **File Content Encryption (At Rest):** `XSalsa20 + Poly1305` (256-bit symmetric, NaCl SecretBox via `rclone crypt`) — quantum-resistant (~128-bit post-quantum security under Grover's algorithm).
- **Filename & Directory Encryption:** `AES-256-EME` (base32 encoded).
- **Device Pairing (LAN / QR):** Hybrid **NIST FIPS 203 `ML-KEM-1024` (Level 5) + `X25519`** key exchange + `AES-256-GCM`, single-use, 5-minute TTL, 3-attempt lockout.
- **Profile Bundles (`.cryptbox`) & Encrypted Shares (`.cbshare`):** `Argon2id` (64 MiB, 3 iterations, 256-bit salt) + `AES-256-GCM` + SHA-256 integrity verification.
- **Local Secret Storage:** OS Keyring (`secret-tool` / GNOME Keyring on Linux, DPAPI on Windows, Android Keystore AES-256-GCM on Android).

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities.

Instead, report vulnerabilities privately via:
- **GitHub Security Advisories** (preferred once enabled), or
- Email: **klevin@duck.com** with `[CryptBox Security]` in the subject line.

Include steps to reproduce, affected version/platform, and potential impact. We aim to acknowledge reports within 48 hours and coordinate a fix before public disclosure.
