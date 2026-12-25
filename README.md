# scuttle

**A data sanitization framework for block devices and filesystems — written in Rust.**



![scuttle-ss](./scuttle-ss.png)



Scuttle is a from-scratch Rust implementation of the data sanitization
principles pioneered by DBAN and nwipe, which inspired this project. It provides block-device wiping,
free-space-only wiping, firmware-level secure erase, SMART health monitoring,
TPM-bound crypto erase, and cryptographically signed audit certificates.

## What scuttle does

Scuttle securely erases storage media using one of ten wipe methods, eleven
modern profiles, or a policy engine that selects the method based on device
type. After wiping, scuttle produces an audit certificate in one of six
formats (JSON, PDF, XML, CSV, HTML, YAML) with optional Ed25519, OpenPGP
or X.509 signatures.

A wipe stops cleanly on Ctrl-C (or SIGTERM/SIGHUP): the current block
finishes, the certificate records the run as `aborted` with the bytes
written so far, and scuttle exits with status 130. A second Ctrl-C exits at
once.

## Key features

- **12 PRNG providers**: ChaCha20, AES-256-CTR, ISAAC-64, BLAKE3-XOF,
  XChaCha20, SHAKE128, SHAKE256, Salsa20, MT19937, XOROSHIRO-256,
  SplitMix64, Lagged Fibonacci. Each ships with KAT self-tests.
- **4 hash providers**: SHA-256, SHA-512, BLAKE2b-512, BLAKE3-256.
- **20 profiles**: 9 legacy (zero, one, random, DoD, Gutmann, RCMP, HMG,
  Schneier, BMB) + 11 modern (Quick Clear, Modern Random, NIST Clear,
  NIST Purge, Enterprise, Paranoid, Research, Forensic, Government, Air
  Gap, Custom).
- **Policy engine**: selects the wipe method based on device media class
  (HDD, SSD, NVMe, PMEM, eMMC, virtual) and operator intent (QuickClear,
  NistPurge, Paranoid, etc.).
- **Firmware erase**: ATA Secure Erase (standard + Enhanced), NVMe Sanitize
  (Block/Crypto/Overwrite) with status polling, NVMe Format NVM, SCSI
  Sanitize, SCSI Format Unit, TRIM (BLKDISCARD), FITRIM, HPA/DCO detect
  and disable, PMEM crypto erase (ndctl), eMMC sanitize (mmc-utils). Each
  device is probed for what it supports (frozen/locked ATA security, NVMe
  SANICAP/OACS, SCSI SANITIZE) before a profile relies on it.
- **I/O control**: forward, reverse or scattered block order, O_DIRECT,
  periodic fdatasync, retries and bad-block skipping with failed LBA ranges
  in the certificate, host-managed zoned (SMR/ZNS) zone resets.
- **Free-space-only mode**: fills filesystem free space with temp files
  containing the wipe pattern, reads them back to verify, then deletes
  them. User data is untouched.
- **SMART data**: reads health, temperature, wear-level, error count, and
  NVMe health log via `smartctl --json`.
- **TPM erasing**: seals a random volume key in the TPM (optionally bound
  to PCRs) for use as a LUKS key; evicting it later makes the encrypted
  volume unrecoverable.
- **Verification**: none, final pass, every pass, spot (5% of blocks),
  or full statistical (Shannon entropy, chi-square, byte frequency). The
  final verify also hashes the whole device into the certificate. A
  mismatch marks the wipe as failed.
- **Audit certificates**: JSON (sorted keys, deterministic), PDF (A4
  single-page, optional host tag and duplex blank page), XML, CSV, HTML
  (self-contained), YAML. Signing with Ed25519 (built in), OpenPGP (gpg)
  or X.509 CMS (openssl), and `scuttle verify-sig` to check a signature.
- **Merkle tree**: SHA-256 Merkle tree over per-block hashes for
  third-party verifiability.
- **Job scheduler**: sequential, parallel (thread pool), priority, and
  groups modes for multi-device wipes.
- **Batch mode**: YAML or JSON spec file for automated multi-device wipes.
- **JSON API**: Unix-domain-socket server (mode 0600) for programmatic
  control, including starting, polling and cancelling a wipe.
- **TUI**: interactive terminal UI with device list, detail pane, live
  progress and command palette. Ctrl-C cancels a running wipe, otherwise
  quits.
- **Security hardening**: secure memory (zeroize on drop), constant-time
  comparison (subtle), startup KAT self-tests, continuous RNG health
  checks (NIST SP 800-90B), and a FIPS build (`--features fips`) that
  offers only AES-256-CTR, SHAKE128/256, SHA-256 and SHA-512.
- **Legacy compatibility**: accepts the nwipe CLI flags (`--sync`,
  `--directio`, `--prng-benchmark`, `--pdftag`, `--autopoweroff`,
  `--exclude`, `--nousb`, `--nosignals` and the rest) with their nwipe
  meaning. Invoking via a `nwipe` symlink enables legacy compatibility mode
  automatically.
- **SBOM**: CycloneDX 1.4 Software Bill of Materials generation.

## Build

```bash
cargo build --workspace --release
# FIPS build: FIPS-eligible PRNGs and hashes only
cargo build --workspace --release --features scuttle-cli/fips
```

Rust 1.88 or newer. The binary is at `target/release/scuttle`. For legacy
compatibility, create a symlink: `ln -s scuttle target/release/nwipe`.

## Quick start

See [quickstart.md](quickstart.md) for detailed examples.

```bash
# List block devices
scuttle list

# Wipe a loopback file
scuttle wipe /tmp/test.bin --method dod --certificate json

# Wipe with a modern profile (policy-driven)
scuttle wipe /dev/sdX --profile paranoid --certificate all \
    --i-know-this-destroys-data

# Wipe free space only (user data untouched)
scuttle wipe /mnt/data --freespace-only --method zero

# Read SMART data
scuttle smart /dev/sda

# Run startup self-tests
scuttle selftest

# Generate a CycloneDX SBOM
scuttle sbom > scuttle-sbom.json
```

## Project layout

```
scuttle/
├── crates/
│   ├── scuttle-hash/        SHA-256, SHA-512, BLAKE2b-512, BLAKE3-256
│   ├── scuttle-prng/        12 PRNG providers with KAT self-tests
│   ├── scuttle-devices/     Block device discovery via sysfs
│   ├── scuttle-media/       NIST 800-88 media classification
│   ├── scuttle-methods/     10 legacy wipe methods
│   ├── scuttle-verify/      Static, PRNG, spot, block, statistical verify
│   ├── scuttle-audit/       JSON, XML, CSV, HTML, YAML, Merkle tree
│   ├── scuttle-profiles/    20 profiles (9 legacy + 11 modern)
│   ├── scuttle-pdf/         PDF certificate exporter
│   ├── scuttle-freespace/   Free-space-only file-fill wipe
│   ├── scuttle-policy/      Policy engine (media class → wipe plan)
│   ├── scuttle-benchmark/   PRNG and hash throughput benchmarks
│   ├── scuttle-firmware/    ATA SE, NVMe Sanitize, SCSI, TRIM, HPA/DCO, PMEM, eMMC
│   ├── scuttle-signing/     Ed25519, OpenPGP and X.509 signing
│   ├── scuttle-smart/       SMART data via smartctl
│   ├── scuttle-tpm/         TPM 2.0 key seal/erase
│   ├── scuttle-scheduler/   Sequential, parallel, priority, groups
│   ├── scuttle-tui/         Interactive terminal UI
│   ├── scuttle-batch/       YAML/JSON batch spec parser
│   ├── scuttle-jsonapi/     Unix-socket JSON API server
│   ├── scuttle-security/    Secure memory, constant-time, KAT, RNG health
│   ├── scuttle-conformance/ NIST 800-88 reports, SBOM, API stability
│   ├── scuttle-core/        Wipe engine + lifecycle
│   └── scuttle-cli/         CLI binary (scuttle)
├── profiles/                20 profile TOML files
├── docs/
│   └── MANIFEST.md          Architectural reference
├── LICENSE                  GPLv2 full text
└── Cargo.toml               Workspace manifest
```

## License

GPL-2.0-or-later. See [LICENSE](LICENSE) for the full text.

## Acknowledgements

Scuttle was inspired by the work of Darik Horn (DBAN), Martijn van Brummelen
(nwipe), Andy Beverley (nwipe), Bob Jenkins (ISAAC), Makoto Matsumoto and
Takuji Nishimura (Mersenne Twister), and Fabian Druschke (XOROSHIRO-256,
ALFG). The nwipe and DBAN projects informed legacy method patterns, PRNG semantics,
and the PDF certificate layout. All Rust code is original.
