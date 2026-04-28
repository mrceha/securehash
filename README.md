<div align="center">

# 🔒 SecureHash

**File Integrity Monitoring via SHA-256 Baseline Comparison**

[![Python 3.10+](https://img.shields.io/badge/python-3.10+-3776AB?style=flat-square&logo=python&logoColor=white)](https://python.org)
[![License: MIT](https://img.shields.io/badge/license-MIT-green?style=flat-square)](LICENSE)
[![No Dependencies](https://img.shields.io/badge/dependencies-none-brightgreen?style=flat-square)]()

</div>

---

SecureHash creates cryptographic snapshots of directory trees and detects unauthorized modifications, additions, or deletions. Zero external dependencies — runs on any system with Python 3.10+.

## Why?

File integrity monitoring is a fundamental security control ([NIST SP 800-53 SI-7](https://csf.tools/reference/nist-sp-800-53/r5/si/si-7/)). Commercial solutions exist, but most are bloated. SecureHash does one thing well: it tells you exactly what changed, when you need to know.

## Quick Start

```bash
# Create a baseline snapshot
python securehash.py baseline ./my_project

# Verify integrity against baseline
python securehash.py verify ./my_project

# Continuous monitoring (every 60 seconds)
python securehash.py watch ./my_project --interval 60
```

## Usage

### Create Baseline

Scans every file recursively, computes SHA-256 hashes, and saves the manifest:

```bash
python securehash.py baseline ./target --exclude __pycache__ .git node_modules
```

This creates `.securehash.json` in the target directory.

### Verify Integrity

Compares the current state against the stored baseline:

```bash
python securehash.py verify ./target
```

Output:
```
⚠ Integrity check failed — 3 change(s) detected.

  Modified (1):
    ~ config/settings.yaml

  Added (1):
    + scripts/backdoor.sh

  Removed (1):
    - docs/api_reference.md

  47 file(s) unchanged.
```

Exit codes: `0` = clean, `1` = error, `2` = changes detected.

### Watch Mode

Runs verification in a loop, useful for monitoring sensitive directories:

```bash
python securehash.py watch ./etc --interval 30
```

```
[14:23:01] ✓ Clean — 312 files verified.
[14:23:31] ✓ Clean — 312 files verified.
[14:24:01] ⚠ 1 change(s) detected!
```

## Design Decisions

- **SHA-256 only** — One algorithm, no configuration surface for downgrade attacks.
- **No timestamps for comparison** — File modification times are trivially spoofable. Only hash comparison determines integrity.
- **Chunked reads** — 8 KB chunks handle multi-gigabyte files without memory pressure.
- **Symlink exclusion** — Prevents symlink-based traversal attacks during scanning.
- **Zero dependencies** — Nothing to supply-chain attack. Standard library only.

## Baseline Format

The `.securehash.json` manifest is human-readable:

```json
{
  "version": "1.2.0",
  "algorithm": "sha256",
  "created_at": "2025-03-15T12:00:00+00:00",
  "root_directory": "/home/user/project",
  "file_count": 48,
  "records": {
    "src/main.py": {
      "path": "src/main.py",
      "sha256": "a1b2c3d4...",
      "size": 2048,
      "modified": 1710504000.0
    }
  }
}
```

## License

MIT — see [LICENSE](LICENSE).
