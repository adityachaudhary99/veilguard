<p align="center">
  <h1 align="center">VeilGuard</h1>
  <p align="center">
    <strong>Universal code obfuscation tool — free, open-source, no limits.</strong>
  </p>
  <p align="center">
    <img src="https://img.shields.io/badge/status-paused-yellow" alt="status: paused">
    <img src="https://img.shields.io/badge/license-MIT-blue" alt="license: MIT">
    <img src="https://img.shields.io/badge/rust-2024_edition-orange" alt="rust 2024 edition">
  </p>
  <p align="center">
    <a href="#features">Features</a> &bull;
    <a href="#quick-start">Quick Start</a> &bull;
    <a href="#how-it-works">How It Works</a> &bull;
    <a href="#cli-reference">CLI Reference</a> &bull;
    <a href="#roadmap">Roadmap</a> &bull;
    <a href="#contributing">Contributing</a>
  </p>
</p>

---

> **⏸️ Status: Paused.** Phase 1 (the Python MVP) is complete — it compiles and passes its 66-test suite. The project is **not actively maintained** at the moment and Phase 2+ (multi-language IR) is on hold. Forks, issues, and PRs are still welcome.

VeilGuard is a **high-performance code obfuscation tool** built in Rust. It protects your Python source code through AST-based identifier renaming, per-string nonce encryption, control-flow flattening, JIT function encryption, and output integrity verification — all parameterized by a **secret seed** that makes every user's output unique, even though the tool is fully open-source.

> **Think of it as:** PyArmor, but free, open-source, and eventually universal across languages.

## Why VeilGuard?

| | PyArmor | VeilGuard |
|---|---|---|
| **Price** | $59-$512/year | **Free forever** |
| **Languages** | Python only | Python now, JS/Java/C#/C++/Go planned |
| **Open Source** | No | Yes, MIT Licensed |
| **String Encryption** | Pro only ($512) | Built-in (per-string nonce, HMAC-derived keys) |
| **Control-Flow Flattening** | Pro only | Built-in |
| **Device Binding** | Yes | Yes (MAC, hostname, HDD serial, OS) |
| **License Keys** | Yes | Yes, Ed25519 signed |
| **Unique Output** | Same algorithm for everyone | Seed-based — every user's output is different |
| **Integrity Protection** | No | HMAC-SHA256 manifest for all output files |

## Features

### Phase 1 — Python MVP (Complete)

- **AST-Based Identifier Renaming** — Real Python AST analysis via rustpython-parser. Handles classes, functions, variables, tuple unpacking, walrus operator, comprehensions, decorators, cross-file consistency. Class methods preserved (attribute access safety).
- **Per-String Nonce Encryption** — Each string gets a unique 8-byte nonce. XOR key derived via HMAC-SHA256 from seed hash + nonce. **No plaintext key in output** — only the nonce is visible. Randomized decoder function name.
- **Control-Flow Flattening** — Decomposes function bodies into basic blocks, generates `while True` / `if/elif` state machine dispatcher with randomized 6-digit state numbers, opaque predicates, and dead code injection.
- **Wrap Mode (JIT Decrypt)** — Encrypts each function body with AES-256-CTR (per-function key). Function replaced with self-decrypting stub that calls the native Rust runtime on first invocation. Plaintext source never on disk.
- **Native Rust Runtime** — Compiled via PyO3 as `_veilguard.pyd` (Windows) / `.so` (Linux). Provides bytecode decryption, integrity verification, anti-debug checks, and license validation. Auto-bundled with obfuscated output.
- **Output Integrity Manifest** — HMAC-SHA256 of every output file, written as `_vg_manifest.json`. Runtime verifies on startup — detects any tampered files.
- **Ed25519 License Keys** — Signed JSON with optional expiry + device binding. Runtime enforces at startup.
- **Device Fingerprinting** — Collects hostname, MAC address, HDD serial, OS, architecture. License keys can be locked to specific hardware.
- **Anti-Debug Detection** — Checks for debuggers at runtime (Windows: `IsDebuggerPresent`, Linux: TracerPid).
- **PyInstaller Integration** — `veilguard freeze` generates `.spec` files that bundle the runtime, loader, manifest, and all obfuscated files. Supports `--onefile` and directory modes.
- **BCC Mode (Cython Bridge)** — Opt-in compilation of marked functions (`# veilguard: compile` or `@vg_compile`) to C extensions via Cython for maximum performance.
- **Encrypted Bytecode** — `.vgc` format with VeilGuard header. Custom import hook (`_vg_loader.py`) decrypts in memory via the native runtime.
- **Secret Seed Model** — 256-bit random seed. All obfuscation is deterministic from this seed — same algorithm (public), unique parameterization (private).

## Quick Start

### Prerequisites

- [Rust](https://rustup.rs/) 1.85+ (2024 edition)
- Python 3.8+ (only needed for building the native runtime and running obfuscated code)

### Install from Source

```bash
git clone https://github.com/adityachaudhary99/veilguard.git
cd veilguard

# Full build (requires Python for the native runtime):
cargo build --release

# Without native runtime (no Python needed):
cargo build --release --workspace --exclude veilguard-runtime
```

The binary will be at `target/release/veilguard` (or `veilguard.exe` on Windows).

### Basic Usage

```bash
# 1. Initialize a project (creates .veilguard/ with secret seed + config)
cd your-python-project
veilguard init --name my_app --language python

# 2. Obfuscate (all transforms on by default, including wrap mode + runtime bundling)
veilguard obfuscate src/ --output dist --recursive --entry main.py

# 3. Run the obfuscated code
python dist/main.py
```

### With Control-Flow Flattening

```bash
veilguard obfuscate src/ -o dist -r --entry main.py --flatten
```

### Standalone Mode (No Native Runtime)

```bash
# Disables wrap mode and runtime bundling — output is pure Python
veilguard obfuscate src/ -o dist -r --entry main.py --no-wrap --no-runtime
```

### License Keys

```bash
# Generate a key that expires in 30 days
veilguard keygen --expire 30 --output dist/veilguard.lic

# Generate a device-bound key
veilguard keygen --expire 90 --bind-device --output dist/veilguard.lic

# Check device fingerprint
veilguard device
```

### PyInstaller Bundling

```bash
# Generate a .spec file for directory-mode bundle
veilguard freeze --dist dist --entry main.py --name my_app

# Generate a single-file executable spec
veilguard freeze --dist dist --entry main.py --name my_app --onefile

# Build with PyInstaller
pyinstaller dist/my_app.spec
```

## How It Works

### The Secret Seed Model

When you run `veilguard init`, a cryptographically random 256-bit seed is generated. **Every obfuscation decision** is derived deterministically from this seed via HMAC-SHA256:

```
Seed (256-bit secret)
  |-- HMAC("str:" + nonce)       --> Per-string XOR encryption key
  |-- HMAC("wrap:func_name")     --> Per-function AES-256-CTR key
  |-- HMAC("cff_func_s0")       --> CFF state number randomization
  |-- HMAC("rename_<name>")      --> Per-identifier obfuscated name
  |-- HMAC("bytecode_aes")       --> Bytecode encryption key
  |-- HMAC("ed25519_signing")    --> License key signing keypair
  |-- HMAC("runtime_auth")       --> Runtime seed hash
  '-- HMAC("integrity_hmac")     --> Output file integrity key
```

This means:
- **Same code + same seed = same output** (reproducible builds)
- **Same code + different seed = completely different output** (unique per user)
- **Open-source algorithms + secret seed = no universal deobfuscator possible**

### Obfuscation Pipeline

```
Source .py files
  |
  v
  Control-Flow Flattening (cff.rs)
  -- State machine dispatcher per function, opaque predicates, dead code
  |
  v
  Identifier Renaming (renamer.rs)
  -- AST-based positional replacement, cross-file consistent
  |
  v
  String Encryption (strings.rs)
  -- Per-string nonce + HMAC-derived key, no plaintext key in output
  |
  v
  Wrap Mode (wrap.rs)
  -- AES-256-CTR encrypt each function body, self-decrypting stub
  |
  v
  Runtime Init Injection (lib.rs)
  -- Entry point gets _veilguard.init() with license + integrity checks
  |
  v
  Import Hook Generation (lib.rs)
  -- _vg_loader.py for encrypted .vgc bytecode modules
  |
  v
  Integrity Manifest (integrity.rs)
  -- HMAC-SHA256 of all output files, verifiable at runtime
```

### Example

**Before:**
```python
class SecretEngine:
    def __init__(self, api_key):
        self.api_key = api_key
        self.base_url = "https://api.secret-service.com/v2"

    def authenticate(self):
        token = self.api_key + ":verified"
        return token

def calculate_hash(value):
    result = 0
    for char in value:
        result = result * 31 + ord(char)
    return hex(result)
```

**After (with CFF + renaming + string encryption):**
```python
def _vgd_bc70de90(_d, _n):
    import hmac as _h, hashlib as _hl
    _k = _h.new(bytes.fromhex('2134...'), b'str:' + _n, _hl.sha256).digest()
    return bytes(a ^ b for a, b in zip(_d, (_k * ((len(_d)//32)+1))[:len(_d)])).decode()

class _vg_3faa0905f5eb:
    def __init__(self, _vg_c6d2a30bb11d):
        _vg_s = 797236
        while True:
            if _vg_s == 797236 and ((84 * 84 + 12) % 2 == 0):
                self.api_key = _vg_c6d2a30bb11d
                _vg_s = 515794
            elif _vg_s == 515794 and ((77 * 77 + 48) % 2 == 1):
                self.base_url = _vgd_bc70de90(bytes.fromhex('fe06...'), bytes.fromhex('a91d...'))
                _vg_s = 759077
            elif _vg_s == 759077:
                break

def _vg_7a3c1e09b240(_vg_d62f8b10c1a9):
    _vg_s = 340125
    while True:
        if _vg_s == 340125 and ((51 * 51 + 22) % 2 == 1):
            _vg_7334fec372b6 = 0
            _vg_s = 891042
        elif _vg_s == 891042:
            for _vg_2dc3668ded03 in _vg_d62f8b10c1a9:
                _vg_7334fec372b6 = _vg_7334fec372b6 * 31 + ord(_vg_2dc3668ded03)
            _vg_s = 445710
        # ... more states with opaque predicates and dead code ...
```

## Project Structure

```
veilguard/
+-- Cargo.toml                  # Workspace root (edition 2024)
+-- crates/
|   +-- veilguard-cli/          # Binary -- CLI (clap)
|   |   +-- src/commands/       # init, obfuscate, keygen, config, device, freeze
|   +-- veilguard-core/         # Library -- config, seed, crypto, error types
|   +-- veilguard-python/       # Library -- Python obfuscation frontend
|   |   +-- src/
|   |       +-- renamer.rs      # AST-based identifier renaming (two-pass, cross-file)
|   |       +-- strings.rs      # Per-string nonce encryption (HMAC-derived keys)
|   |       +-- cff.rs          # Control-flow flattening (state machine + opaque predicates)
|   |       +-- wrap.rs         # JIT wrap mode (AES-256-CTR per-function encryption)
|   |       +-- integrity.rs    # Output integrity manifest (HMAC-SHA256)
|   |       +-- bcc.rs          # BCC mode (Cython bridge for compiled functions)
|   |       +-- bytecode.rs     # Python bytecode encryption (.vgc format)
|   +-- veilguard-keygen/       # Library -- Ed25519 license keys + device binding
|   +-- veilguard-runtime/      # cdylib -- Python C-extension via PyO3
|       +-- src/
|           +-- antidebug.rs    # Debugger detection (Windows + Linux)
|           +-- antitamper.rs   # Integrity manifest verification
|           +-- license.rs      # License validation + device binding enforcement
|           +-- loader.rs       # Bytecode decryption (AES-256-CTR)
+-- test_project/               # Sample Python project for manual testing
```

## CLI Reference

| Command | Description |
|---|---|
| `veilguard init -n <name> -l python` | Initialize project (generates seed + config) |
| `veilguard obfuscate <input> -o <output> -r` | Obfuscate Python files (recursive) |
| `veilguard obfuscate <input> -o <output> -r --flatten` | With control-flow flattening |
| `veilguard obfuscate <input> -o <output> --no-wrap --no-runtime` | Standalone mode (pure Python output) |
| `veilguard keygen -e 30 -o dist/veilguard.lic` | Generate license key (30-day expiry) |
| `veilguard keygen -e 30 -b -o dist/veilguard.lic` | Device-bound license key |
| `veilguard freeze --dist dist --entry app.py` | Generate PyInstaller spec file |
| `veilguard freeze --dist dist --entry app.py --onefile` | PyInstaller spec (single-file exe) |
| `veilguard config --show` | Display project configuration |
| `veilguard device` | Print device fingerprint |

Run `veilguard <command> --help` for all options.

## Roadmap

| Phase | Scope | Status |
|---|---|---|
| 1 | **Python MVP** — AST renaming, string encryption, CFF, wrap mode, integrity, license keys, PyInstaller, BCC | Complete |
| 2 | **Core IR + JavaScript** — Language-agnostic IR, migrate Python transforms, JS frontend (tree-sitter) | Planned |
| 3 | **JVM + .NET** — Java bytecode + C# IL manipulation | Planned |
| 4 | **LLVM Passes** — C/C++/Rust obfuscation via LLVM IR | Planned |
| 5 | **Virtualization Engine** — Custom VM with seed-parameterized opcodes | Planned |
| 6 | **Go + Ecosystem** — Go frontend, plugin SDK, WebUI, documentation | Planned |

## Security Model

VeilGuard's security does **not** rely on obscurity — the algorithms are fully open-source. Security comes from:

1. **Your secret seed** — Without it, attackers must brute-force a 256-bit key space
2. **Per-user uniqueness** — A deobfuscator built for one user's output won't work on another's
3. **Layered defense** — Each technique (renaming, string encryption, CFF, wrap mode) adds independent protection
4. **Native runtime** — Decryption happens in compiled Rust code, not interpretable Python
5. **Integrity verification** — HMAC-SHA256 manifest detects any tampering with output files

**Never commit your `seed.json` to version control.** It's your master key.

## Contributing

Contributions are welcome! See [CONTRIBUTING.md](CONTRIBUTING.md) for guidelines.

Areas where help is especially needed:
- Tree-sitter integration for JavaScript/TypeScript frontend
- Testing on large real-world Python codebases
- Junk code templates for dead code injection
- Performance optimization of AST parsing

## License

MIT — See [LICENSE](LICENSE) for details.

---

<p align="center">
  Built with Rust
</p>
