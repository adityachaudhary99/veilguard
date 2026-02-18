# CLAUDE.md — VeilGuard

## What Is This?

VeilGuard is a universal code obfuscation tool written in Rust. Free, open-source, no license restrictions. Currently in **Phase 1 (Python MVP)**.

## Project Structure

```
veilguard/
├── Cargo.toml                  # Workspace root (edition 2024)
├── crates/
│   ├── veilguard-cli/          # Binary — `veilguard` CLI (clap)
│   ├── veilguard-core/         # Library — config, seed, crypto, error types
│   ├── veilguard-python/       # Library — Python frontend (renamer, strings, cff, wrap, integrity, bytecode)
│   ├── veilguard-keygen/       # Library — Ed25519 license key generation + device binding
│   └── veilguard-runtime/      # cdylib — Python C-extension via pyo3 (_veilguard.pyd/.so)
├── test_project/               # Sample Python project for manual testing
│   ├── .veilguard/             # Generated config + seed (seed.json is gitignored)
│   ├── app.py                  # Simple test file
│   └── fastapi_demo/           # Multi-file test (FastAPI-like)
└── implementation_plan.md      # Full 6-phase roadmap (outside repo, in parent dir)
```

## Build Commands

```bash
# Full workspace (requires Python for pyo3):
cargo build

# Everything except the pyo3 runtime (no Python needed):
cargo build --workspace --exclude veilguard-runtime

# Check (fast compile check):
cargo check --workspace --exclude veilguard-runtime

# Tests:
cargo test --workspace --exclude veilguard-runtime

# Release build:
cargo build --release --workspace --exclude veilguard-runtime

# Run CLI:
cargo run -p veilguard-cli -- <subcommand>
```

**Note:** `veilguard-runtime` requires a Python installation (pyo3). If Python isn't available on the system, always use `--exclude veilguard-runtime`.

## CLI Subcommands

| Command | Description |
|---------|-------------|
| `veilguard init -n <name> -l python` | Generate `.veilguard/` dir with seed + config |
| `veilguard obfuscate <input> -o <output> -r` | Obfuscate Python files (recursive with `-r`) |
| `veilguard obfuscate <input> -o <output> -r --flatten` | With control flow flattening |
| `veilguard obfuscate <input> -o <output> --no-wrap --no-runtime` | Standalone mode (pure Python output) |
| `veilguard keygen -e 30 -b -o dist/veilguard.lic` | Generate license key (30 days, device-bound) |
| `veilguard freeze --dist dist --entry app.py` | Generate PyInstaller spec file |
| `veilguard freeze --dist dist --entry app.py --onefile` | PyInstaller spec (single-file exe) |
| `veilguard config --show` | Display project config |
| `veilguard device` | Print device fingerprint |

## Crate Dependency Graph

```
veilguard-cli
├── veilguard-core
├── veilguard-python  → veilguard-core
└── veilguard-keygen  → veilguard-core

veilguard-runtime (standalone cdylib)
├── veilguard-core
└── veilguard-keygen
```

## Obfuscation Pipeline Order

```
Source .py files
  → Control Flow Flattening (cff.rs)     — state machine dispatcher per function
  → Identifier Renaming (renamer.rs)      — AST-based positional replacement
  → String Encryption (strings.rs)        — per-string nonce + HMAC-derived key
  → Wrap Mode (wrap.rs)                   — AES-256-CTR encrypt each function body
  → Runtime Init Injection (lib.rs)       — entry point gets _veilguard.init()
  → Import Hook Generation (lib.rs)       — _vg_loader.py for .vgc files
  → Integrity Manifest (integrity.rs)     — HMAC-SHA256 all output files
```

## Key Modules (veilguard-python)

| Module | Purpose |
|--------|---------|
| `renamer.rs` | **AST-based** identifier renaming using rustpython-parser. Two-pass: build global rename map → apply via byte-position replacement. Preserves comments, formatting, attribute accesses. |
| `strings.rs` | Per-string nonce encryption. Each string gets a unique 8-byte nonce; XOR key derived via `HMAC-SHA256(seed, "str:" + nonce)`. Key is NEVER in output — only nonce + seed hash. Randomized decoder function name. |
| `cff.rs` | Control flow flattening. Parses function bodies via AST, decomposes into basic blocks, generates `while True` + `if/elif` state machine with randomized state numbers, opaque predicates, and dead code injection. |
| `wrap.rs` | JIT wrap mode. Encrypts each function body with AES-256-CTR, replaces with self-decrypting stub that calls `_veilguard.decrypt_bytecode()` on first invocation. |
| `integrity.rs` | Output integrity manifest. Computes HMAC-SHA256 of each output file, writes `_vg_manifest.json` with self-integrity HMAC. Runtime verifies on startup. |
| `bcc.rs` | BCC mode (Binary Code Compilation). Extracts `# veilguard: compile` or `@vg_compile` marked functions into `.pyx` files for Cython compilation to C extensions. |
| `bytecode.rs` | Python bytecode encryption (.vgc format with VeilGuard header). |

## Key Architectural Decisions

- **Secret seed model**: `veilguard init` creates a 256-bit random seed (`seed.json`). All obfuscation is deterministic from this seed — same algorithm (public), unique parameterization (private).
- **Two-pass renaming**: Pass 1 scans all files to build a global rename map; Pass 2 applies it. Ensures cross-file consistency.
- **AST-based renaming**: Uses `rustpython-parser` for real AST analysis. Handles tuple unpacking, walrus operator, comprehensions, async/await, decorators, type annotations. Class method names are NOT renamed (accessed via attribute syntax).
- **Per-string nonce encryption**: No plaintext key in output. Decoder derives key at runtime from embedded seed hash + per-string nonce.
- **CFF with opaque predicates**: State numbers are 6-digit randomized values. Opaque predicates like `((a*a + b) % 2 == c)` always evaluate true. Dead code blocks use seed-derived content.
- **Wrap mode encryption**: AES-256-CTR with seed-derived keys per function. Runtime decrypts on first call; native runtime is required.
- **Runtime init injection**: Entry point file gets `import _veilguard; _veilguard.init(pubkey=..., seed_hash=...)` prepended.
- **License keys**: Ed25519-signed JSON with optional expiry + device binding (hostname, MAC, HDD serial, OS). Runtime enforces device binding via `DeviceFingerprint::collect().matches()`.
- **Integrity manifest**: HMAC-SHA256 of all output files + manifest self-integrity HMAC. Detects tampered files at runtime.

## Testing

```bash
# Run all tests (41 tests across workspace):
cargo test --workspace --exclude veilguard-runtime

# Run specific module tests:
cargo test -p veilguard-python -- renamer
cargo test -p veilguard-python -- cff
cargo test -p veilguard-python -- strings
cargo test -p veilguard-python -- wrap
cargo test -p veilguard-python -- integrity
cargo test -p veilguard-python -- bcc

# Integration test:
cd test_project
cargo run -p veilguard-cli -- obfuscate . -o dist -r --entry app.py --flatten
```

## Coding Conventions

- **Error handling**: `thiserror` for typed errors in `veilguard-core`, `anyhow` in CLI and other crates.
- **Config format**: JSON (`.veilguard/config.json`), deserialized via serde.
- **Seed file**: JSON (`.veilguard/seed.json`) — NEVER committed (gitignored).
- **Key derivation**: HMAC-SHA256 with context strings (e.g., `"bytecode_aes"`, `"string_encryption"`, `"wrap:func_name"`, `"cff_funcname_s0"`).
- **Crypto**: AES-256-CTR for encryption, Ed25519 for signing, HMAC-SHA256 for integrity/KDF/string keys.
- **Identifier renaming**: `_vg_` + 12 hex chars (deterministic from seed + original name). Class method names preserved.
- **Output convention**: Obfuscated files go to `dist/` by default, preserving directory structure.
- **`gen` is a reserved keyword in Rust** — use `comp` for comprehension iterator variables.

---

## Full Phase Roadmap

### Phase 1 — Python MVP (CURRENT)
**Status: COMPLETE.** All obfuscation transforms, runtime protections, and tooling implemented.

Implemented:
- [x] Project scaffold (Rust workspace, 5 crates)
- [x] CLI with all subcommands (init, obfuscate, keygen, config, device)
- [x] Secret seed generation + key derivation (HMAC-SHA256)
- [x] AST-based identifier renaming (rustpython-parser, two-pass, cross-file)
- [x] Per-string nonce encryption (HMAC-derived keys, no plaintext key in output)
- [x] Control flow flattening (state machine + opaque predicates + dead code)
- [x] Wrap mode / JIT decrypt (AES-256-CTR per-function encryption)
- [x] Bytecode encryption/packaging (.vgc format)
- [x] Output integrity manifest (HMAC-SHA256)
- [x] Runtime init injection into entry point
- [x] Import hook generation (_vg_loader.py)
- [x] Ed25519 license key generation with expiry + device binding
- [x] Device fingerprint collection + runtime enforcement
- [x] Native runtime skeleton (pyo3): init, decrypt_bytecode, verify_integrity, check_debugger
- [x] Anti-debug detection (Windows + Linux)
- [x] Anti-tamper file integrity (HMAC-SHA256)

- [x] PyInstaller integration (`veilguard freeze` generates .spec file)
- [x] BCC mode via Cython bridge (opt-in `# veilguard: compile` / `@vg_compile`)
- [x] Runtime manifest verification on startup (auto-verifies `_vg_manifest.json` in `init()`)

### Phase 2 — Core IR Engine + JavaScript
- [ ] Define common IR for cross-language obfuscation
- [ ] Migrate Python transforms to work on IR
- [ ] JavaScript frontend (tree-sitter JS/TS grammar)
- [ ] JavaScript backend (emit obfuscated JS)
- [ ] Community junk-code template system

### Phase 3 — JVM + .NET Frontends
- [ ] Java `.class` bytecode manipulation
- [ ] .NET IL rewriting
- [ ] String encryption for both
- [ ] Integrate with core IR passes

### Phase 4 — LLVM Passes (C/C++/Rust)
- [ ] LLVM IR control-flow flattening pass
- [ ] LLVM instruction substitution
- [ ] LLVM string encryption
- [ ] CMake/cargo build plugin

### Phase 5 — Virtualization Engine
- [ ] Seed-derived custom opcode table generation
- [ ] IR → custom bytecode compiler
- [ ] Rust-native VM interpreter (compiled to each platform)
- [ ] Per-function opt-in `--virtualize`

### Phase 6 — Go Frontend + Ecosystem
- [ ] Go AST obfuscation (tree-sitter Go grammar)
- [ ] WebUI (optional)
- [ ] Plugin SDK for community frontends
- [ ] Documentation + tutorials
