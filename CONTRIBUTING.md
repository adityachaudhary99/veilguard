# Contributing to VeilGuard

Thanks for your interest in contributing! VeilGuard is a Rust-based code obfuscation tool and we welcome contributions of all kinds.

## Getting Started

### Prerequisites

- Rust 1.85+ (2024 edition) — install via [rustup](https://rustup.rs/)
- Python 3.8+ (only needed for building `veilguard-runtime`)

### Building

```bash
# Everything except the native runtime (no Python needed):
cargo build --workspace --exclude veilguard-runtime

# Full build (requires Python):
cargo build

# Run tests:
cargo test --workspace --exclude veilguard-runtime
```

### Project Layout

| Crate | Purpose |
|-------|---------|
| `veilguard-cli` | CLI binary (clap). Entry point for all commands. |
| `veilguard-core` | Language-agnostic core: config, seed, crypto, error types. |
| `veilguard-python` | Python-specific transforms: renaming, CFF, string encryption, wrap mode, integrity. |
| `veilguard-keygen` | Ed25519 license key generation + device fingerprinting. |
| `veilguard-runtime` | PyO3 native runtime (.pyd/.so): decryption, anti-debug, anti-tamper, license validation. |

### Running Manual Tests

```bash
cd test_project
cargo run -p veilguard-cli -- init -n test -l python
cargo run -p veilguard-cli -- obfuscate . -o dist -r --entry app.py --flatten
```

## How to Contribute

### Reporting Bugs

Open an issue with:
1. What you did (command + input)
2. What you expected
3. What happened instead
4. Relevant error output or obfuscated file snippets

### Submitting Changes

1. Fork the repo and create a branch from `main`
2. Make your changes
3. Add tests for new functionality
4. Run `cargo test --workspace --exclude veilguard-runtime` and ensure all tests pass
5. Run `cargo check --workspace --exclude veilguard-runtime` with no warnings
6. Submit a pull request

### Code Style

- Follow existing patterns in the codebase
- Use `thiserror` for typed errors in `veilguard-core`, `anyhow` elsewhere
- Key derivation always uses `HMAC-SHA256` with context strings (e.g., `"wrap:func_name"`)
- Obfuscated identifier format: `_vg_` + 12 hex chars
- `gen` is a reserved keyword in Rust 2024 edition — use `comp` for comprehension variables

### Areas Where Help Is Needed

- **JavaScript frontend** — Tree-sitter JS/TS grammar integration for Phase 2
- **Testing** — Edge cases, large codebases, framework compatibility (Django, Flask, etc.)
- **Junk code templates** — Realistic dead code for CFF injection
- **Performance** — AST parsing optimization for large files
- **Documentation** — Tutorials, examples, API docs

## Architecture Notes

### Obfuscation Pipeline Order

Transforms run in this order (important for correctness):

1. **CFF** (before renaming, so injected `_vg_s` gets into the rename map)
2. **Renaming** (AST-based, cross-file consistent)
3. **String Encryption** (after renaming, encrypts the final strings)
4. **Wrap Mode** (after all other transforms, encrypts the fully obfuscated body)
5. **Runtime Init Injection** (prepended to entry point)
6. **Import Hook** (`_vg_loader.py` for `.vgc` files)
7. **Integrity Manifest** (HMAC of all output files, must be last)

### Key Derivation Chain

```
seed.derive_key("runtime_auth")  -->  seed_hash  (stored by runtime)
HMAC(seed_hash, "integrity_hmac")  -->  integrity_key  (used by both obfuscator and runtime)
```

Both the obfuscation-time code and the runtime must derive identical keys. If you change key derivation in one place, update the other.

## License

By contributing, you agree that your contributions will be licensed under the MIT License.
