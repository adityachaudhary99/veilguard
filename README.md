<p align="center">
  <h1 align="center">🛡️ VeilGuard</h1>
  <p align="center">
    <strong>Universal code obfuscation tool — free, open-source, no limits.</strong>
  </p>
  <p align="center">
    <a href="#features">Features</a> •
    <a href="#quick-start">Quick Start</a> •
    <a href="#how-it-works">How It Works</a> •
    <a href="#roadmap">Roadmap</a> •
    <a href="#license">License</a>
  </p>
</p>

---

VeilGuard is a **high-performance code obfuscation tool** built in Rust. It protects your source code through identifier renaming, string encryption, bytecode encryption, and (coming soon) control-flow flattening — all parameterized by a **secret seed** that makes every user's output unique, even though the tool is open-source.

> **Think of it as:** PyArmor, but free, open-source, and eventually universal across languages.

## Why VeilGuard?

| | PyArmor | VeilGuard |
|---|---|---|
| **Price** | $59–$512/year | **Free forever** |
| **Languages** | Python only | Python now, JS/Java/C#/C++/Rust/Go planned |
| **Open Source** | ❌ | ✅ MIT Licensed |
| **String Encryption** | Pro only ($512) | ✅ Built-in |
| **Device Binding** | ✅ | ✅ |
| **License Keys** | ✅ | ✅ Ed25519 signed |
| **Unique Output** | ❌ Same algorithm for everyone | ✅ Seed-based — every user's output is different |

## Features

### ✅ Available Now (v0.1 — Python MVP)

- **🔤 Identifier Renaming** — Functions, classes, and variables renamed to `_vg_XXXX` hashes
- **🔐 String Encryption** — All string literals XOR-encrypted, decoded at runtime
- **🔑 Runtime License Keys** — Ed25519-signed keys with expiration and device binding
- **🖥️ Device Fingerprinting** — Bind keys to specific hardware (MAC, hostname, HDD serial)
- **🌱 Secret Seed Model** — 256-bit seed makes your obfuscation output unique
- **⚡ Wrap Mode Stubs** — JIT decrypt/re-encrypt hooks (native runtime coming)

### 🚧 Coming Soon

- **Bytecode Encryption** — AES-256-CTR encrypted `.pyc` with native Rust loader
- **Control-Flow Flattening** — State machine dispatcher transformation
- **Opaque Predicates** — Tautological conditions that confuse decompilers
- **Dead Code Injection** — Realistic junk code from community templates
- **Custom VM** — Translate critical code to custom bytecode with per-seed opcode tables

## Quick Start

### Prerequisites

- [Rust](https://rustup.rs/) (1.85+ with 2024 edition support)
- Python 3.8+ (for running obfuscated scripts)

### Install from Source

```bash
git clone https://github.com/YOUR_USERNAME/veilguard.git
cd veilguard
cargo build --release
```

The binary will be at `target/release/veilguard` (or `veilguard.exe` on Windows).

### Usage

**1. Initialize a project:**

```bash
cd your-python-project
veilguard init --name my_app --language python
```

This creates a `.veilguard/` directory with:
- `seed.json` — Your **secret** 256-bit seed (auto-added to `.gitignore`)
- `config.json` — Obfuscation settings

**2. Obfuscate your code:**

```bash
veilguard obfuscate src/ \
  --output dist \
  --recursive \
  --entry main.py \
  --bundle-runtime
```

This will:
- Obfuscate all `.py` files
- Inject the runtime initialization into `main.py`
- Bundle the native `_veilguard.pyd` (or `.so`) runtime
- Generate the `_vg_loader.py` import hook

**3. Run the obfuscated code:**

```bash
python dist/app.py  # Works just like the original!
```

**4. Generate a license key (optional):**

```bash
# Key that expires in 30 days
veilguard keygen --expire 30 --data "customer:acme_corp"

# Key bound to current device
veilguard keygen --expire 90 --bind-device

# Check your device fingerprint
veilguard device
```

## How It Works

### The Secret Seed Model

VeilGuard's core innovation is the **seed-based parameterization** model. When you run `veilguard init`, a cryptographically random 256-bit seed is generated. **Every obfuscation decision** is derived deterministically from this seed:

```
Seed (256-bit)
  ├─ HMAC("string_xor")      → String encryption key
  ├─ HMAC("bytecode_aes")    → Bytecode AES key
  ├─ HMAC("rename_<name>")   → Per-identifier hash name
  ├─ HMAC("ed25519_signing") → License key signing keypair
  └─ HMAC("vm_opcodes")      → Custom VM opcode mapping (future)
```

This means:
- **Same code + same seed = same output** (reproducible builds)
- **Same code + different seed = completely different output** (unique per user)
- **Open-source algorithms + secret seed = no universal deobfuscator possible**

### Obfuscation Pipeline

```
Python Source (.py)
       │
       ▼
  ┌──────────────┐
  │ 1. Rename    │ ── Functions, classes, variables → _vg_XXXX
  └──────┬───────┘
         ▼
  ┌──────────────┐
  │ 2. Encrypt   │ ── String literals → __vgd__(encrypted_hex, key_hex)
  │    Strings   │
  └──────┬───────┘
         ▼
  ┌──────────────┐
  │ 3. Wrap Mode │ ── Inject JIT decrypt/re-encrypt hooks
  └──────┬───────┘
         ▼
   Obfuscated .py (runs with standard Python!)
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
```

**After:**
```python
def __vgd__(_d, _k):
    return bytes(a ^ b for a, b in zip(_d, _k * (len(_d) // len(_k) + 1))).decode()

class _vg_d132b24db6a6:
    def __init__(self, api_key):
        self.api_key = api_key
        self.base_url = __vgd__(bytes.fromhex('9fad9611...'), bytes.fromhex('f7d9e261...'))

    def _vg_86bfb8505e49(self):
        _vg_68b628b136bd = self.api_key + __vgd__(bytes.fromhex('cdaf8713...'), bytes.fromhex('f7d9e261...'))
        return _vg_68b628b136bd
```

## Project Structure

```
veilguard/
├── Cargo.toml                  # Workspace root
├── crates/
│   ├── veilguard-cli/          # CLI binary (clap)
│   │   └── src/
│   │       ├── main.rs         # Entry point + arg parsing
│   │       └── commands/       # init, obfuscate, keygen, config, device
│   ├── veilguard-core/         # Core engine (language-agnostic)
│   │   └── src/
│   │       ├── crypto.rs       # AES-256-CTR, XOR encryption
│   │       ├── seed.rs         # Secret seed management
│   │       ├── config.rs       # Project configuration
│   │       ├── obfuscate.rs    # Rename generation, control-flow flattening
│   │       └── error.rs        # Error types
│   ├── veilguard-python/       # Python frontend
│   │   └── src/
│   │       ├── bytecode.rs     # .pyc parser + encryptor
│   │       ├── strings.rs      # String literal encryption
│   │       └── renamer.rs      # Identifier renaming
│   └── veilguard-keygen/       # License key system
│       └── src/
│           ├── key.rs          # Ed25519 key generation + validation
│           └── device.rs       # Device fingerprinting
```

## CLI Reference

| Command | Description |
|---|---|
| `veilguard init` | Initialize project (generates seed + config) |
| `veilguard obfuscate <input>` | Obfuscate Python files |
| `veilguard keygen` | Generate runtime license key |
| `veilguard config --show` | Display project configuration |
| `veilguard device` | Show current device fingerprint |

Run `veilguard <command> --help` for detailed options.

## Roadmap

| Phase | Scope | Status |
|---|---|---|
| 1 | **Python MVP** — Renaming, string encryption, bytecode encryption, license keys | 🟡 In Progress |
| 2 | **Core IR + JavaScript** — Language-agnostic IR, JS frontend via tree-sitter | ⬜ Planned |
| 3 | **JVM + .NET** — Java bytecode + C# IL manipulation | ⬜ Planned |
| 4 | **LLVM Passes** — C/C++/Rust obfuscation via LLVM IR | ⬜ Planned |
| 5 | **Virtualization Engine** — Custom VM with seed-parameterized opcodes | ⬜ Planned |
| 6 | **Go + Ecosystem** — Go frontend, plugin SDK, optional WebUI | ⬜ Planned |

## Security Model

VeilGuard's security does NOT rely on obscurity — the algorithms are fully open-source. Security comes from:

1. **Your secret seed** — Without it, attackers must brute-force a 256-bit key space
2. **Per-user uniqueness** — A deobfuscator built for one user's output won't work on another's
3. **Layered defense** — Each technique (renaming, string encryption, control flow, VM) adds independent protection
4. **Native runtime** (coming) — Decryption happens in compiled Rust code, not interpretable Python

⚠️ **Never commit your `seed.json` to version control.** It's your master key.

## Contributing

Contributions are welcome! Areas where help is needed:

- **Tree-sitter integration** for accurate AST-based renaming
- **JavaScript frontend** implementation
- **Junk code templates** for dead code injection
- **Testing** on edge cases and large codebases
- **Documentation** and examples

## License

MIT — See [LICENSE](LICENSE) for details.

---

<p align="center">
  Built with 🦀 Rust • Made with ❤️ by <a href="https://github.com/YOUR_USERNAME">Aditya</a>
</p>
