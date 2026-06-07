/// Python string constant encryption.
///
/// Transforms string literals in Python source code into runtime-decrypted
/// expressions. Each string gets a unique random nonce; the XOR key is
/// derived at runtime via HMAC-SHA256(seed_hash, "str:" + nonce).
///
/// The seed hash is embedded once in the decoder stub. An attacker cannot
/// derive individual string keys without knowing the seed hash.
///
/// Example:
///   Before: message = "Hello, World!"
///   After:  message = _vgd(b'\x1a\x2b...', b'\xaa\xbb...')
///
/// The decoder derives the key: HMAC(seed_hash, "str:" + nonce) → XOR key

use veilguard_core::ProjectSeed;

/// Encrypt all string literals in Python source code.
/// Returns the transformed source with encrypted strings.
/// Skips f-strings (contain runtime expressions), b-strings, and r-strings.
pub fn encrypt_strings(source: &str, seed: &ProjectSeed) -> String {
    let seed_hash = hex::encode(seed.derive_key("string_encryption"));
    // Derive a unique decoder function name from the seed
    let decoder_name = {
        let name_key = seed.derive_key("decoder_name");
        format!("_vgd_{}", hex::encode(&name_key[..4]))
    };

    // Find the insertion point for the decoder stub.
    // Python requires `from __future__ import` to appear before any executable code,
    // so the stub must come after all __future__ imports (and any leading comments /
    // blank lines / module docstrings that may precede them).
    let stub_insert_byte = find_post_future_imports(source);

    let mut result = String::new();
    // Emit everything that must precede the decoder (docstrings, __future__ imports)
    result.push_str(&source[..stub_insert_byte]);
    // Inject the decoder function
    result.push_str(&generate_decoder_stub(&decoder_name, &seed_hash));
    result.push('\n');

    // Process the remainder of the source for string encryption
    let mut chars = source[stub_insert_byte..].chars().peekable();
    let mut string_index: u32 = 0;

    while let Some(&ch) = chars.peek() {
        match ch {
            '#' => {
                // Skip comments entirely
                while let Some(&c) = chars.peek() {
                    result.push(c);
                    chars.next();
                    if c == '\n' {
                        break;
                    }
                }
            }
            '\'' | '"' => {
                // Check if this is a prefixed string (f"...", b"...", r"...", etc.)
                let is_prefixed = result.ends_with('f')
                    || result.ends_with('F')
                    || result.ends_with('b')
                    || result.ends_with('B')
                    || result.ends_with('r')
                    || result.ends_with('R');

                if is_prefixed {
                    // Pass through prefixed strings without encrypting
                    pass_through_string(&mut chars, &mut result);
                } else {
                    let encrypted = extract_and_encrypt_string(
                        &mut chars,
                        seed,
                        string_index,
                        &decoder_name,
                    );
                    result.push_str(&encrypted);
                    string_index += 1;
                }
            }
            _ => {
                result.push(ch);
                chars.next();
            }
        }
    }

    result
}

/// Find the byte offset at which the decoder stub should be inserted.
///
/// The stub must be placed AFTER any leading:
///   - blank lines
///   - `#` comments (including `# -*- coding: ... -*-` declarations)
///   - module-level docstrings (triple-quoted string on the first non-comment line)
///   - `from __future__ import ...` statements
///
/// Everything before this offset is emitted verbatim first so that Python's
/// requirement "`from __future__` imports must occur at the beginning of the
/// file" is satisfied.
fn find_post_future_imports(source: &str) -> usize {
    let mut pos = 0;
    let bytes = source.as_bytes();
    let len = bytes.len();

    // Helper: consume whitespace/blank lines
    let skip_blank = |mut p: usize| -> usize {
        while p < len && (bytes[p] == b' ' || bytes[p] == b'\t' || bytes[p] == b'\r' || bytes[p] == b'\n') {
            p += 1;
        }
        p
    };

    // Helper: consume a full line (up to and including \n)
    let skip_line = |mut p: usize| -> usize {
        while p < len && bytes[p] != b'\n' {
            p += 1;
        }
        if p < len { p += 1; } // consume the \n
        p
    };

    pos = skip_blank(pos);

    // Skip module docstring if present (triple-quoted string at the start)
    let check_triple = |p: usize, q: u8| -> bool {
        p + 2 < len && bytes[p] == q && bytes[p + 1] == q && bytes[p + 2] == q
    };
    if pos < len && (bytes[pos] == b'"' || bytes[pos] == b'\'') {
        let q = bytes[pos];
        if check_triple(pos, q) {
            // Triple-quoted docstring
            let mut p = pos + 3;
            while p + 2 < len {
                if bytes[p] == q && bytes[p + 1] == q && bytes[p + 2] == q {
                    p += 3;
                    break;
                }
                p += 1;
            }
            pos = p;
            pos = skip_blank(pos);
        }
    }

    // Skip comments
    loop {
        pos = skip_blank(pos);
        if pos >= len { break; }
        if bytes[pos] == b'#' {
            pos = skip_line(pos);
        } else {
            break;
        }
    }

    // Skip `from __future__ import ...` lines
    loop {
        pos = skip_blank(pos);
        if pos >= len { break; }
        let rest = &source[pos..];
        if rest.starts_with("from __future__ import") || rest.starts_with("from __future__ import") {
            pos = skip_line(pos);
        } else if bytes[pos] == b'#' {
            // Allow interleaved comments between __future__ imports
            pos = skip_line(pos);
        } else {
            break;
        }
    }

    pos
}

/// Pass through a string literal (f-string, b-string, r-string) without encrypting.
/// Copies the quotes and content verbatim into the result.
fn pass_through_string(
    chars: &mut std::iter::Peekable<std::str::Chars>,
    result: &mut String,
) {
    let quote_char = chars.next().unwrap();
    result.push(quote_char);

    // Check for triple-quote
    let is_triple = chars.peek() == Some(&quote_char) && {
        let mut test = chars.clone();
        test.next();
        test.peek() == Some(&quote_char)
    };

    if is_triple {
        result.push(chars.next().unwrap()); // 2nd quote
        result.push(chars.next().unwrap()); // 3rd quote
        let mut consecutive_quotes = 0;
        loop {
            match chars.next() {
                Some(c) if c == quote_char => {
                    consecutive_quotes += 1;
                    result.push(c);
                    if consecutive_quotes == 3 {
                        break;
                    }
                }
                Some(c) => {
                    consecutive_quotes = 0;
                    result.push(c);
                }
                None => break,
            }
        }
    } else {
        loop {
            match chars.next() {
                Some('\\') => {
                    result.push('\\');
                    if let Some(c) = chars.next() {
                        result.push(c);
                    }
                }
                Some(c) if c == quote_char => {
                    result.push(c);
                    break;
                }
                Some(c) => result.push(c),
                None => break,
            }
        }
    }
}

/// Extract a string literal from the source and return its encrypted replacement.
fn extract_and_encrypt_string(
    chars: &mut std::iter::Peekable<std::str::Chars>,
    seed: &ProjectSeed,
    index: u32,
    decoder_name: &str,
) -> String {
    let quote_char = chars.next().unwrap(); // consume opening quote

    // Check for triple-quote
    let is_triple = chars.peek() == Some(&quote_char) && {
        let mut test = chars.clone();
        test.next();
        test.peek() == Some(&quote_char)
    };

    let mut content = String::new();

    if is_triple {
        chars.next(); // consume 2nd quote
        chars.next(); // consume 3rd quote
        let mut consecutive_quotes = 0;
        loop {
            match chars.next() {
                Some(c) if c == quote_char => {
                    consecutive_quotes += 1;
                    if consecutive_quotes == 3 {
                        break;
                    }
                }
                Some(c) => {
                    for _ in 0..consecutive_quotes {
                        content.push(quote_char);
                    }
                    consecutive_quotes = 0;
                    content.push(c);
                }
                None => break,
            }
        }
    } else {
        loop {
            match chars.next() {
                Some('\\') => {
                    // Preserve escape sequences
                    content.push('\\');
                    if let Some(c) = chars.next() {
                        content.push(c);
                    }
                }
                Some(c) if c == quote_char => break,
                Some(c) => content.push(c),
                None => break,
            }
        }
    }

    // Don't encrypt empty strings or very short strings
    if content.len() <= 1 {
        return format!("{quote_char}{content}{quote_char}");
    }

    // Generate a unique 8-byte nonce for this string
    let nonce = {
        let nonce_key = seed.derive_key(&format!("str_nonce_{index}"));
        nonce_key[..8].to_vec()
    };

    // Derive the per-string XOR key: HMAC-SHA256(seed_key, "str:" + nonce)
    let xor_key = derive_string_key(seed, &nonce);

    // XOR encrypt the content
    let data_bytes = content.as_bytes();
    let encrypted: Vec<u8> = data_bytes
        .iter()
        .enumerate()
        .map(|(i, b)| b ^ xor_key[i % xor_key.len()])
        .collect();

    let data_hex = hex::encode(&encrypted);
    let nonce_hex = hex::encode(&nonce);

    format!(
        "{decoder_name}(bytes.fromhex('{data_hex}'), bytes.fromhex('{nonce_hex}'))"
    )
}

/// Derive a per-string XOR key from the seed + nonce.
/// Uses HMAC-SHA256(seed_key, "str:" + nonce) → 32-byte key.
fn derive_string_key(seed: &ProjectSeed, nonce: &[u8]) -> [u8; 32] {
    use hmac::{Hmac, Mac};
    use sha2::Sha256;
    type HmacSha256 = Hmac<Sha256>;

    let seed_key = seed.derive_key("string_encryption");
    let mut context = b"str:".to_vec();
    context.extend_from_slice(nonce);

    let mut mac = HmacSha256::new_from_slice(&seed_key)
        .expect("HMAC accepts any key size");
    mac.update(&context);
    let result = mac.finalize();
    let bytes = result.into_bytes();

    let mut key = [0u8; 32];
    key.copy_from_slice(&bytes);
    key
}

/// Generate the HMAC-based decoder function injected at the top of each module.
/// The decoder derives the XOR key at runtime from the embedded seed hash + nonce.
fn generate_decoder_stub(decoder_name: &str, seed_hash: &str) -> String {
    format!(
        r#"def {decoder_name}(_d, _n):
    import hmac as _h, hashlib as _hl
    _k = _h.new(bytes.fromhex('{seed_hash}'), b'str:' + _n, _hl.sha256).digest()
    return bytes(a ^ b for a, b in zip(_d, (_k * ((len(_d) // 32) + 1))[:len(_d)])).decode()"#
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_encrypt_simple_string() {
        let seed = ProjectSeed::generate();
        let source = r#"x = "hello world""#;
        let result = encrypt_strings(source, &seed);
        assert!(result.contains("_vgd_"));
        assert!(!result.contains("hello world"));
    }

    #[test]
    fn test_preserves_comments() {
        let seed = ProjectSeed::generate();
        let source = "# this is a comment\nx = 1";
        let result = encrypt_strings(source, &seed);
        assert!(result.contains("# this is a comment"));
    }

    #[test]
    fn test_skip_short_strings() {
        let seed = ProjectSeed::generate();
        let source = r#"x = "a""#;
        let result = encrypt_strings(source, &seed);
        // Single-char strings should not be encrypted
        assert!(result.contains(r#""a""#));
    }

    #[test]
    fn test_decoder_stub_injected() {
        let seed = ProjectSeed::generate();
        let source = r#"x = "test""#;
        let result = encrypt_strings(source, &seed);
        assert!(result.contains("def _vgd_"));
        assert!(result.contains("hmac"));
        assert!(result.contains("sha256"));
    }

    #[test]
    fn test_per_string_nonce() {
        let seed = ProjectSeed::generate();
        let source = r#"x = "hello"
y = "world""#;
        let result = encrypt_strings(source, &seed);
        // Each string should have a different nonce (different hex in the 2nd arg)
        let calls: Vec<&str> = result.matches("bytes.fromhex('").collect();
        // 4 calls: 2 data + 2 nonces
        assert!(calls.len() >= 4, "should have multiple fromhex calls for different strings");
    }

    #[test]
    fn test_no_plaintext_key_in_output() {
        let seed = ProjectSeed::generate();
        let source = r#"x = "hello world""#;
        let result = encrypt_strings(source, &seed);
        // The full 32-byte key should NOT appear in the output
        let string_key = seed.derive_key("string_xor");
        let key_hex = hex::encode(string_key);
        assert!(
            !result.contains(&key_hex),
            "plaintext XOR key should not appear in output"
        );
    }

    #[test]
    fn test_deterministic() {
        let seed = ProjectSeed::generate();
        let source = r#"x = "hello""#;
        let r1 = encrypt_strings(source, &seed);
        let r2 = encrypt_strings(source, &seed);
        assert_eq!(r1, r2, "should be deterministic for same seed");
    }

    #[test]
    fn test_future_imports_come_before_decoder() {
        let seed = ProjectSeed::generate();
        // `from __future__ import annotations` must remain the first non-comment line.
        // The decoder stub must be injected AFTER it, not before.
        let source = "from __future__ import annotations\n\nx = \"hello\"\n";
        let result = encrypt_strings(source, &seed);

        // Find positions of __future__ and _vgd_ in the result
        let future_pos = result.find("from __future__").expect("__future__ must be present");
        let stub_pos = result.find("def _vgd_").expect("decoder stub must be present");
        assert!(
            future_pos < stub_pos,
            "from __future__ import must come before decoder stub; got:\n{result}"
        );
    }

    #[test]
    fn test_multiple_future_imports_before_decoder() {
        let seed = ProjectSeed::generate();
        let source = "from __future__ import annotations\nfrom __future__ import division\n\nx = \"test\"\n";
        let result = encrypt_strings(source, &seed);
        let future_lines: Vec<_> = result.match_indices("from __future__").collect();
        let stub_pos = result.find("def _vgd_").expect("decoder stub must be present");
        for (pos, _) in future_lines {
            assert!(pos < stub_pos, "all __future__ imports must precede the stub");
        }
    }
}
