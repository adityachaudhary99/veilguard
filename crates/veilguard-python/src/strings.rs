/// Python string constant encryption.
///
/// Transforms string literals in Python source code into runtime-decrypted
/// expressions. Each string is XOR-encrypted with a key derived from the
/// project seed, and replaced with a call to a decoder function.
///
/// Example:
///   Before: message = "Hello, World!"
///   After:  message = __vg_d(b'\x1a\x2b\x3c...', b'\xab\xcd\xef...')
///
/// The __vg_d function is injected into the module header and performs
/// XOR decryption at runtime.

use veilguard_core::crypto;
use veilguard_core::ProjectSeed;

/// Encrypt all string literals in Python source code.
/// Returns the transformed source with encrypted strings.
/// Skips f-strings (contain runtime expressions), b-strings, and r-strings.
pub fn encrypt_strings(source: &str, seed: &ProjectSeed) -> String {
    let string_key = seed.derive_key("string_xor");
    let mut result = String::new();
    let mut chars = source.chars().peekable();
    let mut string_index: u32 = 0;

    // Inject the decoder function at the top
    result.push_str(&generate_decoder_stub());
    result.push('\n');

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
                        &string_key,
                        string_index,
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
    key: &[u8; 32],
    _index: u32,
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

    // XOR encrypt the content
    let encrypted = crypto::xor_encrypt(key, content.as_bytes());

    // Pass the full 32-byte key — the Python decoder cycles it to match
    let key_hex = hex::encode(key);
    let data_hex = hex::encode(&encrypted);

    format!(
        "__vgd__(bytes.fromhex('{data_hex}'), bytes.fromhex('{key_hex}'))"
    )
}

/// Generate the XOR decoder function injected at the top of each module.
fn generate_decoder_stub() -> String {
    r#"def __vgd__(_d, _k):
    """VeilGuard string decoder."""
    return bytes(a ^ b for a, b in zip(_d, _k * (len(_d) // len(_k) + 1))).decode()"#
        .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_encrypt_simple_string() {
        let seed = ProjectSeed::generate();
        let source = r#"x = "hello world""#;
        let result = encrypt_strings(source, &seed);
        assert!(result.contains("__vgd__"));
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
        assert!(result.contains("def __vgd__("));
    }
}
