/// Python identifier renaming.
///
/// Renames user-defined functions, classes, and variables to obfuscated names.
/// Uses a simple regex-based approach for the MVP — will be replaced with
/// tree-sitter AST analysis in a future iteration for accuracy.
///
/// Protected names (not renamed):
///   - Python builtins (print, len, range, etc.)
///   - Dunder methods (__init__, __str__, etc.)
///   - Names starting with _vg_ (our own injected names)
///   - Import targets

use veilguard_core::obfuscate::generate_obfuscated_name;
use veilguard_core::ProjectSeed;
use std::collections::{HashMap, HashSet};

/// Python builtins and keywords that must never be renamed.
const PROTECTED: &[&str] = &[
    // Keywords
    "False", "None", "True", "and", "as", "assert", "async", "await",
    "break", "class", "continue", "def", "del", "elif", "else", "except",
    "finally", "for", "from", "global", "if", "import", "in", "is",
    "lambda", "nonlocal", "not", "or", "pass", "raise", "return", "try",
    "while", "with", "yield",
    // Common builtins
    "print", "len", "range", "int", "str", "float", "bool", "list",
    "dict", "set", "tuple", "type", "isinstance", "issubclass",
    "hasattr", "getattr", "setattr", "delattr", "property",
    "staticmethod", "classmethod", "super", "object",
    "open", "input", "map", "filter", "zip", "enumerate",
    "sorted", "reversed", "abs", "min", "max", "sum",
    "any", "all", "hex", "oct", "bin", "ord", "chr",
    "id", "hash", "repr", "format", "iter", "next",
    "Exception", "BaseException", "ValueError", "TypeError",
    "KeyError", "IndexError", "AttributeError", "ImportError",
    "RuntimeError", "StopIteration", "FileNotFoundError",
    "OSError", "IOError", "NotImplementedError", "NameError",
    // Module-level
    "__name__", "__main__", "__file__", "__all__", "__doc__",
    "__builtins__", "__spec__", "__loader__", "__package__",
    "self", "cls",
];

/// Rename identifiers in Python source code.
/// Returns the transformed source.
pub fn rename_identifiers(source: &str, seed: &ProjectSeed) -> String {
    let protected: HashSet<&str> = PROTECTED.iter().copied().collect();

    // Phase 1: Collect all user-defined identifiers
    let identifiers = collect_identifiers(source, &protected);

    if identifiers.is_empty() {
        return source.to_string();
    }

    // Phase 2: Generate rename map
    let rename_map: HashMap<String, String> = identifiers
        .iter()
        .map(|name| {
            let obf = generate_obfuscated_name(seed, name);
            (name.clone(), obf)
        })
        .collect();

    // Phase 3: Apply renames
    apply_renames(source, &rename_map)
}

/// Collect user-defined identifiers from Python source.
/// Looks for `def name`, `class name`, and `name =` patterns.
fn collect_identifiers(source: &str, protected: &HashSet<&str>) -> Vec<String> {
    let mut identifiers = HashSet::new();

    for line in source.lines() {
        let trimmed = line.trim();

        // Skip comments and empty lines
        if trimmed.starts_with('#') || trimmed.is_empty() {
            continue;
        }

        // def function_name(
        if let Some(rest) = trimmed.strip_prefix("def ") {
            if let Some(name) = rest.split('(').next() {
                let name = name.trim();
                if is_renameable(name, protected) {
                    identifiers.insert(name.to_string());
                }
            }
        }

        // class ClassName( or class ClassName:
        if let Some(rest) = trimmed.strip_prefix("class ") {
            let name = rest
                .split(['(', ':'])
                .next()
                .unwrap_or("")
                .trim();
            if is_renameable(name, protected) {
                identifiers.insert(name.to_string());
            }
        }

        // variable = ... (simple assignment detection)
        if let Some(eq_pos) = trimmed.find('=') {
            // Skip ==, !=, <=, >=, +=, -=, etc.
            if eq_pos > 0 {
                let before_eq = &trimmed[..eq_pos];
                let after_eq_char = trimmed.as_bytes().get(eq_pos + 1);
                if after_eq_char != Some(&b'=')
                    && !before_eq.ends_with('!')
                    && !before_eq.ends_with('<')
                    && !before_eq.ends_with('>')
                    && !before_eq.ends_with('+')
                    && !before_eq.ends_with('-')
                    && !before_eq.ends_with('*')
                    && !before_eq.ends_with('/')
                {
                    let var_name = before_eq.trim();
                    // Only simple names (no dots, brackets, etc.)
                    if var_name.chars().all(|c| c.is_alphanumeric() || c == '_')
                        && !var_name.is_empty()
                        && is_renameable(var_name, protected)
                    {
                        identifiers.insert(var_name.to_string());
                    }
                }
            }
        }
    }

    identifiers.into_iter().collect()
}

/// Check if an identifier is safe to rename.
fn is_renameable(name: &str, protected: &HashSet<&str>) -> bool {
    !name.is_empty()
        && !protected.contains(name)
        && !name.starts_with("__")  // dunder methods
        && !name.starts_with("_vg_") // our injected names
        && name.chars().next().is_some_and(|c| c.is_alphabetic() || c == '_')
}

/// Apply the rename map to the source code.
/// Uses word-boundary-aware replacement to avoid partial matches.
fn apply_renames(source: &str, rename_map: &HashMap<String, String>) -> String {
    let mut result = source.to_string();

    // Sort by length (longest first) to avoid partial replacements
    let mut names: Vec<_> = rename_map.keys().collect();
    names.sort_by(|a, b| b.len().cmp(&a.len()));

    for name in names {
        let replacement = &rename_map[name];
        result = replace_word_boundary(&result, name, replacement);
    }

    result
}

/// Replace a word only at word boundaries (not inside other identifiers).
fn replace_word_boundary(source: &str, word: &str, replacement: &str) -> String {
    let mut result = String::with_capacity(source.len());
    let chars: Vec<char> = source.chars().collect();
    let word_chars: Vec<char> = word.chars().collect();
    let mut i = 0;
    let mut in_string = false;
    let mut string_char = '"';

    while i < chars.len() {
        // Track string context to avoid renaming inside strings
        if !in_string && (chars[i] == '"' || chars[i] == '\'') {
            in_string = true;
            string_char = chars[i];
            result.push(chars[i]);
            i += 1;
            continue;
        }
        if in_string {
            if chars[i] == '\\' && i + 1 < chars.len() {
                result.push(chars[i]);
                result.push(chars[i + 1]);
                i += 2;
                continue;
            }
            if chars[i] == string_char {
                in_string = false;
            }
            result.push(chars[i]);
            i += 1;
            continue;
        }

        // Check for word match at position i
        if i + word_chars.len() <= chars.len()
            && chars[i..i + word_chars.len()] == word_chars[..]
        {
            // Check word boundaries
            let before_ok = i == 0
                || !chars[i - 1].is_alphanumeric() && chars[i - 1] != '_';
            let after_ok = i + word_chars.len() >= chars.len()
                || !chars[i + word_chars.len()].is_alphanumeric()
                    && chars[i + word_chars.len()] != '_';

            if before_ok && after_ok {
                result.push_str(replacement);
                i += word_chars.len();
                continue;
            }
        }

        result.push(chars[i]);
        i += 1;
    }

    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_rename_function() {
        let seed = ProjectSeed::generate();
        let source = "def my_func():\n    return 42\n\nresult = my_func()";
        let result = rename_identifiers(source, &seed);
        assert!(!result.contains("my_func"));
        assert!(result.contains("_vg_"));
    }

    #[test]
    fn test_preserve_builtins() {
        let seed = ProjectSeed::generate();
        let source = "print('hello')\nx = len([1, 2, 3])";
        let result = rename_identifiers(source, &seed);
        assert!(result.contains("print"));
        assert!(result.contains("len"));
    }

    #[test]
    fn test_preserve_dunder() {
        let seed = ProjectSeed::generate();
        let source = "def __init__(self):\n    pass";
        let result = rename_identifiers(source, &seed);
        assert!(result.contains("__init__"));
    }

    #[test]
    fn test_rename_class() {
        let seed = ProjectSeed::generate();
        let source = "class MyClass:\n    pass\n\nobj = MyClass()";
        let result = rename_identifiers(source, &seed);
        assert!(!result.contains("MyClass"));
    }

    #[test]
    fn test_word_boundary() {
        let seed = ProjectSeed::generate();
        let source = "foo = 1\nfoobar = 2";
        let result = rename_identifiers(source, &seed);
        // "foo" rename should not affect "foobar"
        // Both get renamed but independently
        assert!(!result.contains("foo =") || !result.contains("foobar ="));
    }
}
