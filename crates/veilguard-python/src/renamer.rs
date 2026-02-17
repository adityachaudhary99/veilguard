/// Python identifier renaming (multi-file aware).
///
/// Two-pass approach for cross-file consistency:
///   Pass 1: Scan ALL files → collect identifiers + detect external imports
///   Pass 2: Apply the SAME global rename map to ALL files
///
/// This ensures that if `UserService` is defined in `services/user.py` and
/// imported in `main.py`, both references get the same obfuscated name.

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
    // Common framework names (FastAPI, Flask, Django, etc.)
    "FastAPI", "APIRouter", "Depends", "HTTPException", "Request",
    "Response", "JSONResponse", "status", "Body", "Query", "Path",
    "Header", "Cookie", "Form", "File", "UploadFile",
    "BaseModel", "Field", "validator", "root_validator",
    "Flask", "Blueprint", "jsonify", "render_template",
    "app", "router",
    // Module-level
    "__name__", "__main__", "__file__", "__all__", "__doc__",
    "__builtins__", "__spec__", "__loader__", "__package__",
    "self", "cls",
];

/// Build a global rename map by scanning multiple source files.
/// This is Pass 1 of the two-pass approach.
pub fn build_global_rename_map(
    sources: &[(&str, &str)], // [(filename, source_code)]
    seed: &ProjectSeed,
) -> HashMap<String, String> {
    let protected: HashSet<&str> = PROTECTED.iter().copied().collect();

    // Collect external imports across all files to protect them
    let mut external_names: HashSet<String> = HashSet::new();
    // Collect all local module names (filenames without .py)
    let local_modules: HashSet<String> = sources
        .iter()
        .filter_map(|(f, _)| {
            let name = f.strip_suffix(".py")?;
            // Handle paths: extract just the module name
            let module = name.rsplit(['/', '\\']).next().unwrap_or(name);
            Some(module.to_string())
        })
        .collect();

    for (_, source) in sources {
        let imports = detect_external_imports(source, &local_modules);
        external_names.extend(imports);
    }

    // Merge external names into protected set
    let mut full_protected = protected.clone();
    for name in &external_names {
        full_protected.insert(name.as_str());
    }

    // Collect identifiers across ALL files
    let mut all_identifiers: HashSet<String> = HashSet::new();
    for (_, source) in sources {
        let ids = collect_identifiers(source, &full_protected);
        all_identifiers.extend(ids);
    }

    // Generate rename map
    all_identifiers
        .iter()
        .map(|name| {
            let obf = generate_obfuscated_name(seed, name);
            (name.clone(), obf)
        })
        .collect()
}

/// Rename identifiers in a single file using a pre-built global rename map.
/// This is Pass 2 of the two-pass approach.
pub fn apply_rename_map(source: &str, rename_map: &HashMap<String, String>) -> String {
    if rename_map.is_empty() {
        return source.to_string();
    }
    apply_renames(source, rename_map)
}

/// Single-file rename (convenience wrapper — used when obfuscating a single file).
pub fn rename_identifiers(source: &str, seed: &ProjectSeed) -> String {
    let sources = [("single.py", source)];
    let rename_map = build_global_rename_map(&sources, seed);
    apply_rename_map(source, &rename_map)
}

/// Detect names imported from external (non-local) packages.
/// These must be protected from renaming.
fn detect_external_imports(source: &str, local_modules: &HashSet<String>) -> HashSet<String> {
    let mut external = HashSet::new();

    for line in source.lines() {
        let trimmed = line.trim();

        // `import X` or `import X as Y`
        if let Some(rest) = trimmed.strip_prefix("import ") {
            let rest = rest.trim();
            // Skip `import .relative`
            if rest.starts_with('.') {
                continue;
            }
            for part in rest.split(',') {
                let part = part.trim();
                // `X as Y` — protect Y (the alias)
                if let Some(alias_part) = part.split(" as ").nth(1) {
                    external.insert(alias_part.trim().to_string());
                } else {
                    // Protect the top-level module name
                    let module = part.split('.').next().unwrap_or(part).trim();
                    if !local_modules.contains(module) {
                        external.insert(module.to_string());
                    }
                }
            }
        }

        // `from X import Y, Z` or `from X import (Y, Z)`
        if let Some(rest) = trimmed.strip_prefix("from ") {
            let rest = rest.trim();
            // Check if the source module is local or external
            let parts: Vec<&str> = rest.splitn(2, " import ").collect();
            if parts.len() != 2 {
                continue;
            }
            let module_path = parts[0].trim();
            let imports_str = parts[1].trim().trim_matches(|c| c == '(' || c == ')');

            // Determine if this is a local or external import
            let is_local = module_path.starts_with('.')
                || local_modules.contains(
                    module_path
                        .split('.')
                        .next()
                        .unwrap_or(module_path),
                );

            if !is_local {
                // External — protect all imported names
                for name in imports_str.split(',') {
                    let name = name.trim();
                    if name == "*" {
                        continue;
                    }
                    // Handle `Y as Z`
                    let actual = if let Some(alias) = name.split(" as ").nth(1) {
                        alias.trim()
                    } else {
                        name
                    };
                    if !actual.is_empty() {
                        external.insert(actual.to_string());
                    }
                }
            }
            // If local import: don't protect — these names should be renamed
            // consistently with their definitions
        }
    }

    external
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

        // `def function_name(`  (handles `async def` too)
        let def_rest = trimmed
            .strip_prefix("def ")
            .or_else(|| trimmed.strip_prefix("async def "));
        if let Some(rest) = def_rest {
            if let Some(name) = rest.split('(').next() {
                let name = name.trim();
                if is_renameable(name, protected) {
                    identifiers.insert(name.to_string());
                }
            }
        }

        // `class ClassName( or class ClassName:`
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

        // `variable = ...` (simple assignment detection)
        if let Some(eq_pos) = trimmed.find('=') {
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

/// Replace a word only at word boundaries (not inside other identifiers or strings).
/// Handles f-strings by allowing renaming inside interpolation expressions `{...}`.
fn replace_word_boundary(source: &str, word: &str, replacement: &str) -> String {
    let mut result = String::with_capacity(source.len());
    let chars: Vec<char> = source.chars().collect();
    let word_chars: Vec<char> = word.chars().collect();
    let mut i = 0;
    let mut in_string = false;
    let mut string_char = '"';
    let mut in_comment = false;
    let mut is_f_string = false;
    let mut brace_depth = 0;

    while i < chars.len() {
        // Track comment context
        if !in_string && chars[i] == '#' {
            in_comment = true;
        }
        if in_comment {
            result.push(chars[i]);
            if chars[i] == '\n' {
                in_comment = false;
            }
            i += 1;
            continue;
        }

        // Check for string start
        if !in_string && (chars[i] == '"' || chars[i] == '\'') {
            in_string = true;
            string_char = chars[i];
            
            // Check for f-string prefix
            if i > 0 && (chars[i - 1] == 'f' || chars[i - 1] == 'F') {
                is_f_string = true;
            } else {
                is_f_string = false;
            }
            brace_depth = 0;

            result.push(chars[i]);
            i += 1;
            continue;
        }

        if in_string {
            // Check for escaped quote
            if chars[i] == '\\' && i + 1 < chars.len() {
                result.push(chars[i]);
                result.push(chars[i + 1]);
                i += 2;
                continue;
            }

            // Check for string end
            if chars[i] == string_char && brace_depth == 0 {
                in_string = false;
                is_f_string = false;
                result.push(chars[i]);
                i += 1;
                continue;
            }

            // Handle f-string interpolation
            if is_f_string {
                // Handle double braces (escapes)
                if i + 1 < chars.len() && chars[i] == '{' && chars[i + 1] == '{' {
                    result.push('{');
                    result.push('{');
                    i += 2;
                    continue;
                }
                if i + 1 < chars.len() && chars[i] == '}' && chars[i + 1] == '}' {
                    result.push('}');
                    result.push('}');
                    i += 2;
                    continue;
                }

                if chars[i] == '{' {
                    brace_depth += 1;
                    result.push('{');
                    i += 1;
                    continue;
                }
                if chars[i] == '}' {
                    if brace_depth > 0 {
                        brace_depth -= 1;
                    }
                    result.push('}');
                    i += 1;
                    continue;
                }
            }

            // If we are in a string but NOT inside an f-string interpolation block,
            // we skip renaming and just append the char.
            if !is_f_string || brace_depth == 0 {
                result.push(chars[i]);
                i += 1;
                continue;
            }
            
            // If we are here, we are inside an f-string interpolation block {...}
            // Fall through to the word matching logic below!
        }

        // Check for word match at position i
        if i + word_chars.len() <= chars.len()
            && chars[i..i + word_chars.len()] == word_chars[..]
        {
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
    fn test_cross_file_consistency() {
        let seed = ProjectSeed::generate();
        let file_a = "class UserService:\n    def get_user(self):\n        return 'user'";
        let file_b = "from services import UserService\n\nsvc = UserService()\nresult = svc.get_user()";

        let sources = vec![
            ("services.py", file_a),
            ("main.py", file_b),
        ];
        let rename_map = build_global_rename_map(&sources, &seed);

        let result_a = apply_rename_map(file_a, &rename_map);
        let result_b = apply_rename_map(file_b, &rename_map);

        // UserService should be renamed in both files
        assert!(!result_a.contains("UserService"));
        assert!(!result_b.contains("UserService"));

        // The renamed class in both files should match
        let class_name = rename_map.get("UserService").unwrap();
        assert!(result_a.contains(class_name.as_str()));
        assert!(result_b.contains(class_name.as_str()));
    }

    #[test]
    fn test_external_imports_protected() {
        let seed = ProjectSeed::generate();
        let source = "from fastapi import FastAPI, Depends\nfrom pydantic import BaseModel\n\napp = FastAPI()\n\nclass UserCreate(BaseModel):\n    username = 'test'";

        let sources = vec![("main.py", source)];
        let rename_map = build_global_rename_map(&sources, &seed);

        let result = apply_rename_map(source, &rename_map);

        // External imports must not be renamed
        assert!(result.contains("FastAPI"));
        assert!(result.contains("Depends"));
        assert!(result.contains("BaseModel"));
        // User-defined class should be renamed
        assert!(!result.contains("UserCreate"));
    }

    #[test]
    fn test_async_def_renamed() {
        let seed = ProjectSeed::generate();
        let source = "async def fetch_data():\n    return 42\n\nresult = fetch_data()";
        let result = rename_identifiers(source, &seed);
        assert!(!result.contains("fetch_data"));
        assert!(result.contains("_vg_"));
    }

    #[test]
    fn test_comments_not_renamed() {
        let seed = ProjectSeed::generate();
        let source = "# This function does foo\ndef foo():\n    pass\nfoo()";
        let result = rename_identifiers(source, &seed);
        // Comment should still mention "foo" (untouched)
        assert!(result.contains("# This function does foo"));
        // But the function definition and call should be renamed
        assert!(!result.contains("\ndef foo("));
    }
}
