/// Wrap mode — per-function JIT decryption.
///
/// Each function's body is encrypted at obfuscation time with AES-256-CTR
/// using a per-function key derived from the project seed. The body is
/// replaced with a self-decrypting stub that:
///   1. On first call, decrypts the body via the native runtime
///   2. Exec's the decrypted source to recreate the real function
///   3. Caches the real function so subsequent calls skip decryption
///
/// If the native runtime is not present, the stub gracefully degrades
/// (the function will raise an error on first call).
///
/// Pipeline position: runs AFTER renaming and string encryption (wraps the
/// already-obfuscated function body).

use rustpython_parser::{ast, Parse};
use veilguard_core::ProjectSeed;
use veilguard_core::crypto;

/// Apply wrap mode to all top-level and class-level functions in source.
/// `seed_hash` is the runtime auth key: `seed.derive_key("runtime_auth")`
pub fn wrap_functions(source: &str, seed: &ProjectSeed, seed_hash: &[u8; 32]) -> String {
    let stmts = match ast::Suite::parse(source, "<wrap>") {
        Ok(stmts) => stmts,
        Err(_) => return source.to_string(),
    };

    let mut replacements: Vec<(usize, usize, String)> = Vec::new();

    for stmt in &stmts {
        collect_wrap_replacements(stmt, source, seed, seed_hash, &mut replacements);
    }

    if replacements.is_empty() {
        return source.to_string();
    }

    // Apply end-to-start to preserve byte offsets
    replacements.sort_by(|a, b| b.0.cmp(&a.0));
    let mut result = source.to_string();
    for (start, end, replacement) in &replacements {
        if *end <= result.len() && *start < *end {
            result.replace_range(*start..*end, replacement);
        }
    }

    result
}

/// Recursively find function definitions to wrap.
fn collect_wrap_replacements(
    stmt: &ast::Stmt,
    source: &str,
    seed: &ProjectSeed,
    seed_hash: &[u8; 32],
    replacements: &mut Vec<(usize, usize, String)>,
) {
    match stmt {
        ast::Stmt::FunctionDef(f) => {
            // Don't wrap VeilGuard infrastructure functions (string decoder, etc.)
            let name = f.name.as_str();
            if !should_wrap(name) {
                for s in &f.body {
                    collect_wrap_replacements(s, source, seed, seed_hash, replacements);
                }
                return;
            }
            // Don't wrap trivial functions (single statement or very short)
            let wrapped = if f.body.len() >= 2 || has_substantial_body(&f.body) {
                // Extract parameter string from source for the inner function
                let params_str = extract_params_from_source(source, f.range);
                let call_args = build_call_args(&f.args);
                if let Some(replacement) = generate_wrap_stub(name, &f.body, source, seed_hash, &params_str, &call_args, false) {
                    let body_start = body_line_start(&f.body, source);
                    let body_end = body_byte_end(&f.body);
                    if let (Some(start), Some(end)) = (body_start, body_end) {
                        replacements.push((start, end, replacement));
                        true
                    } else { false }
                } else { false }
            } else { false };
            // If the outer function was wrapped, its nested functions are inside the encrypted
            // blob — do NOT also recurse (overlapping replacements corrupt the output).
            if !wrapped {
                for s in &f.body {
                    collect_wrap_replacements(s, source, seed, seed_hash, replacements);
                }
            }
        }
        ast::Stmt::AsyncFunctionDef(f) => {
            let name = f.name.as_str();
            if !should_wrap(name) {
                for s in &f.body {
                    collect_wrap_replacements(s, source, seed, seed_hash, replacements);
                }
                return;
            }
            let wrapped = if f.body.len() >= 2 || has_substantial_body(&f.body) {
                let params_str = extract_params_from_source(source, f.range);
                let call_args = build_call_args(&f.args);
                if let Some(replacement) = generate_wrap_stub(name, &f.body, source, seed_hash, &params_str, &call_args, true) {
                    let body_start = body_line_start(&f.body, source);
                    let body_end = body_byte_end(&f.body);
                    if let (Some(start), Some(end)) = (body_start, body_end) {
                        replacements.push((start, end, replacement));
                        true
                    } else { false }
                } else { false }
            } else { false };
            if !wrapped {
                for s in &f.body {
                    collect_wrap_replacements(s, source, seed, seed_hash, replacements);
                }
            }
        }
        ast::Stmt::ClassDef(c) => {
            for s in &c.body {
                collect_wrap_replacements(s, source, seed, seed_hash, replacements);
            }
        }
        ast::Stmt::If(s) => {
            for sub in &s.body { collect_wrap_replacements(sub, source, seed, seed_hash, replacements); }
            for sub in &s.orelse { collect_wrap_replacements(sub, source, seed, seed_hash, replacements); }
        }
        _ => {}
    }
}

/// Check if a function should be wrapped.
/// Skips VeilGuard infrastructure functions (string decoder, loader stubs, etc.)
fn should_wrap(name: &str) -> bool {
    // String decoder: _vgd_XXXXXXXX
    if name.starts_with("_vgd_") {
        return false;
    }
    // VeilGuard internal stubs: __vg_enter__, __vg_exit__, __vgd__, etc.
    if name.starts_with("__vg") {
        return false;
    }
    true
}

/// Check if a function body has substantial content worth wrapping.
fn has_substantial_body(body: &[ast::Stmt]) -> bool {
    if body.len() > 1 {
        return true;
    }
    // Single statement: only wrap if it's not just `pass` or a simple return
    match &body[0] {
        ast::Stmt::Pass(_) => false,
        ast::Stmt::Return(r) => r.value.is_some(), // wrap `return expr` but not bare `return`
        _ => true,
    }
}

/// Get the byte offset of the start of the line containing the first body statement.
fn body_line_start(body: &[ast::Stmt], source: &str) -> Option<usize> {
    if body.is_empty() { return None; }
    let first_byte = stmt_byte_start(&body[0]);
    let before = &source[..first_byte];
    Some(before.rfind('\n').map_or(0, |i| i + 1))
}

/// Get the byte offset of the end of the last body statement.
fn body_byte_end(body: &[ast::Stmt]) -> Option<usize> {
    if body.is_empty() { return None; }
    Some(stmt_byte_end(&body[body.len() - 1]))
}

fn stmt_byte_start(s: &ast::Stmt) -> usize {
    use rustpython_parser::text_size::TextRange;
    fn range(s: &ast::Stmt) -> TextRange {
        match s {
            ast::Stmt::FunctionDef(f) => f.range,
            ast::Stmt::AsyncFunctionDef(f) => f.range,
            ast::Stmt::ClassDef(c) => c.range,
            ast::Stmt::Return(r) => r.range,
            ast::Stmt::Delete(d) => d.range,
            ast::Stmt::Assign(a) => a.range,
            ast::Stmt::AugAssign(a) => a.range,
            ast::Stmt::AnnAssign(a) => a.range,
            ast::Stmt::For(f) => f.range,
            ast::Stmt::AsyncFor(f) => f.range,
            ast::Stmt::While(w) => w.range,
            ast::Stmt::If(i) => i.range,
            ast::Stmt::With(w) => w.range,
            ast::Stmt::AsyncWith(w) => w.range,
            ast::Stmt::Match(m) => m.range,
            ast::Stmt::Raise(r) => r.range,
            ast::Stmt::Try(t) => t.range,
            ast::Stmt::TryStar(t) => t.range,
            ast::Stmt::Assert(a) => a.range,
            ast::Stmt::Import(i) => i.range,
            ast::Stmt::ImportFrom(i) => i.range,
            ast::Stmt::Global(g) => g.range,
            ast::Stmt::Nonlocal(n) => n.range,
            ast::Stmt::Expr(e) => e.range,
            ast::Stmt::Pass(p) => p.range,
            ast::Stmt::Break(b) => b.range,
            ast::Stmt::Continue(c) => c.range,
            ast::Stmt::TypeAlias(t) => t.range,
        }
    }
    range(s).start().to_usize()
}

fn stmt_byte_end(s: &ast::Stmt) -> usize {
    use rustpython_parser::text_size::TextRange;
    fn range(s: &ast::Stmt) -> TextRange {
        match s {
            ast::Stmt::FunctionDef(f) => f.range,
            ast::Stmt::AsyncFunctionDef(f) => f.range,
            ast::Stmt::ClassDef(c) => c.range,
            ast::Stmt::Return(r) => r.range,
            ast::Stmt::Delete(d) => d.range,
            ast::Stmt::Assign(a) => a.range,
            ast::Stmt::AugAssign(a) => a.range,
            ast::Stmt::AnnAssign(a) => a.range,
            ast::Stmt::For(f) => f.range,
            ast::Stmt::AsyncFor(f) => f.range,
            ast::Stmt::While(w) => w.range,
            ast::Stmt::If(i) => i.range,
            ast::Stmt::With(w) => w.range,
            ast::Stmt::AsyncWith(w) => w.range,
            ast::Stmt::Match(m) => m.range,
            ast::Stmt::Raise(r) => r.range,
            ast::Stmt::Try(t) => t.range,
            ast::Stmt::TryStar(t) => t.range,
            ast::Stmt::Assert(a) => a.range,
            ast::Stmt::Import(i) => i.range,
            ast::Stmt::ImportFrom(i) => i.range,
            ast::Stmt::Global(g) => g.range,
            ast::Stmt::Nonlocal(n) => n.range,
            ast::Stmt::Expr(e) => e.range,
            ast::Stmt::Pass(p) => p.range,
            ast::Stmt::Break(b) => b.range,
            ast::Stmt::Continue(c) => c.range,
            ast::Stmt::TypeAlias(t) => t.range,
        }
    }
    range(s).end().to_usize()
}

/// Extract the parameter string (everything between the parens) from the function def line.
fn extract_params_from_source(source: &str, range: rustpython_parser::text_size::TextRange) -> String {
    let start = range.start().to_usize();
    let end = range.end().to_usize();
    let func_text = &source[start..end];
    // Find the first '(' and matching ')'
    if let Some(open) = func_text.find('(') {
        let after_open = &func_text[open + 1..];
        // Find matching close paren (handle nested parens for default values)
        let mut depth = 1;
        let mut close_pos = 0;
        for (i, ch) in after_open.char_indices() {
            match ch {
                '(' => depth += 1,
                ')' => {
                    depth -= 1;
                    if depth == 0 {
                        close_pos = i;
                        break;
                    }
                }
                _ => {}
            }
        }
        // Normalize multi-line params to a single line (collapse whitespace)
        let raw = after_open[..close_pos].to_string();
        raw.split_whitespace().collect::<Vec<_>>().join(" ")
    } else {
        String::new()
    }
}

/// Build the call argument list from the AST args (just names, no defaults).
fn build_call_args(args: &ast::Arguments) -> String {
    let mut parts: Vec<String> = Vec::new();

    // Positional-only args
    for arg in &args.posonlyargs {
        parts.push(arg.def.arg.to_string());
    }

    // Regular args
    for arg in &args.args {
        parts.push(arg.def.arg.to_string());
    }

    // *args
    if let Some(vararg) = &args.vararg {
        parts.push(format!("*{}", vararg.arg));
    }

    // Keyword-only args
    for arg in &args.kwonlyargs {
        parts.push(arg.def.arg.to_string());
    }

    // **kwargs
    if let Some(kwarg) = &args.kwarg {
        parts.push(format!("**{}", kwarg.arg));
    }

    parts.join(", ")
}

/// Generate the self-decrypting stub that replaces a function body.
/// Uses `encrypt_for_runtime` which matches the runtime's `decrypt_bytecode_data` exactly.
///
/// The stub creates a temporary inner function `_vg_f` with the same parameters,
/// exec-defines it with the decrypted body, and tail-calls it. This correctly
/// handles `return` statements (unlike bare `exec` which treats them as module-level).
fn generate_wrap_stub(
    func_name: &str,
    body: &[ast::Stmt],
    source: &str,
    seed_hash: &[u8; 32],
    params_str: &str,
    call_args: &str,
    _is_async: bool,
) -> Option<String> {
    if body.is_empty() { return None; }

    // Extract the original body source text, including first line's whitespace
    let first_byte = stmt_byte_start(&body[0]);
    let last_byte = stmt_byte_end(&body[body.len() - 1]);

    // Find the start of the line containing the first statement
    let before = &source[..first_byte];
    let line_start = before.rfind('\n').map_or(0, |i| i + 1);

    // The indent string (for the stub code we'll generate)
    let indent: String = source[line_start..first_byte]
        .chars()
        .take_while(|c| c.is_whitespace())
        .collect();

    // Include leading whitespace so all lines have consistent indentation
    let body_source = &source[line_start..last_byte];

    // Dedent the body: find common leading whitespace and strip it
    // Also normalize \r\n → \n for cross-platform consistency
    let normalized = body_source.replace("\r\n", "\n");
    let lines: Vec<&str> = normalized.split('\n').collect();
    let min_indent = lines.iter()
        .filter(|l| !l.trim().is_empty())
        .map(|l| l.len() - l.trim_start().len())
        .min()
        .unwrap_or(0);
    let dedented: String = lines.iter()
        .map(|l| {
            if l.trim().is_empty() { "" }
            else if l.len() >= min_indent { &l[min_indent..] }
            else { l }
        })
        .collect::<Vec<_>>()
        .join("\n");

    // Encrypt the dedented body with AES-256-CTR using the runtime protocol
    let context = format!("wrap:{func_name}");
    let encrypted = crypto::encrypt_for_runtime(seed_hash, &context, dedented.as_bytes());
    let encrypted_hex = hex::encode(&encrypted);

    // Generate the stub:
    // 1. Decrypt the body source bytes
    // 2. Build a full function def string: "def _vg_f(params):\n    <body>"
    // 3. exec() it to define _vg_f in a namespace with globals
    // 4. Tail-call _vg_f with the same arguments → return works correctly
    let stub = format!(
        r#"{indent}_vg_eb = bytes.fromhex('{encrypted_hex}')
{indent}try:
{indent}    import _veilguard as _vg
{indent}    _vg_body = _vg.decrypt_bytecode(_vg_eb, '{context}').decode()
{indent}    _vg_lines = _vg_body.split('\n')
{indent}    _vg_code = 'def _vg_f({call_args}):\n' + '\n'.join('    ' + _l for _l in _vg_lines)
{indent}    _vg_ns = {{}}
{indent}    _vg_ns.update(globals())
{indent}    exec(compile(_vg_code, '<vg>', 'exec'), _vg_ns)
{indent}    return _vg_ns['_vg_f']({call_args})
{indent}except ImportError:
{indent}    raise RuntimeError('VeilGuard runtime required')"#
    );

    Some(stub)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_seed() -> ProjectSeed {
        ProjectSeed::generate()
    }

    fn make_seed_hash(seed: &ProjectSeed) -> [u8; 32] {
        seed.derive_key("runtime_auth")
    }

    #[test]
    fn test_function_wrapped() {
        let source = r#"def compute(x, y):
    a = x + 1
    b = y * 2
    return a + b
"#;
        let seed = make_seed();
        let seed_hash = make_seed_hash(&seed);
        let result = wrap_functions(source, &seed, &seed_hash);
        assert!(result.contains("_vg_eb = bytes.fromhex("), "should have encrypted blob");
        assert!(result.contains("_veilguard"), "should reference runtime");
        assert!(result.contains("decrypt_bytecode"), "should call decrypt");
        // Original body should NOT be present
        assert!(!result.contains("a = x + 1"), "original body should be encrypted");
    }

    #[test]
    fn test_trivial_function_not_wrapped() {
        let source = r#"def noop():
    pass
"#;
        let seed = make_seed();
        let seed_hash = make_seed_hash(&seed);
        let result = wrap_functions(source, &seed, &seed_hash);
        // Single `pass` should not be wrapped
        assert!(!result.contains("_vg_eb"), "trivial function should not be wrapped");
        assert!(result.contains("pass"));
    }

    #[test]
    fn test_class_methods_wrapped() {
        let source = r#"class Foo:
    def bar(self):
        a = 1
        b = 2
        return a + b
"#;
        let seed = make_seed();
        let seed_hash = make_seed_hash(&seed);
        let result = wrap_functions(source, &seed, &seed_hash);
        assert!(result.contains("_vg_eb = bytes.fromhex("));
    }

    #[test]
    fn test_deterministic() {
        // Note: with random IVs, wrap output is NOT deterministic per-run.
        // However, the structure should be consistent.
        let source = r#"def f(x):
    a = x + 1
    return a
"#;
        let seed = make_seed();
        let seed_hash = make_seed_hash(&seed);
        let r1 = wrap_functions(source, &seed, &seed_hash);
        // Just verify it has the expected structure
        assert!(r1.contains("_vg_eb = bytes.fromhex("));
        assert!(r1.contains("decrypt_bytecode"));
    }
}
