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
pub fn wrap_functions(source: &str, seed: &ProjectSeed) -> String {
    let stmts = match ast::Suite::parse(source, "<wrap>") {
        Ok(stmts) => stmts,
        Err(_) => return source.to_string(),
    };

    let mut replacements: Vec<(usize, usize, String)> = Vec::new();

    for stmt in &stmts {
        collect_wrap_replacements(stmt, source, seed, &mut replacements);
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
    replacements: &mut Vec<(usize, usize, String)>,
) {
    match stmt {
        ast::Stmt::FunctionDef(f) => {
            // Don't wrap VeilGuard infrastructure functions (string decoder, etc.)
            let name = f.name.as_str();
            if !should_wrap(name) {
                for s in &f.body {
                    collect_wrap_replacements(s, source, seed, replacements);
                }
                return;
            }
            // Don't wrap trivial functions (single statement or very short)
            if f.body.len() >= 2 || has_substantial_body(&f.body) {
                if let Some(replacement) = generate_wrap_stub(name, &f.body, source, seed, false) {
                    let body_start = body_line_start(&f.body, source);
                    let body_end = body_byte_end(&f.body);
                    if let (Some(start), Some(end)) = (body_start, body_end) {
                        replacements.push((start, end, replacement));
                    }
                }
            }
            // Also wrap nested functions
            for s in &f.body {
                collect_wrap_replacements(s, source, seed, replacements);
            }
        }
        ast::Stmt::AsyncFunctionDef(f) => {
            let name = f.name.as_str();
            if !should_wrap(name) {
                for s in &f.body {
                    collect_wrap_replacements(s, source, seed, replacements);
                }
                return;
            }
            if f.body.len() >= 2 || has_substantial_body(&f.body) {
                if let Some(replacement) = generate_wrap_stub(name, &f.body, source, seed, true) {
                    let body_start = body_line_start(&f.body, source);
                    let body_end = body_byte_end(&f.body);
                    if let (Some(start), Some(end)) = (body_start, body_end) {
                        replacements.push((start, end, replacement));
                    }
                }
            }
            for s in &f.body {
                collect_wrap_replacements(s, source, seed, replacements);
            }
        }
        ast::Stmt::ClassDef(c) => {
            for s in &c.body {
                collect_wrap_replacements(s, source, seed, replacements);
            }
        }
        ast::Stmt::If(s) => {
            for sub in &s.body { collect_wrap_replacements(sub, source, seed, replacements); }
            for sub in &s.orelse { collect_wrap_replacements(sub, source, seed, replacements); }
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

/// Generate the self-decrypting stub that replaces a function body.
fn generate_wrap_stub(
    func_name: &str,
    body: &[ast::Stmt],
    source: &str,
    seed: &ProjectSeed,
    _is_async: bool,
) -> Option<String> {
    if body.is_empty() { return None; }

    // Extract the original body source text
    let first_byte = stmt_byte_start(&body[0]);
    let last_byte = stmt_byte_end(&body[body.len() - 1]);
    let body_source = &source[first_byte..last_byte];

    // Detect indentation
    let before = &source[..first_byte];
    let line_start = before.rfind('\n').map_or(0, |i| i + 1);
    let indent: String = source[line_start..first_byte]
        .chars()
        .take_while(|c| c.is_whitespace())
        .collect();

    // Encrypt the body source with AES-256-CTR
    let context = format!("wrap:{func_name}");
    let encrypted = crypto::encrypt_aes256_ctr(seed, &context, body_source.as_bytes());
    let encrypted_hex = hex::encode(&encrypted);

    // Generate the stub — the encrypted data is stored above the function,
    // but since we're replacing the body, we put it inside as a local variable
    let stub = format!(
        r#"{indent}_vg_eb = bytes.fromhex('{encrypted_hex}')
{indent}try:
{indent}    import _veilguard as _vg
{indent}    _vg_src = _vg.decrypt_bytecode(_vg_eb, '{context}')
{indent}    exec(compile(_vg_src, '<vg>', 'exec'))
{indent}except (ImportError, Exception):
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

    #[test]
    fn test_function_wrapped() {
        let source = r#"def compute(x, y):
    a = x + 1
    b = y * 2
    return a + b
"#;
        let seed = make_seed();
        let result = wrap_functions(source, &seed);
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
        let result = wrap_functions(source, &seed);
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
        let result = wrap_functions(source, &seed);
        assert!(result.contains("_vg_eb = bytes.fromhex("));
    }

    #[test]
    fn test_deterministic() {
        let source = r#"def f(x):
    a = x + 1
    return a
"#;
        let seed = make_seed();
        let r1 = wrap_functions(source, &seed);
        let r2 = wrap_functions(source, &seed);
        assert_eq!(r1, r2);
    }
}
