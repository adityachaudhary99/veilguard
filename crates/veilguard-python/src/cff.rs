/// Control Flow Flattening (CFF) for Python source code.
///
/// Transforms function bodies into state-machine dispatchers:
///   - Each top-level statement becomes a numbered "state"
///   - A `while True` loop dispatches states via `if/elif` chains
///   - State numbers are randomized using the project seed
///   - Opaque predicates and dead code blocks add confusion
///
/// Pipeline position: runs BEFORE renaming so injected names get obfuscated.

use rustpython_parser::{ast, Parse};
use veilguard_core::ProjectSeed;

/// Apply control flow flattening to all functions in a Python source file.
pub fn flatten_control_flow(source: &str, seed: &ProjectSeed) -> String {
    let stmts = match ast::Suite::parse(source, "<cff>") {
        Ok(stmts) => stmts,
        Err(_) => return source.to_string(), // parse error → skip CFF
    };

    // Collect function ranges (byte offsets) to flatten
    let mut replacements: Vec<(usize, usize, String)> = Vec::new();

    for stmt in &stmts {
        collect_function_replacements(stmt, source, seed, &mut replacements);
    }

    if replacements.is_empty() {
        return source.to_string();
    }

    // Apply replacements end-to-start to preserve offsets
    replacements.sort_by(|a, b| b.0.cmp(&a.0));
    let mut result = source.to_string();
    for (start, end, replacement) in &replacements {
        if *end <= result.len() && *start < *end {
            result.replace_range(*start..*end, replacement);
        }
    }

    result
}

/// Recursively find function definitions and generate flattened bodies.
fn collect_function_replacements(
    stmt: &ast::Stmt,
    source: &str,
    seed: &ProjectSeed,
    replacements: &mut Vec<(usize, usize, String)>,
) {
    match stmt {
        ast::Stmt::FunctionDef(f) => {
            // Recurse into nested functions first
            for s in &f.body {
                collect_function_replacements(s, source, seed, replacements);
            }
            // Flatten this function's body
            if let Some(replacement) = flatten_function_body(f.name.as_str(), &f.body, source, seed) {
                let body_range = get_body_range(&f.body, source);
                if let Some((start, end)) = body_range {
                    replacements.push((start, end, replacement));
                }
            }
        }
        ast::Stmt::AsyncFunctionDef(f) => {
            for s in &f.body {
                collect_function_replacements(s, source, seed, replacements);
            }
            if let Some(replacement) = flatten_function_body(f.name.as_str(), &f.body, source, seed) {
                let body_range = get_body_range(&f.body, source);
                if let Some((start, end)) = body_range {
                    replacements.push((start, end, replacement));
                }
            }
        }
        ast::Stmt::ClassDef(c) => {
            for s in &c.body {
                collect_function_replacements(s, source, seed, replacements);
            }
        }
        ast::Stmt::If(s) => {
            for sub in &s.body {
                collect_function_replacements(sub, source, seed, replacements);
            }
            for sub in &s.orelse {
                collect_function_replacements(sub, source, seed, replacements);
            }
        }
        ast::Stmt::For(s) => {
            for sub in &s.body {
                collect_function_replacements(sub, source, seed, replacements);
            }
        }
        ast::Stmt::While(s) => {
            for sub in &s.body {
                collect_function_replacements(sub, source, seed, replacements);
            }
        }
        ast::Stmt::Try(s) => {
            for sub in &s.body {
                collect_function_replacements(sub, source, seed, replacements);
            }
        }
        ast::Stmt::With(s) => {
            for sub in &s.body {
                collect_function_replacements(sub, source, seed, replacements);
            }
        }
        _ => {}
    }
}

/// Get the byte range of a function body (line start of first stmt to last stmt end).
fn get_body_range(body: &[ast::Stmt], source: &str) -> Option<(usize, usize)> {
    if body.is_empty() {
        return None;
    }
    let first = &body[0];
    let last = &body[body.len() - 1];
    let stmt_byte = stmt_start(first);
    // Extend start to the beginning of the line (include the indentation)
    let before = &source[..stmt_byte];
    let line_start = before.rfind('\n').map_or(0, |i| i + 1);
    let end = stmt_end(last);
    Some((line_start, end))
}

fn stmt_start(s: &ast::Stmt) -> usize {
    match s {
        ast::Stmt::FunctionDef(f) => f.range.start().to_usize(),
        ast::Stmt::AsyncFunctionDef(f) => f.range.start().to_usize(),
        ast::Stmt::ClassDef(c) => c.range.start().to_usize(),
        ast::Stmt::Return(r) => r.range.start().to_usize(),
        ast::Stmt::Delete(d) => d.range.start().to_usize(),
        ast::Stmt::Assign(a) => a.range.start().to_usize(),
        ast::Stmt::AugAssign(a) => a.range.start().to_usize(),
        ast::Stmt::AnnAssign(a) => a.range.start().to_usize(),
        ast::Stmt::For(f) => f.range.start().to_usize(),
        ast::Stmt::AsyncFor(f) => f.range.start().to_usize(),
        ast::Stmt::While(w) => w.range.start().to_usize(),
        ast::Stmt::If(i) => i.range.start().to_usize(),
        ast::Stmt::With(w) => w.range.start().to_usize(),
        ast::Stmt::AsyncWith(w) => w.range.start().to_usize(),
        ast::Stmt::Match(m) => m.range.start().to_usize(),
        ast::Stmt::Raise(r) => r.range.start().to_usize(),
        ast::Stmt::Try(t) => t.range.start().to_usize(),
        ast::Stmt::TryStar(t) => t.range.start().to_usize(),
        ast::Stmt::Assert(a) => a.range.start().to_usize(),
        ast::Stmt::Import(i) => i.range.start().to_usize(),
        ast::Stmt::ImportFrom(i) => i.range.start().to_usize(),
        ast::Stmt::Global(g) => g.range.start().to_usize(),
        ast::Stmt::Nonlocal(n) => n.range.start().to_usize(),
        ast::Stmt::Expr(e) => e.range.start().to_usize(),
        ast::Stmt::Pass(p) => p.range.start().to_usize(),
        ast::Stmt::Break(b) => b.range.start().to_usize(),
        ast::Stmt::Continue(c) => c.range.start().to_usize(),
        ast::Stmt::TypeAlias(t) => t.range.start().to_usize(),
    }
}

fn stmt_end(s: &ast::Stmt) -> usize {
    match s {
        ast::Stmt::FunctionDef(f) => f.range.end().to_usize(),
        ast::Stmt::AsyncFunctionDef(f) => f.range.end().to_usize(),
        ast::Stmt::ClassDef(c) => c.range.end().to_usize(),
        ast::Stmt::Return(r) => r.range.end().to_usize(),
        ast::Stmt::Delete(d) => d.range.end().to_usize(),
        ast::Stmt::Assign(a) => a.range.end().to_usize(),
        ast::Stmt::AugAssign(a) => a.range.end().to_usize(),
        ast::Stmt::AnnAssign(a) => a.range.end().to_usize(),
        ast::Stmt::For(f) => f.range.end().to_usize(),
        ast::Stmt::AsyncFor(f) => f.range.end().to_usize(),
        ast::Stmt::While(w) => w.range.end().to_usize(),
        ast::Stmt::If(i) => i.range.end().to_usize(),
        ast::Stmt::With(w) => w.range.end().to_usize(),
        ast::Stmt::AsyncWith(w) => w.range.end().to_usize(),
        ast::Stmt::Match(m) => m.range.end().to_usize(),
        ast::Stmt::Raise(r) => r.range.end().to_usize(),
        ast::Stmt::Try(t) => t.range.end().to_usize(),
        ast::Stmt::TryStar(t) => t.range.end().to_usize(),
        ast::Stmt::Assert(a) => a.range.end().to_usize(),
        ast::Stmt::Import(i) => i.range.end().to_usize(),
        ast::Stmt::ImportFrom(i) => i.range.end().to_usize(),
        ast::Stmt::Global(g) => g.range.end().to_usize(),
        ast::Stmt::Nonlocal(n) => n.range.end().to_usize(),
        ast::Stmt::Expr(e) => e.range.end().to_usize(),
        ast::Stmt::Pass(p) => p.range.end().to_usize(),
        ast::Stmt::Break(b) => b.range.end().to_usize(),
        ast::Stmt::Continue(c) => c.range.end().to_usize(),
        ast::Stmt::TypeAlias(t) => t.range.end().to_usize(),
    }
}

/// Flatten a function body into a state-machine dispatcher.
/// Returns None if the body is too simple (< 3 statements) or contains
/// constructs we can't safely flatten (nested defs, classes, yields).
fn flatten_function_body(
    func_name: &str,
    body: &[ast::Stmt],
    source: &str,
    seed: &ProjectSeed,
) -> Option<String> {
    // Skip trivial functions
    if body.len() < 3 {
        return None;
    }

    // Check if body contains constructs we should skip
    for stmt in body {
        if !is_flattenable(stmt) {
            return None;
        }
    }

    // Determine the indentation of the function body
    let first_start = stmt_start(&body[0]);
    let indent = detect_indent(source, first_start);

    // Extract each top-level statement's source text
    let mut blocks: Vec<String> = Vec::new();
    for stmt in body {
        let start = stmt_start(stmt);
        let end = stmt_end(stmt);
        let stmt_source = &source[start..end];
        // Strip the leading indentation from each line (we'll re-indent inside the dispatcher)
        let stripped = strip_indent(stmt_source, &indent);
        blocks.push(stripped);
    }

    // Generate randomized state numbers
    let num_blocks = blocks.len();
    let num_dead = 2.min(num_blocks); // add a couple dead code blocks
    let total_states = num_blocks + num_dead + 1; // +1 for exit state
    let mut state_numbers: Vec<u64> = Vec::new();
    let base = seed.derive_u64(&format!("cff_{func_name}_base"));
    for i in 0..total_states {
        let s = seed.derive_u64(&format!("cff_{func_name}_s{i}"));
        // Use moderate-size numbers to look realistic but avoid collisions
        let state = (s % 900_000) + 100_000; // 6-digit numbers
        state_numbers.push(state);
    }
    // Ensure uniqueness by deduplicating
    deduplicate_states(&mut state_numbers);

    // state_numbers[0..num_blocks] = real block states (in execution order)
    // state_numbers[num_blocks..num_blocks+num_dead] = dead code states
    // state_numbers[num_blocks+num_dead] = exit state
    let exit_state = state_numbers[num_blocks + num_dead];

    // Build the execution order mapping: state[i] → state[i+1], last real → exit
    let mut transitions: Vec<(u64, u64)> = Vec::new();
    for i in 0..num_blocks {
        let next = if i + 1 < num_blocks {
            state_numbers[i + 1]
        } else {
            exit_state
        };
        transitions.push((state_numbers[i], next));
    }

    // Shuffle the if/elif order for presentation
    let mut presentation_order: Vec<usize> = (0..num_blocks + num_dead).collect();
    let mut rng = base;
    for i in (1..presentation_order.len()).rev() {
        rng = rng.wrapping_mul(6364136223846793005).wrapping_add(1);
        let j = (rng as usize) % (i + 1);
        presentation_order.swap(i, j);
    }

    let inner_indent = format!("{indent}    ");
    let block_indent = format!("{indent}        ");

    // Build the dispatcher
    let mut lines: Vec<String> = Vec::new();

    // State variable initialization
    let start_state = state_numbers[0];
    lines.push(format!("{indent}_vg_s = {start_state}"));
    lines.push(format!("{indent}while True:"));

    let mut first = true;
    for &idx in &presentation_order {
        let keyword = if first { "if" } else { "elif" };
        first = false;

        if idx < num_blocks {
            // Real block
            let state_num = state_numbers[idx];
            let next_state = transitions[idx].1;

            // Add opaque predicate to the condition
            let opaque = generate_opaque_predicate(state_num, seed);
            lines.push(format!("{inner_indent}{keyword} _vg_s == {state_num} and {opaque}:"));

            // Re-indent the block source
            let block_src = &blocks[idx];
            for line in block_src.lines() {
                if line.trim().is_empty() {
                    lines.push(String::new());
                } else {
                    lines.push(format!("{block_indent}{line}"));
                }
            }

            // Handle return/break/continue — don't add state transition after them
            if !ends_with_jump(&body[idx]) {
                lines.push(format!("{block_indent}_vg_s = {next_state}"));
            }
        } else {
            // Dead code block
            let dead_state = state_numbers[idx];
            lines.push(format!("{inner_indent}{keyword} _vg_s == {dead_state}:"));
            let dead_code = generate_dead_code(idx, seed, &block_indent);
            lines.push(dead_code);
            lines.push(format!("{block_indent}_vg_s = {exit_state}"));
        }
    }

    // Exit state breaks the loop
    let keyword = if first { "if" } else { "elif" };
    lines.push(format!("{inner_indent}{keyword} _vg_s == {exit_state}:"));
    lines.push(format!("{block_indent}break"));

    // Catch-all else for safety
    lines.push(format!("{inner_indent}else:"));
    lines.push(format!("{block_indent}break"));

    Some(lines.join("\n"))
}

/// Check if a statement is safe to put inside a CFF dispatcher.
/// We skip functions containing yield/yield from (generators), nested defs, nested classes.
fn is_flattenable(stmt: &ast::Stmt) -> bool {
    match stmt {
        // Nested function/class defs shouldn't be inside the dispatcher
        ast::Stmt::FunctionDef(_) | ast::Stmt::AsyncFunctionDef(_) | ast::Stmt::ClassDef(_) => false,
        // Global/nonlocal must stay at function top level, not inside while/if
        ast::Stmt::Global(_) | ast::Stmt::Nonlocal(_) => false,
        // Import statements should stay at top level for clarity
        ast::Stmt::Import(_) | ast::Stmt::ImportFrom(_) => false,
        // Check for yield expressions inside expression statements
        ast::Stmt::Expr(e) => !contains_yield(&e.value),
        ast::Stmt::Return(r) => {
            if let Some(ref v) = r.value {
                !contains_yield(v)
            } else {
                true
            }
        }
        ast::Stmt::Assign(a) => {
            !contains_yield(&a.value) && a.targets.iter().all(|t| !contains_yield(t))
        }
        _ => true,
    }
}

/// Check if an expression contains yield/yield from (makes function a generator).
fn contains_yield(expr: &ast::Expr) -> bool {
    match expr {
        ast::Expr::Yield(_) | ast::Expr::YieldFrom(_) => true,
        ast::Expr::Call(c) => {
            contains_yield(&c.func) || c.args.iter().any(|a| contains_yield(a))
        }
        ast::Expr::BinOp(b) => contains_yield(&b.left) || contains_yield(&b.right),
        ast::Expr::UnaryOp(u) => contains_yield(&u.operand),
        ast::Expr::BoolOp(b) => b.values.iter().any(|v| contains_yield(v)),
        ast::Expr::Tuple(t) => t.elts.iter().any(|e| contains_yield(e)),
        ast::Expr::List(l) => l.elts.iter().any(|e| contains_yield(e)),
        _ => false,
    }
}

/// Check if a statement ends with a return/break/continue (no state transition needed).
fn ends_with_jump(stmt: &ast::Stmt) -> bool {
    matches!(stmt, ast::Stmt::Return(_) | ast::Stmt::Break(_) | ast::Stmt::Continue(_))
}

/// Detect the indentation of a line at the given byte offset.
fn detect_indent(source: &str, offset: usize) -> String {
    // Walk backwards from offset to find the start of the line
    let before = &source[..offset];
    let line_start = before.rfind('\n').map_or(0, |i| i + 1);
    let indent_str = &source[line_start..offset];
    // Extract only whitespace
    indent_str.chars().take_while(|c| c.is_whitespace()).collect()
}

/// Strip a given indent prefix from each line of source.
fn strip_indent(source: &str, indent: &str) -> String {
    source
        .lines()
        .map(|line| {
            if line.starts_with(indent) {
                &line[indent.len()..]
            } else {
                line.trim_start()
            }
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// Generate an opaque predicate that always evaluates to true.
fn generate_opaque_predicate(state: u64, seed: &ProjectSeed) -> String {
    let v = seed.derive_u64(&format!("opaque_{state}"));
    let a = (v % 97) + 3; // small prime-ish number
    let b = (v >> 16) % 50 + 1;
    // (a * a + b) % 2 is deterministic — we compute it to ensure it's True
    let result = (a * a + b) % 2;
    if result == 0 {
        format!("(({a} * {a} + {b}) % 2 == 0)")
    } else {
        format!("(({a} * {a} + {b}) % 2 == 1)")
    }
}

/// Generate plausible-looking dead code for unreachable states.
fn generate_dead_code(idx: usize, seed: &ProjectSeed, indent: &str) -> String {
    let v = seed.derive_u64(&format!("dead_{idx}"));
    let variant = v % 4;
    match variant {
        0 => {
            let a = v % 1000;
            let b = (v >> 10) % 500;
            format!("{indent}_vg_t = {a} ^ {b}")
        }
        1 => {
            let n = v % 100 + 1;
            format!("{indent}_vg_t = [_vg_i for _vg_i in range({n})]")
        }
        2 => {
            let a = v % 256;
            format!("{indent}_vg_t = bytes([{a}]) * 16")
        }
        _ => {
            format!("{indent}pass")
        }
    }
}

/// Ensure all state numbers are unique. If there are duplicates, increment them.
fn deduplicate_states(states: &mut Vec<u64>) {
    use std::collections::HashSet;
    let mut seen = HashSet::new();
    for state in states.iter_mut() {
        while seen.contains(state) {
            *state += 1;
        }
        seen.insert(*state);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_seed() -> ProjectSeed {
        ProjectSeed::generate()
    }

    #[test]
    fn test_simple_function_flattened() {
        let source = r#"def compute(x, y):
    a = x + 1
    b = y * 2
    c = a + b
    return c
"#;
        let seed = make_seed();
        let result = flatten_control_flow(source, &seed);
        assert!(result.contains("_vg_s ="), "should have state variable");
        assert!(result.contains("while True:"), "should have while loop");
        assert!(result.contains("break"), "should have break for exit");
        // Original statements should be embedded inside
        assert!(result.contains("a = x + 1"));
        assert!(result.contains("b = y * 2"));
        assert!(result.contains("c = a + b"));
        assert!(result.contains("return c"));
    }

    #[test]
    fn test_trivial_function_not_flattened() {
        let source = r#"def simple(x):
    return x + 1
"#;
        let seed = make_seed();
        let result = flatten_control_flow(source, &seed);
        // Too few statements — should be unchanged
        assert!(!result.contains("_vg_s"));
        assert!(result.contains("return x + 1"));
    }

    #[test]
    fn test_generator_skipped() {
        let source = r#"def gen(items):
    a = 1
    b = 2
    c = 3
    yield a + b + c
"#;
        let seed = make_seed();
        let result = flatten_control_flow(source, &seed);
        // Contains yield — should not be flattened
        assert!(!result.contains("_vg_s"));
    }

    #[test]
    fn test_nested_def_skipped() {
        let source = r#"def outer():
    x = 1
    def inner():
        pass
    y = 2
    return x + y
"#;
        let seed = make_seed();
        let result = flatten_control_flow(source, &seed);
        // Contains nested def — should not be flattened
        assert!(!result.contains("_vg_s"));
    }

    #[test]
    fn test_deterministic_output() {
        let source = r#"def f():
    a = 1
    b = 2
    c = 3
    return a + b + c
"#;
        let seed = make_seed();
        let r1 = flatten_control_flow(source, &seed);
        let r2 = flatten_control_flow(source, &seed);
        assert_eq!(r1, r2, "CFF should be deterministic for same seed");
    }

    #[test]
    fn test_class_methods_flattened() {
        let source = r#"class Foo:
    def bar(self):
        a = 1
        b = 2
        c = a + b
        return c
"#;
        let seed = make_seed();
        let result = flatten_control_flow(source, &seed);
        assert!(result.contains("_vg_s"), "method body should be flattened");
        assert!(result.contains("while True:"));
    }

    #[test]
    fn test_dead_code_injected() {
        let source = r#"def f():
    a = 1
    b = 2
    c = 3
    d = 4
    return a + b + c + d
"#;
        let seed = make_seed();
        let result = flatten_control_flow(source, &seed);
        // Should contain dead code blocks (at least one _vg_t variable)
        assert!(
            result.contains("_vg_t") || result.contains("pass"),
            "should have dead code"
        );
    }
}
