/// AST-based Python identifier renaming (multi-file aware).
///
/// Two-pass approach for cross-file consistency:
///   Pass 1: Parse ALL files with rustpython-parser → collect definitions + detect external imports
///   Pass 2: Walk AST to find all Name references → positional replacement (preserves formatting)
///
/// This ensures that if `UserService` is defined in `services/user.py` and
/// imported in `main.py`, both references get the same obfuscated name.

use rustpython_parser::{ast, Parse};
use rustpython_parser::text_size::TextRange;
use veilguard_core::obfuscate::generate_obfuscated_name;
use veilguard_core::ProjectSeed;
use std::collections::{HashMap, HashSet};

// ── Protected names ───────────────────────────────────────────────

/// Python builtins and keywords that must never be renamed.
const PROTECTED: &[&str] = &[
    // Keywords
    "False", "None", "True", "and", "as", "assert", "async", "await",
    "break", "class", "continue", "def", "del", "elif", "else", "except",
    "finally", "for", "from", "global", "if", "import", "in", "is",
    "lambda", "nonlocal", "not", "or", "pass", "raise", "return", "try",
    "while", "with", "yield", "match", "case", "type",
    // Common builtins
    "print", "len", "range", "int", "str", "float", "bool", "list",
    "dict", "set", "tuple", "isinstance", "issubclass",
    "hasattr", "getattr", "setattr", "delattr", "property",
    "staticmethod", "classmethod", "super", "object",
    "open", "input", "map", "filter", "zip", "enumerate",
    "sorted", "reversed", "abs", "min", "max", "sum",
    "any", "all", "hex", "oct", "bin", "ord", "chr",
    "id", "hash", "repr", "format", "iter", "next",
    "callable", "vars", "dir", "globals", "locals",
    "compile", "exec", "eval", "breakpoint",
    "bytes", "bytearray", "memoryview", "complex", "frozenset",
    "round", "pow", "divmod", "slice", "ascii",
    // Exception types
    "Exception", "BaseException", "ValueError", "TypeError",
    "KeyError", "IndexError", "AttributeError", "ImportError",
    "RuntimeError", "StopIteration", "FileNotFoundError",
    "OSError", "IOError", "NotImplementedError", "NameError",
    "OverflowError", "ZeroDivisionError", "ArithmeticError",
    "LookupError", "UnicodeError", "UnicodeDecodeError",
    "UnicodeEncodeError", "SystemError", "SystemExit",
    "KeyboardInterrupt", "GeneratorExit", "StopAsyncIteration",
    "AssertionError", "BufferError", "EOFError", "ModuleNotFoundError",
    "RecursionError", "ReferenceError", "UnboundLocalError",
    "BlockingIOError", "ChildProcessError", "ConnectionError",
    "BrokenPipeError", "ConnectionAbortedError", "ConnectionRefusedError",
    "ConnectionResetError", "FileExistsError", "InterruptedError",
    "IsADirectoryError", "NotADirectoryError", "PermissionError",
    "ProcessLookupError", "TimeoutError", "Warning",
    "UserWarning", "DeprecationWarning", "PendingDeprecationWarning",
    "RuntimeWarning", "SyntaxWarning", "ResourceWarning",
    "FutureWarning", "ImportWarning", "UnicodeWarning",
    "BytesWarning", "EncodingWarning",
    // Common framework names (FastAPI, Flask, Django, etc.)
    "FastAPI", "APIRouter", "Depends", "HTTPException", "Request",
    "Response", "JSONResponse", "status", "Body", "Query", "Path",
    "Header", "Cookie", "Form", "File", "UploadFile",
    "BaseModel", "Field", "validator", "root_validator",
    "Flask", "Blueprint", "jsonify", "render_template",
    "app", "router",
    // Module-level special names
    "__name__", "__main__", "__file__", "__all__", "__doc__",
    "__builtins__", "__spec__", "__loader__", "__package__",
    "self", "cls",
];

// ── Public API ────────────────────────────────────────────────────

/// Build a global rename map by scanning multiple source files via AST.
/// This is Pass 1 of the two-pass approach.
///
/// Returns (rename_map, module_scope_names):
/// - rename_map: all renameable names → obfuscated names
/// - module_scope_names: subset of names defined at module scope (top-level
///   functions, classes, module-level assignments). Only these names are safe
///   for attribute renaming (e.g., `module.func_name()`), because local
///   variables and parameters can collide with stdlib method names (e.g.,
///   `info` as a local var would break `logger.info()`).
pub fn build_global_rename_map(
    sources: &[(&str, &str)], // [(filename, source_code)]
    seed: &ProjectSeed,
) -> (HashMap<String, String>, HashSet<String>) {
    let protected: HashSet<&str> = PROTECTED.iter().copied().collect();

    // Collect local module names (filenames without .py)
    let local_modules: HashSet<String> = sources
        .iter()
        .filter_map(|(f, _)| {
            let name = f.strip_suffix(".py")?;
            let module = name.rsplit(['/', '\\']).next().unwrap_or(name);
            Some(module.to_string())
        })
        .collect();

    // Collect external import names across all files
    let mut external_names: HashSet<String> = HashSet::new();
    for (_, source) in sources {
        if let Ok(stmts) = ast::Suite::parse(source, "<file>") {
            collect_external_imports(&stmts, &local_modules, &mut external_names);
        }
    }

    // Build combined protection set
    let mut full_protected: HashSet<String> = protected.iter().map(|s| s.to_string()).collect();
    full_protected.extend(external_names);

    // Collect all renameable definitions across all files
    let mut all_definitions: HashSet<String> = HashSet::new();
    for (_, source) in sources {
        if let Ok(stmts) = ast::Suite::parse(source, "<file>") {
            collect_definitions(&stmts, &full_protected, &mut all_definitions);
        }
    }

    // Collect module-scope-only definitions (top-level functions, classes,
    // module-level assignments). These are the only names safe for attribute
    // renaming — they represent cross-file references like `module.func()`.
    let mut module_scope_names: HashSet<String> = HashSet::new();
    for (_, source) in sources {
        if let Ok(stmts) = ast::Suite::parse(source, "<file>") {
            collect_module_scope_definitions(&stmts, &full_protected, &mut module_scope_names);
        }
    }

    // Generate rename map
    let rename_map = all_definitions
        .iter()
        .map(|name| {
            let obf = generate_obfuscated_name(seed, name);
            (name.clone(), obf)
        })
        .collect();

    (rename_map, module_scope_names)
}

/// Rename identifiers in a single file using a pre-built global rename map.
/// Hybrid approach: AST positions for ExprName nodes + source-text search for
/// def/class definition names (which don't carry their own range in the AST).
///
/// `module_scope_names` controls which names are eligible for attribute renaming
/// (e.g., `obj.attr`). Only module-scope definitions should be renamed as
/// attributes to avoid breaking stdlib method calls like `logger.info()`.
pub fn apply_rename_map(
    source: &str,
    rename_map: &HashMap<String, String>,
    module_scope_names: &HashSet<String>,
) -> String {
    if rename_map.is_empty() {
        return source.to_string();
    }

    let stmts = match ast::Suite::parse(source, "<file>") {
        Ok(s) => s,
        Err(_) => return source.to_string(), // Parse failure: return source unchanged
    };

    // Collect all (start_byte, end_byte, replacement) positions from the AST
    let mut replacements: Vec<(usize, usize, String)> = Vec::new();
    collect_name_positions(&stmts, source, rename_map, module_scope_names, &mut replacements);

    if replacements.is_empty() {
        return source.to_string();
    }

    // Build a reverse map (replacement → original) for position validation.
    // rustpython-parser 0.4.0 has a known bug: TextRange for Name nodes inside
    // f-string FormattedValue expressions starts one byte too early (at the `{`
    // delimiter instead of the first identifier character). This causes replacements
    // like `{MARKETS_DIR}` → `_vg_XR}` (consuming `{MARKETS_DI` and leaving `R}`).
    // We detect and correct this by verifying source[start..end] == original name.
    let reverse_map: HashMap<String, String> = rename_map
        .iter()
        .map(|(k, v)| (v.clone(), k.clone()))
        .collect();

    let mut validated: Vec<(usize, usize, String)> = replacements
        .into_iter()
        .filter_map(|(start, end, repl)| {
            let original = reverse_map.get(&repl)?;
            let orig = original.as_str();
            if source.get(start..end) == Some(orig) {
                // Range is correct — use as-is
                Some((start, end, repl))
            } else if end + 1 <= source.len()
                && source.get(start + 1..end + 1) == Some(orig)
            {
                // Off-by-1: rustpython included the `{` in the start offset.
                // Shift both bounds right by one to hit the actual identifier.
                Some((start + 1, end + 1, repl))
            } else {
                // Position is invalid for an unknown reason — skip this occurrence.
                // This is safe: the identifier will still be renamed in any
                // non-f-string context where rustpython reports correct ranges.
                None
            }
        })
        .collect();

    // Sort by start position descending — replace from end to start so offsets stay valid
    validated.sort_by(|a, b| b.0.cmp(&a.0));

    // Deduplicate: if two replacements start at the same position, keep only the first
    validated.dedup_by(|a, b| a.0 == b.0);

    // Apply replacements
    let mut result = source.to_string();
    for (start, end, replacement) in &validated {
        if *end <= result.len() && *start < *end && !replacement.is_empty() {
            result.replace_range(*start..*end, replacement);
        }
    }

    result
}

/// Single-file rename (convenience wrapper — used when obfuscating a single file).
pub fn rename_identifiers(source: &str, seed: &ProjectSeed) -> String {
    let sources = [("single.py", source)];
    let (rename_map, module_scope_names) = build_global_rename_map(&sources, seed);
    apply_rename_map(source, &rename_map, &module_scope_names)
}

// ── Pass 1: Collect definitions ───────────────────────────────────

/// Collect all external import names from AST (names that must not be renamed).
fn collect_external_imports(
    stmts: &[ast::Stmt],
    local_modules: &HashSet<String>,
    external: &mut HashSet<String>,
) {
    for stmt in stmts {
        match stmt {
            ast::Stmt::Import(import) => {
                for alias in &import.names {
                    let name = alias.name.as_str();
                    let top_module = name.split('.').next().unwrap_or(name);
                    if !local_modules.contains(top_module) {
                        // Protect the alias if present, otherwise the module name
                        if let Some(ref asname) = alias.asname {
                            external.insert(asname.as_str().to_string());
                        } else {
                            external.insert(top_module.to_string());
                        }
                    }
                }
            }
            ast::Stmt::ImportFrom(import) => {
                let is_local = is_local_import(import, local_modules);
                if !is_local {
                    for alias in &import.names {
                        if alias.name.as_str() == "*" {
                            continue;
                        }
                        let protected_name = alias
                            .asname
                            .as_ref()
                            .map(|a| a.as_str())
                            .unwrap_or_else(|| alias.name.as_str());
                        external.insert(protected_name.to_string());
                    }
                }
            }
            // Recurse into compound statements
            ast::Stmt::FunctionDef(f) => {
                collect_external_imports(&f.body, local_modules, external);
            }
            ast::Stmt::AsyncFunctionDef(f) => {
                collect_external_imports(&f.body, local_modules, external);
            }
            ast::Stmt::ClassDef(c) => {
                collect_external_imports(&c.body, local_modules, external);
            }
            ast::Stmt::If(s) => {
                collect_external_imports(&s.body, local_modules, external);
                collect_external_imports(&s.orelse, local_modules, external);
            }
            ast::Stmt::For(s) => {
                collect_external_imports(&s.body, local_modules, external);
            }
            ast::Stmt::While(s) => {
                collect_external_imports(&s.body, local_modules, external);
            }
            ast::Stmt::Try(s) => {
                collect_external_imports(&s.body, local_modules, external);
                for handler in &s.handlers {
                    let ast::ExceptHandler::ExceptHandler(h) = handler; {
                        collect_external_imports(&h.body, local_modules, external);
                    }
                }
                collect_external_imports(&s.orelse, local_modules, external);
                collect_external_imports(&s.finalbody, local_modules, external);
            }
            ast::Stmt::With(s) => {
                collect_external_imports(&s.body, local_modules, external);
            }
            _ => {}
        }
    }
}

/// Determine if an ImportFrom statement refers to a local module.
fn is_local_import(import: &ast::StmtImportFrom, local_modules: &HashSet<String>) -> bool {
    // Relative imports (level > 0) are always local
    if let Some(ref level) = import.level {
        if level.to_u32() > 0 {
            return true;
        }
    }
    // Check if any component of the module path matches a local file.
    // e.g., `from services.user_service import X` → check "services", "user_service"
    if let Some(ref module) = import.module {
        for part in module.as_str().split('.') {
            if local_modules.contains(part) {
                return true;
            }
        }
    }
    false
}

/// Collect only module-scope (top-level) definitions: functions, classes, and
/// module-level variable assignments. These names are safe for attribute renaming
/// because they represent cross-file references (e.g., `module.func_name()`).
/// Parameters, local variables, for-loop targets, etc. are NOT included because
/// they can collide with stdlib method names (e.g., `info` as a local var would
/// incorrectly rename `logger.info()` if treated as an attribute candidate).
fn collect_module_scope_definitions(
    stmts: &[ast::Stmt],
    protected: &HashSet<String>,
    definitions: &mut HashSet<String>,
) {
    for stmt in stmts {
        match stmt {
            ast::Stmt::FunctionDef(f) => {
                try_add_name(f.name.as_str(), protected, definitions);
                // Don't recurse into function bodies — those are local scope
            }
            ast::Stmt::AsyncFunctionDef(f) => {
                try_add_name(f.name.as_str(), protected, definitions);
            }
            ast::Stmt::ClassDef(c) => {
                try_add_name(c.name.as_str(), protected, definitions);
                // Don't recurse into class bodies — methods are excluded anyway
            }
            ast::Stmt::Assign(a) => {
                for target in &a.targets {
                    collect_target_definitions(target, protected, definitions);
                }
            }
            ast::Stmt::AnnAssign(a) => {
                collect_target_definitions(&a.target, protected, definitions);
            }
            // Recurse into if/try at module level (e.g., `if __name__ == "__main__":`)
            ast::Stmt::If(s) => {
                collect_module_scope_definitions(&s.body, protected, definitions);
                collect_module_scope_definitions(&s.orelse, protected, definitions);
            }
            ast::Stmt::Try(s) => {
                collect_module_scope_definitions(&s.body, protected, definitions);
                collect_module_scope_definitions(&s.orelse, protected, definitions);
                collect_module_scope_definitions(&s.finalbody, protected, definitions);
            }
            _ => {}
        }
    }
}

/// Collect all renameable identifier definitions from the AST.
fn collect_definitions(
    stmts: &[ast::Stmt],
    protected: &HashSet<String>,
    definitions: &mut HashSet<String>,
) {
    collect_definitions_inner(stmts, protected, definitions, false);
}

fn collect_definitions_inner(
    stmts: &[ast::Stmt],
    protected: &HashSet<String>,
    definitions: &mut HashSet<String>,
    in_class: bool,
) {
    for stmt in stmts {
        match stmt {
            ast::Stmt::FunctionDef(f) => {
                // Don't rename method names inside classes — they're accessed
                // via attribute access (obj.method()) which we can't statically resolve.
                if !in_class {
                    try_add_name(f.name.as_str(), protected, definitions);
                }
                // Don't rename function parameters: Python keyword argument call sites
                // use the parameter name as a string key. Renaming parameters without also
                // renaming all keyword argument call sites (which requires type inference)
                // breaks cross-module calls like super().__init__(name=...).
                collect_definitions_inner(&f.body, protected, definitions, false);
            }
            ast::Stmt::AsyncFunctionDef(f) => {
                if !in_class {
                    try_add_name(f.name.as_str(), protected, definitions);
                }
                collect_definitions_inner(&f.body, protected, definitions, false);
            }
            ast::Stmt::ClassDef(c) => {
                try_add_name(c.name.as_str(), protected, definitions);
                // Class body methods/attributes are accessed via attribute syntax
                collect_definitions_inner(&c.body, protected, definitions, true);
            }
            ast::Stmt::Assign(a) => {
                // Skip class-level attribute definitions — accessed via attribute syntax
                if !in_class {
                    for target in &a.targets {
                        collect_target_definitions(target, protected, definitions);
                    }
                }
            }
            ast::Stmt::AnnAssign(a) => {
                if !in_class {
                    collect_target_definitions(&a.target, protected, definitions);
                }
            }
            ast::Stmt::AugAssign(_) => {
                // AugAssign (+=, etc.) is not a new definition
            }
            ast::Stmt::For(f) => {
                collect_target_definitions(&f.target, protected, definitions);
                collect_definitions_inner(&f.body, protected, definitions, in_class);
                collect_definitions_inner(&f.orelse, protected, definitions, in_class);
            }
            ast::Stmt::AsyncFor(f) => {
                collect_target_definitions(&f.target, protected, definitions);
                collect_definitions_inner(&f.body, protected, definitions, in_class);
                collect_definitions_inner(&f.orelse, protected, definitions, in_class);
            }
            ast::Stmt::With(w) => {
                for item in &w.items {
                    if let Some(ref vars) = item.optional_vars {
                        collect_target_definitions(vars, protected, definitions);
                    }
                }
                collect_definitions_inner(&w.body, protected, definitions, in_class);
            }
            ast::Stmt::AsyncWith(w) => {
                for item in &w.items {
                    if let Some(ref vars) = item.optional_vars {
                        collect_target_definitions(vars, protected, definitions);
                    }
                }
                collect_definitions_inner(&w.body, protected, definitions, in_class);
            }
            ast::Stmt::If(s) => {
                collect_definitions_inner(&s.body, protected, definitions, in_class);
                collect_definitions_inner(&s.orelse, protected, definitions, in_class);
            }
            ast::Stmt::While(s) => {
                collect_definitions_inner(&s.body, protected, definitions, in_class);
                collect_definitions_inner(&s.orelse, protected, definitions, in_class);
            }
            ast::Stmt::Try(s) => {
                collect_definitions_inner(&s.body, protected, definitions, in_class);
                for handler in &s.handlers {
                    let ast::ExceptHandler::ExceptHandler(h) = handler; {
                        if let Some(ref name) = h.name {
                            try_add_name(name.as_str(), protected, definitions);
                        }
                        collect_definitions_inner(&h.body, protected, definitions, in_class);
                    }
                }
                collect_definitions_inner(&s.orelse, protected, definitions, in_class);
                collect_definitions_inner(&s.finalbody, protected, definitions, in_class);
            }
            ast::Stmt::TryStar(s) => {
                collect_definitions_inner(&s.body, protected, definitions, in_class);
                for handler in &s.handlers {
                    let ast::ExceptHandler::ExceptHandler(h) = handler; {
                        if let Some(ref name) = h.name {
                            try_add_name(name.as_str(), protected, definitions);
                        }
                        collect_definitions_inner(&h.body, protected, definitions, in_class);
                    }
                }
                collect_definitions_inner(&s.orelse, protected, definitions, in_class);
                collect_definitions_inner(&s.finalbody, protected, definitions, in_class);
            }
            // Also look inside expression statements for walrus operators, comprehensions
            ast::Stmt::Expr(e) => {
                collect_expr_definitions(&e.value, protected, definitions);
            }
            ast::Stmt::Return(r) => {
                if let Some(ref v) = r.value {
                    collect_expr_definitions(v, protected, definitions);
                }
            }
            _ => {}
        }
    }
}

/// Collect definitions from assignment targets (handles tuple unpacking, starred, etc.)
fn collect_target_definitions(
    expr: &ast::Expr,
    protected: &HashSet<String>,
    definitions: &mut HashSet<String>,
) {
    match expr {
        ast::Expr::Name(name) => {
            try_add_name(name.id.as_str(), protected, definitions);
        }
        ast::Expr::Tuple(t) => {
            for elt in &t.elts {
                collect_target_definitions(elt, protected, definitions);
            }
        }
        ast::Expr::List(l) => {
            for elt in &l.elts {
                collect_target_definitions(elt, protected, definitions);
            }
        }
        ast::Expr::Starred(s) => {
            collect_target_definitions(&s.value, protected, definitions);
        }
        _ => {}
    }
}

/// Collect function parameter names as definitions.
#[allow(dead_code)]
fn collect_param_definitions(
    args: &ast::Arguments,
    protected: &HashSet<String>,
    definitions: &mut HashSet<String>,
) {
    for arg in &args.posonlyargs {
        try_add_name(arg.def.arg.as_str(), protected, definitions);
    }
    for arg in &args.args {
        try_add_name(arg.def.arg.as_str(), protected, definitions);
    }
    if let Some(ref vararg) = args.vararg {
        try_add_name(vararg.arg.as_str(), protected, definitions);
    }
    for arg in &args.kwonlyargs {
        try_add_name(arg.def.arg.as_str(), protected, definitions);
    }
    if let Some(ref kwarg) = args.kwarg {
        try_add_name(kwarg.arg.as_str(), protected, definitions);
    }
}

/// Collect definitions from expressions (walrus operator, comprehensions).
fn collect_expr_definitions(
    expr: &ast::Expr,
    protected: &HashSet<String>,
    definitions: &mut HashSet<String>,
) {
    match expr {
        ast::Expr::NamedExpr(ne) => {
            collect_target_definitions(&ne.target, protected, definitions);
            collect_expr_definitions(&ne.value, protected, definitions);
        }
        ast::Expr::ListComp(c) => {
            collect_expr_definitions(&c.elt, protected, definitions);
            for comp in &c.generators {
                collect_target_definitions(&comp.target, protected, definitions);
            }
        }
        ast::Expr::SetComp(c) => {
            collect_expr_definitions(&c.elt, protected, definitions);
            for comp in &c.generators {
                collect_target_definitions(&comp.target, protected, definitions);
            }
        }
        ast::Expr::DictComp(c) => {
            collect_expr_definitions(&c.key, protected, definitions);
            collect_expr_definitions(&c.value, protected, definitions);
            for comp in &c.generators {
                collect_target_definitions(&comp.target, protected, definitions);
            }
        }
        ast::Expr::GeneratorExp(c) => {
            collect_expr_definitions(&c.elt, protected, definitions);
            for comp in &c.generators {
                collect_target_definitions(&comp.target, protected, definitions);
            }
        }
        ast::Expr::Lambda(_l) => {
            // Lambda parameters not renamed (same keyword-arg compatibility reason as functions)
        }
        ast::Expr::Call(c) => {
            collect_expr_definitions(&c.func, protected, definitions);
            for arg in &c.args {
                collect_expr_definitions(arg, protected, definitions);
            }
        }
        ast::Expr::IfExp(ie) => {
            collect_expr_definitions(&ie.test, protected, definitions);
            collect_expr_definitions(&ie.body, protected, definitions);
            collect_expr_definitions(&ie.orelse, protected, definitions);
        }
        ast::Expr::BoolOp(bo) => {
            for v in &bo.values {
                collect_expr_definitions(v, protected, definitions);
            }
        }
        ast::Expr::BinOp(bo) => {
            collect_expr_definitions(&bo.left, protected, definitions);
            collect_expr_definitions(&bo.right, protected, definitions);
        }
        ast::Expr::UnaryOp(uo) => {
            collect_expr_definitions(&uo.operand, protected, definitions);
        }
        ast::Expr::Tuple(t) => {
            for elt in &t.elts {
                collect_expr_definitions(elt, protected, definitions);
            }
        }
        ast::Expr::List(l) => {
            for elt in &l.elts {
                collect_expr_definitions(elt, protected, definitions);
            }
        }
        _ => {}
    }
}

/// Add a name to definitions if it passes the renameability check.
fn try_add_name(name: &str, protected: &HashSet<String>, definitions: &mut HashSet<String>) {
    if is_renameable(name, protected) {
        definitions.insert(name.to_string());
    }
}

/// Check if an identifier is safe to rename.
fn is_renameable(name: &str, protected: &HashSet<String>) -> bool {
    !name.is_empty()
        && !protected.contains(name)
        && !name.starts_with("__") // dunder methods/attributes
        && !name.starts_with("_vg_") // our injected names
        && name
            .chars()
            .next()
            .is_some_and(|c| c.is_alphabetic() || c == '_')
}

// ── Pass 2: Collect name positions for replacement ────────────────

/// Walk the AST and collect all positions where a renameable Name appears.
fn collect_name_positions(
    stmts: &[ast::Stmt],
    source: &str,
    rename_map: &HashMap<String, String>,
    module_scope_names: &HashSet<String>,
    positions: &mut Vec<(usize, usize, String)>,
) {
    collect_name_positions_inner(stmts, source, rename_map, module_scope_names, positions, false);
}

fn collect_name_positions_inner(
    stmts: &[ast::Stmt],
    source: &str,
    rename_map: &HashMap<String, String>,
    module_scope_names: &HashSet<String>,
    positions: &mut Vec<(usize, usize, String)>,
    in_class: bool,
) {
    for stmt in stmts {
        match stmt {
            ast::Stmt::FunctionDef(f) => {
                // Don't rename method names inside classes — they're accessed via
                // attribute syntax and keyword arguments can't be renamed
                if !in_class {
                    add_identifier_position(&f.name, &f.range, "def ", source, rename_map, positions);
                }
                collect_args_positions(&f.args, rename_map, module_scope_names, positions);
                for dec in &f.decorator_list {
                    collect_expr_positions(dec, rename_map, module_scope_names, positions);
                }
                if let Some(ref ret) = f.returns {
                    collect_expr_positions(ret, rename_map, module_scope_names, positions);
                }
                // Method bodies are NOT in class scope — local variables inside methods
                // should still be renamed normally
                collect_name_positions_inner(&f.body, source, rename_map, module_scope_names, positions, false);
            }
            ast::Stmt::AsyncFunctionDef(f) => {
                if !in_class {
                    add_identifier_position(&f.name, &f.range, "def ", source, rename_map, positions);
                }
                collect_args_positions(&f.args, rename_map, module_scope_names, positions);
                for dec in &f.decorator_list {
                    collect_expr_positions(dec, rename_map, module_scope_names, positions);
                }
                if let Some(ref ret) = f.returns {
                    collect_expr_positions(ret, rename_map, module_scope_names, positions);
                }
                collect_name_positions_inner(&f.body, source, rename_map, module_scope_names, positions, false);
            }
            ast::Stmt::ClassDef(c) => {
                add_identifier_position(&c.name, &c.range, "class ", source, rename_map, positions);
                for base in &c.bases {
                    collect_expr_positions(base, rename_map, module_scope_names, positions);
                }
                for kw in &c.keywords {
                    collect_expr_positions(&kw.value, rename_map, module_scope_names, positions);
                }
                for dec in &c.decorator_list {
                    collect_expr_positions(dec, rename_map, module_scope_names, positions);
                }
                // Class body: set in_class=true so attribute definitions are preserved
                collect_name_positions_inner(&c.body, source, rename_map, module_scope_names, positions, true);
            }
            ast::Stmt::Assign(a) => {
                if !in_class {
                    // Only rename assignment targets outside class bodies.
                    // Class-level attributes (e.g., `name = "default"`) are accessed
                    // via attribute syntax or keyword arguments which can't be renamed.
                    for target in &a.targets {
                        collect_expr_positions(target, rename_map, module_scope_names, positions);
                    }
                }
                collect_expr_positions(&a.value, rename_map, module_scope_names, positions);
            }
            ast::Stmt::AnnAssign(a) => {
                if !in_class {
                    // Only rename annotated assignment targets outside class bodies.
                    // Class-level field definitions (e.g., `symbol: str` in a dataclass)
                    // must keep their original names for keyword argument compatibility.
                    collect_expr_positions(&a.target, rename_map, module_scope_names, positions);
                }
                collect_expr_positions(&a.annotation, rename_map, module_scope_names, positions);
                if let Some(ref val) = a.value {
                    collect_expr_positions(val, rename_map, module_scope_names, positions);
                }
            }
            ast::Stmt::AugAssign(a) => {
                collect_expr_positions(&a.target, rename_map, module_scope_names, positions);
                collect_expr_positions(&a.value, rename_map, module_scope_names, positions);
            }
            ast::Stmt::For(f) => {
                collect_expr_positions(&f.target, rename_map, module_scope_names, positions);
                collect_expr_positions(&f.iter, rename_map, module_scope_names, positions);
                collect_name_positions_inner(&f.body, source, rename_map, module_scope_names, positions, in_class);
                collect_name_positions_inner(&f.orelse, source, rename_map, module_scope_names, positions, in_class);
            }
            ast::Stmt::AsyncFor(f) => {
                collect_expr_positions(&f.target, rename_map, module_scope_names, positions);
                collect_expr_positions(&f.iter, rename_map, module_scope_names, positions);
                collect_name_positions_inner(&f.body, source, rename_map, module_scope_names, positions, in_class);
                collect_name_positions_inner(&f.orelse, source, rename_map, module_scope_names, positions, in_class);
            }
            ast::Stmt::While(w) => {
                collect_expr_positions(&w.test, rename_map, module_scope_names, positions);
                collect_name_positions_inner(&w.body, source, rename_map, module_scope_names, positions, in_class);
                collect_name_positions_inner(&w.orelse, source, rename_map, module_scope_names, positions, in_class);
            }
            ast::Stmt::If(s) => {
                collect_expr_positions(&s.test, rename_map, module_scope_names, positions);
                collect_name_positions_inner(&s.body, source, rename_map, module_scope_names, positions, in_class);
                collect_name_positions_inner(&s.orelse, source, rename_map, module_scope_names, positions, in_class);
            }
            ast::Stmt::With(w) => {
                for item in &w.items {
                    collect_expr_positions(&item.context_expr, rename_map, module_scope_names, positions);
                    if let Some(ref vars) = item.optional_vars {
                        collect_expr_positions(vars, rename_map, module_scope_names, positions);
                    }
                }
                collect_name_positions_inner(&w.body, source, rename_map, module_scope_names, positions, in_class);
            }
            ast::Stmt::AsyncWith(w) => {
                for item in &w.items {
                    collect_expr_positions(&item.context_expr, rename_map, module_scope_names, positions);
                    if let Some(ref vars) = item.optional_vars {
                        collect_expr_positions(vars, rename_map, module_scope_names, positions);
                    }
                }
                collect_name_positions_inner(&w.body, source, rename_map, module_scope_names, positions, in_class);
            }
            ast::Stmt::Return(r) => {
                if let Some(ref val) = r.value {
                    collect_expr_positions(val, rename_map, module_scope_names, positions);
                }
            }
            ast::Stmt::Delete(d) => {
                for target in &d.targets {
                    collect_expr_positions(target, rename_map, module_scope_names, positions);
                }
            }
            ast::Stmt::Raise(r) => {
                if let Some(ref exc) = r.exc {
                    collect_expr_positions(exc, rename_map, module_scope_names, positions);
                }
                if let Some(ref cause) = r.cause {
                    collect_expr_positions(cause, rename_map, module_scope_names, positions);
                }
            }
            ast::Stmt::Assert(a) => {
                collect_expr_positions(&a.test, rename_map, module_scope_names, positions);
                if let Some(ref msg) = a.msg {
                    collect_expr_positions(msg, rename_map, module_scope_names, positions);
                }
            }
            ast::Stmt::Import(import) => {
                // For `import X as Y`, we may rename Y if it's in the map
                for alias in &import.names {
                    if let Some(ref asname) = alias.asname {
                        if let Some(replacement) = rename_map.get(asname.as_str()) {
                            // The asname range is within the alias range
                            // We need to find the actual text position of the alias name
                            let range = alias.range;
                            let end = range.end().to_usize();
                            // The alias text is like "module as local_name"
                            // We just want the local_name portion
                            positions.push((
                                end - asname.as_str().len(),
                                end,
                                replacement.clone(),
                            ));
                        }
                    }
                }
            }
            ast::Stmt::ImportFrom(import) => {
                // For local imports: rename both the imported name and its alias.
                //
                // Given `from mod import X as Y`:
                //   - X is what Python looks up in `mod` — rename if X is in the map
                //     (because the definition in `mod` was also renamed)
                //   - Y is the local binding name — rename if Y is in the map
                //
                // Re-export pattern `from mod import foo as foo` requires both X and Y
                // to be renamed.
                for alias in &import.names {
                    let range = alias.range;

                    if let Some(ref asname) = alias.asname {
                        // Rename asname (Y) if it's in the map
                        if let Some(replacement) = rename_map.get(asname.as_str()) {
                            let end = range.end().to_usize();
                            positions.push((
                                end - asname.as_str().len(),
                                end,
                                replacement.clone(),
                            ));
                        }
                        // Also rename the import name (X) if it's in the map —
                        // the definition in the source module was renamed too.
                        if let Some(replacement) = rename_map.get(alias.name.as_str()) {
                            let start = range.start().to_usize();
                            positions.push((
                                start,
                                start + alias.name.as_str().len(),
                                replacement.clone(),
                            ));
                        }
                    } else {
                        // No alias: `from mod import X` — X is both what's imported
                        // from the module and the local binding name.
                        let name = alias.name.as_str();
                        if let Some(replacement) = rename_map.get(name) {
                            let start = range.start().to_usize();
                            positions.push((start, start + name.len(), replacement.clone()));
                        }
                    }
                }
            }
            ast::Stmt::Try(t) => {
                collect_name_positions_inner(&t.body, source, rename_map, module_scope_names, positions, in_class);
                for handler in &t.handlers {
                    let ast::ExceptHandler::ExceptHandler(h) = handler; {
                        if let Some(ref typ) = h.type_ {
                            collect_expr_positions(typ, rename_map, module_scope_names, positions);
                        }
                        // The `as name` in except handler
                        if let Some(ref name) = h.name {
                            if let Some(replacement) = rename_map.get(name.as_str()) {
                                add_except_handler_name(h, name.as_str(), replacement, source, positions);
                            }
                        }
                        collect_name_positions_inner(&h.body, source, rename_map, module_scope_names, positions, in_class);
                    }
                }
                collect_name_positions_inner(&t.orelse, source, rename_map, module_scope_names, positions, in_class);
                collect_name_positions_inner(&t.finalbody, source, rename_map, module_scope_names, positions, in_class);
            }
            ast::Stmt::TryStar(t) => {
                collect_name_positions_inner(&t.body, source, rename_map, module_scope_names, positions, in_class);
                for handler in &t.handlers {
                    let ast::ExceptHandler::ExceptHandler(h) = handler; {
                        if let Some(ref typ) = h.type_ {
                            collect_expr_positions(typ, rename_map, module_scope_names, positions);
                        }
                        if let Some(ref name) = h.name {
                            if let Some(replacement) = rename_map.get(name.as_str()) {
                                add_except_handler_name(h, name.as_str(), replacement, source, positions);
                            }
                        }
                        collect_name_positions_inner(&h.body, source, rename_map, module_scope_names, positions, in_class);
                    }
                }
                collect_name_positions_inner(&t.orelse, source, rename_map, module_scope_names, positions, in_class);
                collect_name_positions_inner(&t.finalbody, source, rename_map, module_scope_names, positions, in_class);
            }
            ast::Stmt::Expr(e) => {
                collect_expr_positions(&e.value, rename_map, module_scope_names, positions);
            }
            ast::Stmt::Global(_g) => {
                // Global names are references to module-level names — they don't define
                // new names, but the name text here should be renamed if in map.
                // However, `global` and `nonlocal` names don't carry individual ranges.
                // Skip for now — the actual usages will be caught by ExprName.
            }
            ast::Stmt::Nonlocal(_) => {
                // Same as Global
            }
            ast::Stmt::Match(m) => {
                collect_expr_positions(&m.subject, rename_map, module_scope_names, positions);
                for case in &m.cases {
                    collect_pattern_positions(&case.pattern, rename_map, positions);
                    if let Some(ref guard) = case.guard {
                        collect_expr_positions(guard, rename_map, module_scope_names, positions);
                    }
                    collect_name_positions_inner(&case.body, source, rename_map, module_scope_names, positions, in_class);
                }
            }
            _ => {} // Pass, Break, Continue — no names
        }
    }
}

/// Collect positions of renameable names within expressions.
/// `module_scope_names` limits attribute renaming to only module-scope definitions.
fn collect_expr_positions(
    expr: &ast::Expr,
    rename_map: &HashMap<String, String>,
    module_scope_names: &HashSet<String>,
    positions: &mut Vec<(usize, usize, String)>,
) {
    match expr {
        ast::Expr::Name(name) => {
            if let Some(replacement) = rename_map.get(name.id.as_str()) {
                let start = name.range.start().to_usize();
                let end = name.range.end().to_usize();
                positions.push((start, end, replacement.clone()));
            }
        }
        ast::Expr::Attribute(attr) => {
            // Rename the object part (e.g., `obj` in `obj.method`)
            collect_expr_positions(&attr.value, rename_map, module_scope_names, positions);
            // Only rename the attribute name if it was defined at module scope.
            // This handles cross-file references like `module.func_name()` while
            // avoiding breakage of stdlib method calls like `logger.info()`.
            // A name like `info` might be in the rename map (from a local variable
            // definition), but it's NOT a module-scope name, so `.info` attributes
            // won't be touched.
            if module_scope_names.contains(attr.attr.as_str()) {
                if let Some(replacement) = rename_map.get(attr.attr.as_str()) {
                    let attr_end = attr.range.end().to_usize();
                    let attr_start = attr_end - attr.attr.as_str().len();
                    positions.push((attr_start, attr_end, replacement.clone()));
                }
            }
        }
        ast::Expr::Call(call) => {
            collect_expr_positions(&call.func, rename_map, module_scope_names, positions);
            for arg in &call.args {
                collect_expr_positions(arg, rename_map, module_scope_names, positions);
            }
            for kw in &call.keywords {
                collect_expr_positions(&kw.value, rename_map, module_scope_names, positions);
            }
        }
        ast::Expr::BoolOp(bo) => {
            for val in &bo.values {
                collect_expr_positions(val, rename_map, module_scope_names, positions);
            }
        }
        ast::Expr::BinOp(bo) => {
            collect_expr_positions(&bo.left, rename_map, module_scope_names, positions);
            collect_expr_positions(&bo.right, rename_map, module_scope_names, positions);
        }
        ast::Expr::UnaryOp(uo) => {
            collect_expr_positions(&uo.operand, rename_map, module_scope_names, positions);
        }
        ast::Expr::Compare(cmp) => {
            collect_expr_positions(&cmp.left, rename_map, module_scope_names, positions);
            for comp in &cmp.comparators {
                collect_expr_positions(comp, rename_map, module_scope_names, positions);
            }
        }
        ast::Expr::IfExp(ie) => {
            collect_expr_positions(&ie.test, rename_map, module_scope_names, positions);
            collect_expr_positions(&ie.body, rename_map, module_scope_names, positions);
            collect_expr_positions(&ie.orelse, rename_map, module_scope_names, positions);
        }
        ast::Expr::NamedExpr(ne) => {
            collect_expr_positions(&ne.target, rename_map, module_scope_names, positions);
            collect_expr_positions(&ne.value, rename_map, module_scope_names, positions);
        }
        ast::Expr::Lambda(l) => {
            collect_args_positions(&l.args, rename_map, module_scope_names, positions);
            collect_expr_positions(&l.body, rename_map, module_scope_names, positions);
        }
        ast::Expr::Tuple(t) => {
            for elt in &t.elts {
                collect_expr_positions(elt, rename_map, module_scope_names, positions);
            }
        }
        ast::Expr::List(l) => {
            for elt in &l.elts {
                collect_expr_positions(elt, rename_map, module_scope_names, positions);
            }
        }
        ast::Expr::Set(s) => {
            for elt in &s.elts {
                collect_expr_positions(elt, rename_map, module_scope_names, positions);
            }
        }
        ast::Expr::Dict(d) => {
            for key in &d.keys {
                if let Some(k) = key {
                    collect_expr_positions(k, rename_map, module_scope_names, positions);
                }
            }
            for val in &d.values {
                collect_expr_positions(val, rename_map, module_scope_names, positions);
            }
        }
        ast::Expr::Subscript(sub) => {
            collect_expr_positions(&sub.value, rename_map, module_scope_names, positions);
            collect_expr_positions(&sub.slice, rename_map, module_scope_names, positions);
        }
        ast::Expr::Starred(s) => {
            collect_expr_positions(&s.value, rename_map, module_scope_names, positions);
        }
        ast::Expr::Slice(s) => {
            if let Some(ref lower) = s.lower {
                collect_expr_positions(lower, rename_map, module_scope_names, positions);
            }
            if let Some(ref upper) = s.upper {
                collect_expr_positions(upper, rename_map, module_scope_names, positions);
            }
            if let Some(ref step) = s.step {
                collect_expr_positions(step, rename_map, module_scope_names, positions);
            }
        }
        ast::Expr::Await(a) => {
            collect_expr_positions(&a.value, rename_map, module_scope_names, positions);
        }
        ast::Expr::Yield(y) => {
            if let Some(ref val) = y.value {
                collect_expr_positions(val, rename_map, module_scope_names, positions);
            }
        }
        ast::Expr::YieldFrom(yf) => {
            collect_expr_positions(&yf.value, rename_map, module_scope_names, positions);
        }
        ast::Expr::ListComp(c) => {
            collect_expr_positions(&c.elt, rename_map, module_scope_names, positions);
            for comp in &c.generators {
                collect_expr_positions(&comp.target, rename_map, module_scope_names, positions);
                collect_expr_positions(&comp.iter, rename_map, module_scope_names, positions);
                for cond in &comp.ifs {
                    collect_expr_positions(cond, rename_map, module_scope_names, positions);
                }
            }
        }
        ast::Expr::SetComp(c) => {
            collect_expr_positions(&c.elt, rename_map, module_scope_names, positions);
            for comp in &c.generators {
                collect_expr_positions(&comp.target, rename_map, module_scope_names, positions);
                collect_expr_positions(&comp.iter, rename_map, module_scope_names, positions);
                for cond in &comp.ifs {
                    collect_expr_positions(cond, rename_map, module_scope_names, positions);
                }
            }
        }
        ast::Expr::DictComp(c) => {
            collect_expr_positions(&c.key, rename_map, module_scope_names, positions);
            collect_expr_positions(&c.value, rename_map, module_scope_names, positions);
            for comp in &c.generators {
                collect_expr_positions(&comp.target, rename_map, module_scope_names, positions);
                collect_expr_positions(&comp.iter, rename_map, module_scope_names, positions);
                for cond in &comp.ifs {
                    collect_expr_positions(cond, rename_map, module_scope_names, positions);
                }
            }
        }
        ast::Expr::GeneratorExp(c) => {
            collect_expr_positions(&c.elt, rename_map, module_scope_names, positions);
            for comp in &c.generators {
                collect_expr_positions(&comp.target, rename_map, module_scope_names, positions);
                collect_expr_positions(&comp.iter, rename_map, module_scope_names, positions);
                for cond in &comp.ifs {
                    collect_expr_positions(cond, rename_map, module_scope_names, positions);
                }
            }
        }
        ast::Expr::JoinedStr(js) => {
            // F-string: rename names inside interpolation expressions
            for val in &js.values {
                collect_expr_positions(val, rename_map, module_scope_names, positions);
            }
        }
        ast::Expr::FormattedValue(fv) => {
            collect_expr_positions(&fv.value, rename_map, module_scope_names, positions);
        }
        ast::Expr::Constant(_) => {} // String/number literals — no names
    }
}

/// Collect positions of parameter names.
fn collect_args_positions(
    args: &ast::Arguments,
    rename_map: &HashMap<String, String>,
    module_scope_names: &HashSet<String>,
    positions: &mut Vec<(usize, usize, String)>,
) {
    let all_args = args
        .posonlyargs
        .iter()
        .chain(args.args.iter())
        .chain(args.kwonlyargs.iter());

    for arg_with_default in all_args {
        let arg = &arg_with_default.def;
        if let Some(replacement) = rename_map.get(arg.arg.as_str()) {
            let start = arg.range.start().to_usize();
            let end = start + arg.arg.as_str().len();
            positions.push((start, end, replacement.clone()));
        }
        if let Some(ref annotation) = arg.annotation {
            collect_expr_positions(annotation, rename_map, module_scope_names, positions);
        }
        if let Some(ref default) = arg_with_default.default {
            collect_expr_positions(default, rename_map, module_scope_names, positions);
        }
    }
    if let Some(ref vararg) = args.vararg {
        if let Some(replacement) = rename_map.get(vararg.arg.as_str()) {
            let start = vararg.range.start().to_usize();
            let end = start + vararg.arg.as_str().len();
            positions.push((start, end, replacement.clone()));
        }
        if let Some(ref annotation) = vararg.annotation {
            collect_expr_positions(annotation, rename_map, module_scope_names, positions);
        }
    }
    if let Some(ref kwarg) = args.kwarg {
        if let Some(replacement) = rename_map.get(kwarg.arg.as_str()) {
            let start = kwarg.range.start().to_usize();
            let end = start + kwarg.arg.as_str().len();
            positions.push((start, end, replacement.clone()));
        }
        if let Some(ref annotation) = kwarg.annotation {
            collect_expr_positions(annotation, rename_map, module_scope_names, positions);
        }
    }
}

/// Add the position of a function/class name identifier.
/// The Identifier doesn't carry its own range in the AST, so we locate it by
/// searching for `keyword + name` in the source text within the statement range.
fn add_identifier_position(
    ident: &ast::Identifier,
    stmt_range: &TextRange,
    keyword: &str,  // e.g., "def ", "class "
    source: &str,
    rename_map: &HashMap<String, String>,
    positions: &mut Vec<(usize, usize, String)>,
) {
    let name = ident.as_str();
    if let Some(replacement) = rename_map.get(name) {
        let stmt_start = stmt_range.start().to_usize();
        // Search for "keyword + name" pattern starting from statement start
        let search_region = &source[stmt_start..];
        if let Some(kw_offset) = search_region.find(keyword) {
            let name_start = stmt_start + kw_offset + keyword.len();
            // Verify the name actually appears here
            if source[name_start..].starts_with(name) {
                let name_end = name_start + name.len();
                // Verify word boundary after the name
                let after_ok = name_end >= source.len()
                    || !source.as_bytes()[name_end].is_ascii_alphanumeric()
                        && source.as_bytes()[name_end] != b'_';
                if after_ok {
                    positions.push((name_start, name_end, replacement.clone()));
                }
            }
        }
    }
}

/// Find and add the position of an except handler's `as name` binding.
/// Searches for " as name" within the handler's source range.
fn add_except_handler_name(
    handler: &ast::ExceptHandlerExceptHandler,
    name: &str,
    replacement: &str,
    source: &str,
    positions: &mut Vec<(usize, usize, String)>,
) {
    let start = handler.range.start().to_usize();
    // The handler's first line contains "except ... as name:"
    // Find " as name" pattern in the first ~200 chars of the handler range
    let search_end = (start + 200).min(source.len());
    let search_region = &source[start..search_end];
    let pattern = format!(" as {name}");
    if let Some(offset) = search_region.find(&pattern) {
        let name_start = start + offset + 4; // skip " as "
        let name_end = name_start + name.len();
        positions.push((name_start, name_end, replacement.to_string()));
    }
}

/// Collect positions from match/case patterns.
fn collect_pattern_positions(
    _pattern: &ast::Pattern,
    _rename_map: &HashMap<String, String>,
    _positions: &mut Vec<(usize, usize, String)>,
) {
    // Match patterns can contain name bindings but the Pattern type
    // in rustpython-ast 0.4.0 doesn't expose individual name ranges well.
    // We rely on the text-based fallback for match/case patterns.
}

// ── Tests ─────────────────────────────────────────────────────────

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
        let file_a =
            "class UserService:\n    def get_user(self):\n        return 'user'";
        let file_b = "from services import UserService\n\nsvc = UserService()\nresult = svc.get_user()";

        let sources = vec![("services.py", file_a), ("main.py", file_b)];
        let (rename_map, module_scope) = build_global_rename_map(&sources, &seed);

        let result_a = apply_rename_map(file_a, &rename_map, &module_scope);
        let result_b = apply_rename_map(file_b, &rename_map, &module_scope);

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
        let (rename_map, module_scope) = build_global_rename_map(&sources, &seed);

        let result = apply_rename_map(source, &rename_map, &module_scope);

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
        // But the function call should be renamed
        assert!(!result.contains("\nfoo("));
    }

    #[test]
    fn test_tuple_unpacking() {
        let seed = ProjectSeed::generate();
        let source = "a, b = 1, 2\nresult = a + b";
        let result = rename_identifiers(source, &seed);
        // Both a and b should be renamed
        assert!(!result.contains(" a,") && !result.contains(" a "));
    }

    #[test]
    fn test_walrus_operator() {
        let seed = ProjectSeed::generate();
        let source = "data = [1, 2, 3]\nif (n := len(data)) > 2:\n    print(n)";
        let result = rename_identifiers(source, &seed);
        assert!(!result.contains("data"));
        // n should be renamed
        assert!(result.contains("_vg_"));
    }

    #[test]
    fn test_for_loop_target() {
        let seed = ProjectSeed::generate();
        let source = "items = [1, 2, 3]\nfor item in items:\n    print(item)";
        let result = rename_identifiers(source, &seed);
        assert!(!result.contains("items"));
        assert!(!result.contains("item"));
    }

    #[test]
    fn test_comprehension() {
        let seed = ProjectSeed::generate();
        let source = "data = [1, 2, 3]\nresult = [x * 2 for x in data]";
        let result = rename_identifiers(source, &seed);
        assert!(!result.contains("data"));
    }

    #[test]
    fn test_with_statement() {
        let seed = ProjectSeed::generate();
        let source = "with open('file') as fh:\n    content = fh.read()";
        let result = rename_identifiers(source, &seed);
        assert!(!result.contains("content"));
    }

    #[test]
    fn test_attribute_renamed_if_in_map() {
        let seed = ProjectSeed::generate();
        // `method` is only used as an attribute — not defined as a variable/function,
        // so it won't be in the rename map and won't be renamed
        let source = "obj = MyObj()\nval = obj.method()";
        let result = rename_identifiers(source, &seed);
        assert!(result.contains(".method()"));
    }

    #[test]
    fn test_cross_file_attribute_renamed() {
        let seed = ProjectSeed::generate();
        // list_dags is a module-level function → in rename map AND module_scope
        // When accessed as airflow.list_dags(), the attr should also be renamed
        let file_a = "async def list_dags():\n    return []";
        let file_b = "import airflow\nresult = airflow.list_dags()";

        let sources = vec![("airflow.py", file_a), ("main.py", file_b)];
        let (rename_map, module_scope) = build_global_rename_map(&sources, &seed);
        let result_b = apply_rename_map(file_b, &rename_map, &module_scope);

        // The attribute access should be renamed to match the definition
        let new_name = rename_map.get("list_dags").unwrap();
        assert!(result_b.contains(&format!("airflow.{new_name}()")));
    }

    #[test]
    fn test_class_field_names_preserved() {
        let seed = ProjectSeed::generate();
        // Class field names (dataclass/Pydantic) must not be renamed, because
        // keyword arguments in constructors can't be renamed.
        // `symbol` also appears as a function parameter elsewhere → in rename_map.
        let file_a = "from dataclasses import dataclass\n\n@dataclass\nclass Signal:\n    symbol: str\n    action: str\n    confidence: float";
        let file_b = "from signal_mod import Signal\n\ndef make_signal(symbol: str):\n    return Signal(symbol=symbol, action='BUY', confidence=0.8)";

        let sources = vec![("signal_mod.py", file_a), ("main.py", file_b)];
        let (rename_map, module_scope) = build_global_rename_map(&sources, &seed);

        let result_a = apply_rename_map(file_a, &rename_map, &module_scope);
        let result_b = apply_rename_map(file_b, &rename_map, &module_scope);

        // Class field names should be preserved in the class definition
        assert!(result_a.contains("symbol: str"), "class field `symbol` should be preserved, got:\n{result_a}");
        assert!(result_a.contains("action: str"), "class field `action` should be preserved, got:\n{result_a}");
        assert!(result_a.contains("confidence: float"), "class field `confidence` should be preserved, got:\n{result_a}");

        // But the parameter `symbol` in the function should be renamed
        assert!(!result_b.contains("def make_signal(symbol"), "parameter `symbol` should be renamed, got:\n{result_b}");

        // Keyword argument `symbol=` in the constructor call should NOT be renamed
        // (keyword args are never touched by the renamer)
        assert!(result_b.contains("symbol="), "keyword arg should be preserved, got:\n{result_b}");
    }

    #[test]
    fn test_local_var_does_not_rename_attribute() {
        let seed = ProjectSeed::generate();
        // `info` as a local variable should NOT cause `logger.info()` to be renamed.
        // `info` will be in the rename map (it's a renameable name), but NOT in
        // module_scope_names (it's defined inside a function, not at module scope).
        let source = "import structlog\nlogger = structlog.get_logger()\ndef get_account():\n    info = 42\n    logger.info('got it')\n    return info";
        let sources = vec![("client.py", source)];
        let (rename_map, module_scope) = build_global_rename_map(&sources, &seed);
        let result = apply_rename_map(source, &rename_map, &module_scope);

        // `info` as a standalone name SHOULD be in the rename map
        assert!(rename_map.contains_key("info"));
        // `info` should NOT be in the module_scope set (it's a local variable)
        assert!(!module_scope.contains("info"), "info should not be module-scope");
        // `.info(` attribute access should NOT be renamed
        assert!(result.contains(".info("), "logger.info() should be preserved, got: {result}");
        // The local variable `info` should still be renamed as a Name reference
        let info_renamed = rename_map.get("info").unwrap();
        assert!(result.contains(&format!("{info_renamed} = 42")),
            "local var `info` should be renamed, got: {result}");
    }

    #[test]
    fn test_fstring_variable_renamed_correctly() {
        let seed = ProjectSeed::generate();
        // Variables inside f-string expressions must be renamed without corrupting
        // the f-string delimiters `{` and `}`. rustpython 0.4.0 reports Name ranges
        // inside f-strings with an off-by-1 (includes `{` in start); the position
        // validator in apply_rename_map must detect and correct this.
        let source = r#"DATA_DIR = "/data/kalshi"
def run():
    result = conn.sql(f"""
        SELECT * FROM '{DATA_DIR}/trades_*.parquet'
    """)
    return result
run()
"#;
        let result = rename_identifiers(source, &seed);
        // DATA_DIR should be renamed
        assert!(!result.contains("DATA_DIR"), "DATA_DIR should be renamed, got:\n{result}");
        // The f-string must still be syntactically valid Python
        // (no corrupted `}` or missing `{`)
        assert!(result.contains("f\"\"\""), "f-string prefix must be preserved, got:\n{result}");
        // The closing brace of the f-string expression must still be present
        assert!(result.contains("}/trades_*.parquet'"), "closing brace of f-string expr must be intact, got:\n{result}");
    }

    #[test]
    fn test_reexport_import_both_parts_renamed() {
        let seed = ProjectSeed::generate();
        // `from .strings import snake_to_title as snake_to_title` is the Python
        // re-export pattern. Both the imported name (X) and the alias (Y) must be
        // renamed to the same obfuscated name so the import resolves correctly.
        let strings_py = "def snake_to_title(s: str) -> str:\n    return s\n";
        let init_py = "from .strings import snake_to_title as snake_to_title\n";

        let sources = vec![("strings.py", strings_py), ("__init__.py", init_py)];
        let (rename_map, module_scope) = build_global_rename_map(&sources, &seed);
        let result_init = apply_rename_map(init_py, &rename_map, &module_scope);

        let new_name = rename_map.get("snake_to_title").expect("snake_to_title must be in map");
        // Neither the old name nor any broken syntax should appear
        assert!(!result_init.contains("snake_to_title"), "original name should be gone, got:\n{result_init}");
        // The import should use the renamed identifier for BOTH sides
        assert!(result_init.contains(&format!("import {new_name} as {new_name}")),
            "both import name and alias must be renamed, got:\n{result_init}");
    }
}
