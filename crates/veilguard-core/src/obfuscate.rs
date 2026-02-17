/// Core obfuscation transforms — language-agnostic operations on IR/bytecode.
/// Each transform is parameterized by the project seed for uniqueness.

use crate::seed::ProjectSeed;

/// Rename mapping: original name → obfuscated name.
/// The obfuscated name is derived deterministically from seed + original name.
pub fn generate_obfuscated_name(seed: &ProjectSeed, original: &str) -> String {
    let hash = seed.derive_key(&format!("rename:{original}"));
    // Produce a valid identifier: _vg_ prefix + 12 hex chars
    format!("_vg_{}", hex::encode(&hash[..6]))
}

/// Generate a batch of obfuscated names for a list of identifiers.
/// Returns a Vec of (original, obfuscated) pairs.
pub fn generate_rename_map(
    seed: &ProjectSeed,
    identifiers: &[String],
) -> Vec<(String, String)> {
    identifiers
        .iter()
        .map(|name| {
            let obf = generate_obfuscated_name(seed, name);
            (name.clone(), obf)
        })
        .collect()
}

/// Placeholder for control-flow flattening pass.
/// Takes a list of basic blocks and restructures them into a dispatcher pattern.
pub struct ControlFlowFlattener {
    pub seed: ProjectSeed,
}

impl ControlFlowFlattener {
    pub fn new(seed: ProjectSeed) -> Self {
        Self { seed }
    }

    /// Flatten a sequence of statements into a dispatcher + state machine.
    /// Returns the flattened representation as pseudocode strings (will be IR nodes later).
    pub fn flatten(&self, statements: &[String]) -> Vec<String> {
        if statements.len() < 2 {
            return statements.to_vec();
        }

        let dispatch_seed = self.seed.derive_u64("cff_dispatch");
        let mut result = Vec::new();

        // Generate shuffled state labels
        let mut states: Vec<usize> = (0..statements.len()).collect();
        // Fisher-Yates shuffle using seed-derived randomness
        let mut rng_val = dispatch_seed;
        for i in (1..states.len()).rev() {
            rng_val = rng_val.wrapping_mul(6364136223846793005).wrapping_add(1);
            let j = (rng_val as usize) % (i + 1);
            states.swap(i, j);
        }

        // Build the dispatcher
        result.push(format!("let mut _vg_state = {};", states[0]));
        result.push("loop { match _vg_state {".to_string());
        for (orig_idx, &state_label) in states.iter().enumerate() {
            let next_state = if orig_idx + 1 < states.len() {
                format!("{}", states[orig_idx + 1])
            } else {
                "break".to_string()
            };
            result.push(format!(
                "  {} => {{ {} _vg_state = {}; }}",
                state_label, statements[orig_idx], next_state
            ));
        }
        result.push("  _ => break,".to_string());
        result.push("}}".to_string());

        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_obfuscated_name_format() {
        let seed = ProjectSeed::generate();
        let name = generate_obfuscated_name(&seed, "my_function");
        assert!(name.starts_with("_vg_"));
        assert_eq!(name.len(), 16); // _vg_ (4) + 12 hex chars
    }

    #[test]
    fn test_obfuscated_name_deterministic() {
        let seed = ProjectSeed::generate();
        let n1 = generate_obfuscated_name(&seed, "foo");
        let n2 = generate_obfuscated_name(&seed, "foo");
        assert_eq!(n1, n2);
    }

    #[test]
    fn test_different_names_different_output() {
        let seed = ProjectSeed::generate();
        let n1 = generate_obfuscated_name(&seed, "foo");
        let n2 = generate_obfuscated_name(&seed, "bar");
        assert_ne!(n1, n2);
    }

    #[test]
    fn test_cff_produces_dispatcher() {
        let seed = ProjectSeed::generate();
        let flattener = ControlFlowFlattener::new(seed);
        let stmts = vec![
            "x = 1;".to_string(),
            "y = x + 2;".to_string(),
            "z = y * 3;".to_string(),
        ];
        let flat = flattener.flatten(&stmts);
        assert!(flat.len() > stmts.len()); // should have dispatcher overhead
        let joined = flat.join("\n");
        assert!(joined.contains("_vg_state"));
        assert!(joined.contains("match"));
    }
}
