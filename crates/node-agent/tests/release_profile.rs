//! The shipped node-agent is built with the workspace release profile (citrate-core pins the bytes
//! `cargo build --release --locked -p node-agent` makes, and gates their size in its
//! release/budgets.json). The P-TLS provider (aws-lc-rs, hybrid X25519MLKEM768) added about 2 MB
//! to an unoptimised, unstripped build and pushed the macOS binary over Core's 7.0 MB budget
//! (7,581,696 bytes at 5f08a58a). Whole-program LTO, one codegen unit and stripped symbols bring it
//! back under the 0.5.9 size; this test fails if any of the three leaves the profile.

const WORKSPACE_MANIFEST: &str = include_str!("../../../Cargo.toml");

/// The `key = value` lines of the root manifest's `[profile.release]` table (comments dropped).
fn release_profile() -> Vec<(String, String)> {
    let mut in_table = false;
    let mut out = Vec::new();
    for raw in WORKSPACE_MANIFEST.lines() {
        let line = raw.split('#').next().unwrap_or("").trim();
        if line.starts_with('[') {
            in_table = line == "[profile.release]";
            continue;
        }
        if !in_table || line.is_empty() {
            continue;
        }
        if let Some((k, v)) = line.split_once('=') {
            out.push((k.trim().to_string(), v.trim().to_string()));
        }
    }
    out
}

fn value(key: &str) -> Option<String> {
    release_profile()
        .into_iter()
        .find(|(k, _)| k == key)
        .map(|(_, v)| v)
}

#[test]
fn release_profile_uses_fat_lto() {
    assert_eq!(
        value("lto").as_deref(),
        Some("\"fat\""),
        "[profile.release] lto"
    );
}

#[test]
fn release_profile_uses_one_codegen_unit() {
    assert_eq!(
        value("codegen-units").as_deref(),
        Some("1"),
        "[profile.release] codegen-units"
    );
}

#[test]
fn release_profile_strips_symbols() {
    assert_eq!(
        value("strip").as_deref(),
        Some("\"symbols\""),
        "[profile.release] strip"
    );
}

#[test]
fn release_profile_keeps_unwinding_and_full_optimisation() {
    // Tokio isolates a panicking task by unwinding; panic = "abort" would take the daemon down.
    assert_eq!(
        value("panic"),
        None,
        "[profile.release] panic must stay the default (unwind)"
    );
    // Size comes from LTO and stripping, not from trading speed away (opt-level "s"/"z").
    assert_eq!(
        value("opt-level"),
        None,
        "[profile.release] opt-level must stay the default (3)"
    );
}
