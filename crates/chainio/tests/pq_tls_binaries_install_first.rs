//! Every node-agent binary that can open an outbound TLS connection installs the
//! post-quantum provider as the first statement of `main`, before any client exists. A new binary
//! that dials out joins this list.
use std::path::Path;

const MAINS: &[(&str, &str)] = &[("../node-agent/src/main.rs", "node-agent")];

/// The first code line inside `fn main`.
fn first_statement(src: &str) -> Option<String> {
    let start = src.find("fn main(")?;
    let body = &src[start..];
    let open = body.find('{')?;
    body[open + 1..]
        .lines()
        .map(str::trim)
        .find(|l| !l.is_empty() && !l.starts_with("//"))
        .map(str::to_string)
}

#[test]
fn every_dialing_binary_installs_the_provider_first() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    for (file, program) in MAINS {
        let src = std::fs::read_to_string(root.join(file)).expect(file);
        let first = first_statement(&src).unwrap_or_default();
        assert_eq!(
            first,
            format!("chainio::pq_tls::install_or_exit(\"{program}\");"),
            "{file}: the first statement of main must install the post-quantum TLS provider"
        );
    }
}
