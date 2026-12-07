//! Characterization: what every node-agent client did before the provider was installed.
//! With no process default, reqwest 0.12 (`rustls-tls`) falls back to `ring`, which has no
//! post-quantum group: a server that offers only X25519MLKEM768 is unreachable, and a classical
//! server is reached over X25519. This test binary never calls `install`.
mod pq_tls_common;

use pq_tls_common::*;
use rustls::NamedGroup;

#[test]
fn without_install_reqwest_cannot_reach_a_hybrid_only_server() {
    let (port, cert, seen) = serve_once(vec![hybrid()], TLS13_ONLY);
    let got = reqwest_get(port, &cert);
    assert!(
        got.is_err(),
        "ring fallback reached a hybrid-only server: {got:?}"
    );
    let s = seen.recv().expect("server saw the connection");
    assert!(
        !s.completed,
        "handshake completed without a post-quantum group: {s:?}"
    );
}

#[test]
fn without_install_reqwest_negotiates_classical_x25519() {
    let (port, cert, seen) = serve_once(vec![hybrid(), x25519()], TLS13_ONLY);
    assert_eq!(reqwest_get(port, &cert).as_deref(), Ok("ok"));
    let s = seen.recv().expect("server saw the connection");
    assert_eq!(s.group, Some(NamedGroup::X25519), "{s:?}");
}
