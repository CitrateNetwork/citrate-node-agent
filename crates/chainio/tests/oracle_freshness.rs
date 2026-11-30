//! X21 (0.6.0 x TOK1B crosswalk), oracle v2 ADR (citrate-federation#745) section 5: the node
//! agent's bidder never prices a bid off a stale or unset `ComputePricingOracle` price.
//!
//! The bidder prices from `saltPerPflopHour()`, which reads BOTH tracks (compute and SALT). The
//! old check was v1's block-counted `isPriceStale()` over the SHARED `lastUpdateBlock`, where an
//! update of one track makes the other look fresh. The check here is per track and by time:
//! `lastComputeUpdateBlock()` and `lastSaltUpdateBlock()` each must be set (not 0) and their block
//! timestamps at most `bound` seconds old on the agent's clock (default 900 s, owner value
//! 2026-11-30), and not more than `bound` in the future. Anything unreadable is stale.
//!
//! These tests drive the real `RpcClient` against an in-process JSON-RPC server (loopback http
//! is allowed by the FUA-NODE-AGENT-06 outbound gate).

use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::{Arc, Mutex};

use chainio::abi::Address;
use chainio::oracle_freshness::{
    live::price_freshness, staleness_bound_from_env, track_verdict,
    DEFAULT_ORACLE_STALENESS_SECONDS,
};
use chainio::rpc::RpcClient;
use serde_json::{json, Value};

const NOW: u64 = 1_796_000_000;

/// What the fake chain answers.
#[derive(Clone)]
struct Chain {
    /// `lastComputeUpdateBlock()`, or None to answer with an RPC error.
    compute_block: Option<u64>,
    salt_block: Option<u64>,
    /// block number -> timestamp; a block missing here has no `timestamp` field.
    timestamps: Vec<(u64, u64)>,
}

fn selector(sig: &str) -> String {
    use tiny_keccak::{Hasher, Keccak};
    let mut k = Keccak::v256();
    k.update(sig.as_bytes());
    let mut out = [0u8; 32];
    k.finalize(&mut out);
    format!("0x{}", hex4(&out[..4]))
}

fn hex4(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn word(n: u64) -> String {
    format!("0x{n:064x}")
}

fn answer(chain: &Chain, req: &Value) -> Value {
    let id = req["id"].clone();
    let method = req["method"].as_str().unwrap_or("");
    let err =
        |m: &str| json!({"jsonrpc": "2.0", "id": id, "error": {"code": -32000, "message": m}});
    let ok = |r: Value| json!({"jsonrpc": "2.0", "id": id, "result": r});
    match method {
        "eth_call" => {
            let data = req["params"][0]["data"]
                .as_str()
                .unwrap_or("")
                .to_ascii_lowercase();
            let pick = if data.starts_with(&selector("lastComputeUpdateBlock()")) {
                chain.compute_block
            } else if data.starts_with(&selector("lastSaltUpdateBlock()")) {
                chain.salt_block
            } else {
                return err("unexpected call");
            };
            match pick {
                Some(b) => ok(json!(word(b))),
                None => err("execution reverted"),
            }
        }
        "eth_getBlockByNumber" => {
            let n = u64::from_str_radix(
                req["params"][0]
                    .as_str()
                    .unwrap_or("0x0")
                    .trim_start_matches("0x"),
                16,
            )
            .unwrap_or(0);
            match chain.timestamps.iter().find(|(b, _)| *b == n) {
                Some((_, ts)) => {
                    ok(json!({"number": format!("0x{n:x}"), "timestamp": format!("0x{ts:x}")}))
                }
                None => ok(json!({"number": format!("0x{n:x}")})),
            }
        }
        _ => err("unexpected method"),
    }
}

/// A minimal HTTP/1.1 JSON-RPC server on loopback. Returns its URL and the methods it was asked.
fn serve(chain: Chain) -> (String, Arc<Mutex<Vec<String>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
    let url = format!("http://{}", listener.local_addr().expect("addr"));
    let asked = Arc::new(Mutex::new(Vec::new()));
    let log = asked.clone();
    std::thread::spawn(move || {
        for conn in listener.incoming() {
            let Ok(mut s) = conn else { break };
            let mut buf = Vec::new();
            let mut chunk = [0u8; 4096];
            // Read headers, then Content-Length bytes of body.
            let body = loop {
                let n = s.read(&mut chunk).unwrap_or(0);
                if n == 0 {
                    break None;
                }
                buf.extend_from_slice(&chunk[..n]);
                let text = String::from_utf8_lossy(&buf).to_string();
                if let Some(h) = text.find("\r\n\r\n") {
                    let len = text[..h]
                        .lines()
                        .find_map(|l| {
                            l.to_ascii_lowercase()
                                .strip_prefix("content-length:")
                                .map(|v| v.trim().parse::<usize>().unwrap_or(0))
                        })
                        .unwrap_or(0);
                    if buf.len() >= h + 4 + len {
                        break Some(buf[h + 4..h + 4 + len].to_vec());
                    }
                }
            };
            let Some(body) = body else { continue };
            let req: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
            log.lock()
                .unwrap()
                .push(req["method"].as_str().unwrap_or("").to_string());
            let out = serde_json::to_vec(&answer(&chain, &req)).unwrap();
            let head = format!("HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n", out.len());
            let _ = s.write_all(head.as_bytes());
            let _ = s.write_all(&out);
        }
    });
    (url, asked)
}

fn oracle() -> Address {
    chainio::abi::address_from_hex("0x00000000000000000000000000000000000000aa").unwrap()
}

async fn freshness(chain: Chain, bound: u64) -> Result<(), String> {
    let (url, _) = serve(chain);
    let client = RpcClient::new(url).expect("loopback http is allowed");
    price_freshness(&client, oracle(), NOW, bound).await
}

fn fresh_chain() -> Chain {
    Chain {
        compute_block: Some(100),
        salt_block: Some(120),
        timestamps: vec![(100, NOW - 600), (120, NOW - 30)],
    }
}

#[tokio::test]
async fn both_tracks_fresh_is_fresh() {
    assert_eq!(freshness(fresh_chain(), 900).await, Ok(()));
}

#[tokio::test]
async fn a_stale_compute_track_is_stale_even_when_salt_is_fresh() {
    let mut c = fresh_chain();
    c.timestamps = vec![(100, NOW - 901), (120, NOW - 1)];
    let e = freshness(c, 900).await.unwrap_err();
    assert!(
        e.contains("compute price") && e.contains("901 s old"),
        "{e}"
    );
}

#[tokio::test]
async fn a_stale_salt_track_is_stale_even_when_compute_is_fresh() {
    let mut c = fresh_chain();
    c.timestamps = vec![(100, NOW - 1), (120, NOW - 5_000)];
    let e = freshness(c, 900).await.unwrap_err();
    assert!(e.contains("SALT price") && e.contains("5000 s old"), "{e}");
}

#[tokio::test]
async fn a_track_never_set_is_refused() {
    let mut c = fresh_chain();
    c.salt_block = Some(0);
    let e = freshness(c, 900).await.unwrap_err();
    assert!(e.contains("SALT price was never set"), "{e}");
}

#[tokio::test]
async fn an_unreadable_update_block_or_timestamp_is_refused() {
    let mut c = fresh_chain();
    c.compute_block = None;
    let e = freshness(c, 900).await.unwrap_err();
    assert!(e.contains("could not be read"), "{e}");
    let mut c = fresh_chain();
    c.timestamps = vec![(120, NOW - 1)];
    let e = freshness(c, 900).await.unwrap_err();
    assert!(e.contains("could not be read"), "{e}");
}

#[tokio::test]
async fn a_zero_bound_refuses_every_price() {
    let e = freshness(fresh_chain(), 0).await.unwrap_err();
    assert!(e.contains("staleness bound is 0"), "{e}");
}

#[test]
fn the_bound_is_900_by_default_and_0_or_garbage_is_refused() {
    assert_eq!(DEFAULT_ORACLE_STALENESS_SECONDS, 900);
    assert_eq!(staleness_bound_from_env(None), Ok(900));
    assert_eq!(staleness_bound_from_env(Some("1200")), Ok(1200));
    assert!(staleness_bound_from_env(Some("0")).is_err());
    assert!(staleness_bound_from_env(Some("-5")).is_err());
    assert!(staleness_bound_from_env(Some("15m")).is_err());
}

#[test]
fn the_age_at_the_bound_is_fresh_and_one_past_is_stale() {
    assert_eq!(
        track_verdict("compute price", 5, NOW - 900, NOW, 900),
        Ok(())
    );
    assert!(track_verdict("compute price", 5, NOW - 901, NOW, 900).is_err());
    // Ahead of this computer's clock by more than the bound: refused too.
    assert_eq!(
        track_verdict("compute price", 5, NOW + 900, NOW, 900),
        Ok(())
    );
    assert!(track_verdict("compute price", 5, NOW + 901, NOW, 900)
        .unwrap_err()
        .contains("in the future"));
}
