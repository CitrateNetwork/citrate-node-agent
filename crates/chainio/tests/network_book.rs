//! The vendored address book is the live network's book.
//!
//! Data source: `crates/chainio/src/generated/addresses.json`, written by
//! `scripts/sync-addresses.sh` from citrate-chain `contracts/addresses/40204.json`. The only
//! literal here is the live network's public block-0 hash, which is the thing under test.

const BOOK: &str = include_str!("../src/generated/addresses.json");
const LIVE_GENESIS: &str = "0xe369690404ecbcaeeeca7e9706ee0398e25c8d35e49c9752ff3fa94fdcdff82e";

fn book() -> serde_json::Value {
    serde_json::from_str(BOOK).expect("vendored book parses")
}

#[test]
fn vendored_book_names_the_live_network() {
    let b = book();
    assert_eq!(b["chainId"], 40204);
    assert_eq!(
        b["genesisHash"], LIVE_GENESIS,
        "vendored book is for another block 0"
    );
    assert_eq!(b["bookKind"], "tok1b");
}

#[test]
fn contracts_the_live_network_has_resolve_from_the_book() {
    let b = book();
    for name in ["ModelRegistry", "InferenceRouter", "EntryPoint"] {
        let want = b["contracts"][name]
            .as_str()
            .unwrap_or_else(|| panic!("{name} not in the book"));
        assert_eq!(chainio::address_for(name), Some(want), "{name}");
    }
}

#[test]
fn seller_market_contracts_are_absent_never_an_old_address() {
    for name in [
        "ComputeMarketplace",
        "ComputePool",
        "ComputeVerifier",
        "HeartbeatMonitor",
        "ComputePricingOracle",
        "ContributionAccounting",
        "BulkComputeGateway",
        "WrappedSALT",
    ] {
        assert_eq!(
            chainio::address_for(name),
            None,
            "{name} must be absent from the book"
        );
    }
}

#[test]
fn every_book_address_is_twenty_bytes() {
    let mut n = 0usize;
    for (name, addr) in chainio::all_addresses() {
        assert!(
            addr.len() == 42
                && addr.starts_with("0x")
                && addr[2..].bytes().all(|c| c.is_ascii_hexdigit()),
            "{name}: {addr}"
        );
        n += 1;
    }
    assert!(n >= 30, "book looks truncated: {n} entries");
}
