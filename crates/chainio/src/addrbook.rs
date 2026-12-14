//! `addrbook`: the chain-40204 address book for the Citrate node agent.
//!
//! Reads the canonical contract-address table vendored at
//! `src/generated/addresses.json` (source of truth:
//! `citrate-chain/contracts/addresses/40204.json`). After a new genesis, run
//! `bash scripts/sync-addresses.sh` from the repo root to re-vendor the table;
//! no inline edit is needed.
//!
//! A network carries only the contracts its book lists. A typed helper for a
//! contract the vendored book does not list returns [`AbsentOnNetwork`]; it
//! never panics and never returns an address from another network. Callers
//! decide what to hold (see `node-agent`'s `SellerMarket`).

use std::collections::HashMap;
use std::sync::LazyLock;

/// Chain id this address book is valid for.
pub const CHAIN_ID: u64 = 40204;

/// Vendored copy of the canonical contract-address table.
const ADDRESS_TABLE_JSON: &str = include_str!("generated/addresses.json");

/// Subset of the canonical table the node agent reads. `aaStack` exists only in
/// books of the earlier shape; a `tok1b` book lists every contract in `contracts`.
#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase")]
struct CanonicalTable {
    contracts: HashMap<String, String>,
    #[serde(default)]
    aa_stack: HashMap<String, String>,
    genesis_hash: String,
    #[serde(default)]
    book_kind: Option<String>,
}

struct Book {
    by_name: HashMap<&'static str, &'static str>,
    genesis_hash: &'static str,
    book_kind: &'static str,
}

/// Flat name to address map combining `contracts` + `aaStack`. Owned strings
/// are leaked into 'static memory at parse time so the public API can return
/// `&'static str`; the leak is sound because this map lives for the program
/// lifetime anyway. A malformed vendored file is a build-input error: the unit
/// tests of this crate parse it, so it cannot ship.
static BOOK: LazyLock<Book> = LazyLock::new(|| {
    let table: CanonicalTable = serde_json::from_str(ADDRESS_TABLE_JSON)
        .expect("src/generated/addresses.json is malformed at build time");
    let mut by_name = HashMap::with_capacity(table.contracts.len() + table.aa_stack.len());
    for (name, addr) in table.contracts.into_iter().chain(table.aa_stack) {
        let name_static: &'static str = Box::leak(name.into_boxed_str());
        let addr_static: &'static str = Box::leak(addr.into_boxed_str());
        by_name.insert(name_static, addr_static);
    }
    Book {
        by_name,
        genesis_hash: Box::leak(table.genesis_hash.to_lowercase().into_boxed_str()),
        book_kind: Box::leak(
            table
                .book_kind
                .unwrap_or_else(|| "legacy".to_string())
                .into_boxed_str(),
        ),
    }
});

/// A contract the vendored book does not list: it is not on this network.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AbsentOnNetwork {
    /// Canonical (Solidity) contract name that was asked for.
    pub contract: &'static str,
}

impl std::fmt::Display for AbsentOnNetwork {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{} is not on this network (chain {CHAIN_ID}, block 0 {}, {} book)",
            self.contract,
            genesis_hash(),
            book_kind()
        )
    }
}

impl std::error::Error for AbsentOnNetwork {}

/// Block-0 hash of the network the vendored book describes (lowercase hex).
pub fn genesis_hash() -> &'static str {
    BOOK.genesis_hash
}

/// The vendored book's kind (`"tok1b"`, or `"legacy"` for a book without the field).
pub fn book_kind() -> &'static str {
    BOOK.book_kind
}

/// Look up a contract address by its canonical name (the Solidity contract
/// name, e.g. `"ModelRegistry"`). Returns `None` for a name the book does not list.
pub fn address_for(name: &str) -> Option<&'static str> {
    BOOK.by_name.get(name).copied()
}

/// Every `(name, address)` entry in the vendored canonical book
/// (`contracts` + `aaStack`), in unspecified order. SELL-S0 uses this to
/// `eth_getCode`-verify the whole book against the live chain before the
/// daemon transacts.
pub fn all_addresses() -> impl Iterator<Item = (&'static str, &'static str)> {
    BOOK.by_name.iter().map(|(name, addr)| (*name, *addr))
}

macro_rules! typed_helper {
    ($fn_name:ident, $canonical:literal, $doc:literal) => {
        #[doc = $doc]
        ///
        /// `Err(AbsentOnNetwork)` when the vendored book does not list the contract.
        pub fn $fn_name() -> Result<&'static str, AbsentOnNetwork> {
            address_for($canonical).ok_or(AbsentOnNetwork {
                contract: $canonical,
            })
        }
    };
}

typed_helper!(
    compute_marketplace,
    "ComputeMarketplace",
    "ComputeMarketplace: registerProvider / bid / assign / start / submit / complete."
);
typed_helper!(
    compute_pool,
    "ComputePool",
    "ComputePool: pool membership and shared-node accounting (S6)."
);
typed_helper!(
    compute_verifier,
    "ComputeVerifier",
    "ComputeVerifier: Commitment-tier proof verification."
);
typed_helper!(
    heartbeat_monitor,
    "HeartbeatMonitor",
    "HeartbeatMonitor: liveness heartbeat / suspension watch."
);
typed_helper!(
    compute_pricing_oracle,
    "ComputePricingOracle",
    "ComputePricingOracle: cost-plus bidding reference prices."
);
typed_helper!(
    contribution_accounting,
    "ContributionAccounting",
    "ContributionAccounting: claimable rewards / claimRewards."
);
typed_helper!(
    bulk_compute_gateway,
    "BulkComputeGateway",
    "BulkComputeGateway: bulk job intake gateway."
);
typed_helper!(
    model_registry,
    "ModelRegistry",
    "ModelRegistry: model CID lookup for provisioning."
);
typed_helper!(
    wrapped_salt,
    "WrappedSALT",
    "WrappedSALT: ERC-20 wrapper for the native SALT settlement token."
);
typed_helper!(
    inference_router,
    "InferenceRouter",
    "InferenceRouter: inference request routing."
);

#[cfg(test)]
mod tests {
    use super::*;

    type Helper = fn() -> Result<&'static str, AbsentOnNetwork>;
    const HELPERS: [(&str, Helper); 10] = [
        ("ComputeMarketplace", compute_marketplace),
        ("ComputePool", compute_pool),
        ("ComputeVerifier", compute_verifier),
        ("HeartbeatMonitor", heartbeat_monitor),
        ("ComputePricingOracle", compute_pricing_oracle),
        ("ContributionAccounting", contribution_accounting),
        ("BulkComputeGateway", bulk_compute_gateway),
        ("ModelRegistry", model_registry),
        ("WrappedSALT", wrapped_salt),
        ("InferenceRouter", inference_router),
    ];

    /// Every typed helper either resolves to a distinct 20-byte hex address from
    /// the vendored book, or says the contract is absent. None panics.
    #[test]
    fn typed_helpers_resolve_to_shape_correct_addresses() {
        assert_eq!(CHAIN_ID, 40204);
        let mut seen = std::collections::HashSet::new();
        for (name, helper) in HELPERS {
            match helper() {
                Ok(addr) => {
                    assert!(
                        addr.starts_with("0x") && addr.len() == 42,
                        "{name} is not a 20-byte hex: {addr}"
                    );
                    assert!(
                        seen.insert(addr.to_lowercase()),
                        "{name} address collides with another helper: {addr}"
                    );
                }
                Err(absent) => assert_eq!(absent.contract, name),
            }
        }
    }

    /// `address_for` resolves listed names and rejects unknown ones.
    #[test]
    fn address_for_lookup() {
        assert_eq!(address_for("ModelRegistry"), model_registry().ok());
        assert_eq!(address_for("NotAContract"), None);
        assert_eq!(address_for("InferenceRouter"), inference_router().ok());
        assert!(address_for("EntryPoint").is_some());
    }

    /// Defect D1 regression: the stale gui-native ComputeMarketplace address
    /// must NEVER appear anywhere in this address book.
    #[test]
    fn stale_gui_native_address_absent() {
        const STALE: &str = "0x8951ae72e5479cae28ef7bb3caa4207d5719e24b";
        assert!(
            BOOK.by_name.values().all(|addr| *addr != STALE),
            "stale gui-native address {STALE} leaked into the canonical book"
        );
        assert_eq!(address_for(STALE), None);
    }

    /// A helper agrees with the book: listed means `Ok` with the book's address,
    /// not listed means `Err(AbsentOnNetwork)` naming the contract. A missing
    /// name is a typed value at the call site, never a panic at boot.
    #[test]
    fn canonical_has_every_typed_helper_name() {
        for (name, helper) in HELPERS {
            match BOOK.by_name.get(name) {
                Some(addr) => assert_eq!(helper(), Ok(*addr), "{name}"),
                None => assert_eq!(helper(), Err(AbsentOnNetwork { contract: name }), "{name}"),
            }
        }
    }

    /// On the vendored (tok1b) book the seller-market contracts are absent and
    /// the two model contracts are present.
    #[test]
    fn tok1b_book_has_models_but_no_seller_market() {
        assert_eq!(book_kind(), "tok1b");
        assert!(model_registry().is_ok());
        assert!(inference_router().is_ok());
        for absent in [
            compute_marketplace(),
            compute_pool(),
            compute_verifier(),
            heartbeat_monitor(),
            compute_pricing_oracle(),
            contribution_accounting(),
            bulk_compute_gateway(),
            wrapped_salt(),
        ] {
            assert!(absent.is_err());
        }
    }

    /// The absence message names the contract and the network, so a log line or
    /// a supervision error is self-explanatory.
    #[test]
    fn absent_on_network_message_names_contract_and_network() {
        let msg = AbsentOnNetwork {
            contract: "ComputeMarketplace",
        }
        .to_string();
        assert!(
            msg.starts_with("ComputeMarketplace is not on this network"),
            "{msg}"
        );
        assert!(msg.contains(genesis_hash()), "{msg}");
        assert!(msg.contains("40204"), "{msg}");
    }

    #[test]
    fn genesis_hash_is_a_lowercase_32_byte_hex() {
        let g = genesis_hash();
        assert!(g.len() == 66 && g.starts_with("0x"), "{g}");
        assert!(
            g[2..]
                .bytes()
                .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c)),
            "{g}"
        );
    }
}
