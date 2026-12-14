//! Which compute seller-market contracts this network has.
//!
//! The agent sells compute through six contracts. A network carries only the contracts its
//! address book lists (`chainio::addrbook`). When any of the six is not listed, the agent has
//! nothing to register with, bid on, heartbeat to or claim from, so it HOLDS with a named reason:
//! no market read, no bid, no heartbeat, no queued signature request. It never substitutes an
//! address from another network and never panics.
//!
//! Data source: the vendored canonical book only (`chainio::address_for`).

use chainio::abi::{self, Address};

/// The six contracts of the seller market, resolved from the vendored book.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SellerMarket {
    pub marketplace: Address,
    pub oracle: Address,
    pub heartbeat_monitor: Address,
    pub accounting: Address,
    pub model_registry: Address,
    pub verifier: Address,
}

/// Canonical names the seller market needs, in the order they are reported.
pub const REQUIRED: [&str; 6] = [
    "ComputeMarketplace",
    "ComputePricingOracle",
    "HeartbeatMonitor",
    "ContributionAccounting",
    "ModelRegistry",
    "ComputeVerifier",
];

/// Why the agent holds instead of running the seller loop.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MarketUnavailable {
    /// One or more required contracts are not in this network's book.
    NotOnNetwork { missing: Vec<&'static str> },
    /// The book lists the contract with something that is not a 20-byte address.
    MalformedAddress { contract: &'static str },
}

impl std::fmt::Display for MarketUnavailable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            MarketUnavailable::NotOnNetwork { missing } => write!(
                f,
                "the compute seller market is not on this network (chain {}, block 0 {}, {} book): \
                 no {}; the agent holds (no bids, no heartbeats, no claims)",
                chainio::CHAIN_ID,
                chainio::genesis_hash(),
                chainio::book_kind(),
                missing.join(", ")
            ),
            MarketUnavailable::MalformedAddress { contract } => write!(
                f,
                "the address book entry for {contract} is not a 20-byte address; the agent holds"
            ),
        }
    }
}

impl std::error::Error for MarketUnavailable {}

/// Resolve the seller market from a name lookup. Reports EVERY missing contract, not the first.
pub fn resolve_from(
    lookup: impl Fn(&'static str) -> Option<&'static str>,
) -> Result<SellerMarket, MarketUnavailable> {
    let missing: Vec<&'static str> = REQUIRED
        .iter()
        .copied()
        .filter(|name| lookup(name).is_none())
        .collect();
    if !missing.is_empty() {
        return Err(MarketUnavailable::NotOnNetwork { missing });
    }
    let get = |contract: &'static str| -> Result<Address, MarketUnavailable> {
        let hex = lookup(contract).ok_or(MarketUnavailable::NotOnNetwork {
            missing: vec![contract],
        })?;
        abi::address_from_hex(hex).map_err(|_| MarketUnavailable::MalformedAddress { contract })
    };
    Ok(SellerMarket {
        marketplace: get("ComputeMarketplace")?,
        oracle: get("ComputePricingOracle")?,
        heartbeat_monitor: get("HeartbeatMonitor")?,
        accounting: get("ContributionAccounting")?,
        model_registry: get("ModelRegistry")?,
        verifier: get("ComputeVerifier")?,
    })
}

/// Resolve the seller market from the vendored book.
pub fn resolve() -> Result<SellerMarket, MarketUnavailable> {
    resolve_from(chainio::address_for)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn full(name: &'static str) -> Option<&'static str> {
        Some(match name {
            "ComputeMarketplace" => "0x0101010101010101010101010101010101010101",
            "ComputePricingOracle" => "0x0202020202020202020202020202020202020202",
            "HeartbeatMonitor" => "0x0303030303030303030303030303030303030303",
            "ContributionAccounting" => "0x0404040404040404040404040404040404040404",
            "ModelRegistry" => "0x0505050505050505050505050505050505050505",
            "ComputeVerifier" => "0x0606060606060606060606060606060606060606",
            _ => return None,
        })
    }

    #[test]
    fn a_book_with_all_six_resolves_each_to_its_own_address() {
        let m = resolve_from(full).expect("all six listed");
        assert_eq!(m.marketplace, [1u8; 20]);
        assert_eq!(m.oracle, [2u8; 20]);
        assert_eq!(m.heartbeat_monitor, [3u8; 20]);
        assert_eq!(m.accounting, [4u8; 20]);
        assert_eq!(m.model_registry, [5u8; 20]);
        assert_eq!(m.verifier, [6u8; 20]);
    }

    #[test]
    fn every_missing_contract_is_named_not_only_the_first() {
        let err = resolve_from(|n| match n {
            "ModelRegistry" | "ComputeVerifier" => full(n),
            _ => None,
        })
        .unwrap_err();
        assert_eq!(
            err,
            MarketUnavailable::NotOnNetwork {
                missing: vec![
                    "ComputeMarketplace",
                    "ComputePricingOracle",
                    "HeartbeatMonitor",
                    "ContributionAccounting"
                ]
            }
        );
    }

    #[test]
    fn a_malformed_book_entry_is_a_named_hold_not_a_panic() {
        let err = resolve_from(|n| {
            if n == "HeartbeatMonitor" {
                Some("0x1234")
            } else {
                full(n)
            }
        })
        .unwrap_err();
        assert_eq!(
            err,
            MarketUnavailable::MalformedAddress {
                contract: "HeartbeatMonitor"
            }
        );
    }

    /// The vendored (live network) book has no seller market: the agent holds, and the reason
    /// names the network and what is missing.
    #[test]
    fn the_vendored_book_has_no_seller_market() {
        let err = resolve().unwrap_err();
        let MarketUnavailable::NotOnNetwork { missing } = &err else {
            panic!("expected NotOnNetwork, got {err:?}");
        };
        assert_eq!(
            missing,
            &vec![
                "ComputeMarketplace",
                "ComputePricingOracle",
                "HeartbeatMonitor",
                "ContributionAccounting",
                "ComputeVerifier"
            ]
        );
        let msg = err.to_string();
        assert!(
            msg.starts_with("the compute seller market is not on this network"),
            "{msg}"
        );
        assert!(msg.contains(chainio::genesis_hash()), "{msg}");
        assert!(msg.contains("ComputeMarketplace"), "{msg}");
        assert!(msg.contains("the agent holds"), "{msg}");
    }

    /// The hold reason is what the supervision API reports, so it must survive a round trip
    /// through the shared state untouched.
    #[tokio::test]
    async fn the_hold_reason_is_what_supervision_reports() {
        let state: supervision::SharedState =
            std::sync::Arc::new(tokio::sync::RwLock::new(supervision::AgentState::new()));
        let why = resolve().unwrap_err().to_string();
        crate::hold_seller_loop(&state, &why).await;
        let health = state.read().await.health();
        assert_eq!(health.last_error.as_deref(), Some(why.as_str()));
        assert!(
            state.read().await.signature_requests().is_empty(),
            "a held agent queues nothing"
        );
    }
}
