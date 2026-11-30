//! `ComputePricingOracle` price freshness, per track and by time (X21; oracle v2 ADR,
//! citrate-federation#745 section 5, consumer: the node agent's bidder).
//!
//! The bidder prices a bid from `saltPerPflopHour()`, which reads both tracks
//! (`computePriceUsdCents` and `saltPriceUsdCents`). v1's `isPriceStale()` counts blocks since the
//! SHARED `lastUpdateBlock`, so an update of one track makes the other look fresh, and a block
//! count is not a time. This module replaces it for the bidder:
//!
//! - `lastComputeUpdateBlock()` and `lastSaltUpdateBlock()` are read on the oracle;
//! - a track at block 0 was never set by a committee round (the constructor value is not a posted
//!   price) and is refused;
//! - each track's block timestamp must be at most `bound` seconds old on the agent's clock (a
//!   stalled chain ages too), and not more than `bound` ahead of it;
//! - a view, a block or a timestamp that cannot be read is refused;
//! - a bound of 0 refuses every price.
//!
//! The default bound is [`DEFAULT_ORACLE_STALENESS_SECONDS`] (900 s, owner value 2026-11-30),
//! the same as citrate-inference-gateway#51 and citrate-sdk-marketplace#23. At the TOK1B reroll the
//! reads move to oracle v2's reverting views; this is the v1 bridge until then.
//!
//! Data sources (Rule 7): `eth_call` of the two update-block views on the pinned oracle, and
//! `eth_getBlockByNumber(block).timestamp` for each, over the agent's RPC.

/// The owner's staleness bound, seconds (2026-11-30).
pub const DEFAULT_ORACLE_STALENESS_SECONDS: u64 = 900;

/// The bound from `CITRATE_ORACLE_STALENESS_SECONDS`: absent = the default; 0 or anything that
/// is not a positive whole number of seconds is refused.
pub fn staleness_bound_from_env(raw: Option<&str>) -> Result<u64, String> {
    let Some(raw) = raw else {
        return Ok(DEFAULT_ORACLE_STALENESS_SECONDS);
    };
    match raw.trim().parse::<u64>() {
        Ok(0) => {
            Err("CITRATE_ORACLE_STALENESS_SECONDS is 0; a 0 bound would refuse every price".into())
        }
        Ok(n) => Ok(n),
        Err(_) => Err(format!(
            "CITRATE_ORACLE_STALENESS_SECONDS must be a whole number of seconds, got {raw:?}"
        )),
    }
}

/// One track's verdict: `update_block` must be set, and its timestamp `block_ts` within `bound`
/// seconds of `now` (either side). `track` names it in the reason ("compute price").
pub fn track_verdict(
    track: &str,
    update_block: u128,
    block_ts: u64,
    now: u64,
    bound: u64,
) -> Result<(), String> {
    if bound == 0 {
        return Err("the oracle staleness bound is 0, so no price is used".into());
    }
    if update_block == 0 {
        return Err(format!("the oracle's {track} was never set"));
    }
    if block_ts > now.saturating_add(bound) {
        return Err(format!(
            "the oracle's {track} update is dated {} s in the future",
            block_ts - now
        ));
    }
    let age = now.saturating_sub(block_ts);
    if age > bound {
        return Err(format!(
            "the oracle's {track} is {age} s old (bound {bound} s)"
        ));
    }
    Ok(())
}

pub mod live {
    use super::track_verdict;
    use crate::abi::{self, Address, Decoder};
    use crate::rpc::RpcClient;
    use crate::selectors;

    async fn update_block(
        client: &RpcClient,
        oracle: Address,
        sel: [u8; 4],
        track: &str,
    ) -> Result<u128, String> {
        let data = client
            .eth_call(oracle, &abi::encode_call(sel, &[]))
            .await
            .map_err(|e| format!("the oracle's {track} update block could not be read ({e})"))?;
        Decoder::new(&data)
            .u128()
            .map_err(|e| format!("the oracle's {track} update block could not be read ({e})"))
    }

    async fn track(
        client: &RpcClient,
        oracle: Address,
        sel: [u8; 4],
        track: &str,
        now: u64,
        bound: u64,
    ) -> Result<(), String> {
        if bound == 0 {
            return Err("the oracle staleness bound is 0, so no price is used".into());
        }
        let block = update_block(client, oracle, sel, track).await?;
        if block == 0 {
            return track_verdict(track, 0, 0, now, bound);
        }
        let ts = client.eth_block_timestamp(block).await.map_err(|e| {
            format!("the time of the oracle's {track} update could not be read ({e})")
        })?;
        track_verdict(track, block, ts, now, bound)
    }

    /// `Ok(())` only when both tracks are set and fresh at `now` (Unix seconds). Any failure is the
    /// reason, and the caller must not price a bid.
    pub async fn price_freshness(
        client: &RpcClient,
        oracle: Address,
        now: u64,
        bound: u64,
    ) -> Result<(), String> {
        track(
            client,
            oracle,
            selectors::last_compute_update_block(),
            "compute price",
            now,
            bound,
        )
        .await?;
        track(
            client,
            oracle,
            selectors::last_salt_update_block(),
            "SALT price",
            now,
            bound,
        )
        .await
    }
}
