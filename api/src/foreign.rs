// Copyright 2019 The Grin Developers
// Copyright 2024 The MWC Developers
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! Foreign API External Definition

use crate::handlers::blocks_api::{BlockHandler, HeaderHandler};
use crate::handlers::chain_api::{ChainHandler, KernelHandler, OutputHandler};
use crate::handlers::peers_api::PeersConnectedHandler;
use crate::handlers::pool_api::PoolHandler;
use crate::handlers::utils::w;
use crate::types::{
	ApiTip, BlockHeaderPrintable, BlockPrintable, LocatedTxKernel, OutputListing, OutputPrintable,
	Version,
};
use crate::{rest::*, BlockListing};
use mwc_chain::{Chain, NodeSyncStatus};
use mwc_core::core::hash::Hash;
use mwc_core::core::hash::Hashed;
use mwc_core::core::transaction::Transaction;
use mwc_crates::log::warn;
use mwc_crates::parking_lot::{Mutex, RecursiveRwLock};
use mwc_crates::secp::Secp256k1;
use mwc_crates::sysinfo::{CpuRefreshKind, MemoryRefreshKind, RefreshKind, System};
use mwc_p2p::types::PeerInfoDisplayLegacy;
use mwc_pool::{self, BlockChain, PoolAdapter};
use std::cmp::max;
use std::sync::{Arc, Weak};
use std::time::{Duration, Instant};

const PROCESS_STATUS_CACHE_MAX_AGE: Duration = Duration::from_secs(5);

/// A host-utilization snapshot shared by foreign API requests.
///
/// The three metrics are sampled together and reused for at most
/// `PROCESS_STATUS_CACHE_MAX_AGE`. They are monitoring data and are not used
/// for authorization, consensus, or resource-admission decisions.
#[derive(Clone, Copy)]
pub struct ProcessHostMetrics {
	pub host_cpu_usage: f64,
	pub host_ram_usage: f64,
	pub host_swap_usage: f64,
}

pub struct ProcessStatusCache {
	system: Option<System>,
	sampled_at: Instant,
	updated_at: Option<Instant>,
	metrics: ProcessHostMetrics,
}

impl ProcessStatusCache {
	pub fn new() -> Self {
		let system = Self::new_system();
		ProcessStatusCache {
			system,
			sampled_at: Instant::now(),
			updated_at: None,
			metrics: ProcessHostMetrics {
				host_cpu_usage: 0.0,
				host_ram_usage: 0.0,
				host_swap_usage: 0.0,
			},
		}
	}

	/// Returns the current snapshot, refreshing it once its bounded age expires.
	///
	/// Keeping the `System` sampler between calls is required for meaningful CPU
	/// deltas and avoids making every public status request sleep for sysinfo's
	/// minimum CPU update interval.
	pub fn get(&mut self) -> ProcessHostMetrics {
		if self.updated_at.map_or(true, |updated_at| {
			updated_at.elapsed() >= PROCESS_STATUS_CACHE_MAX_AGE
		}) {
			self.refresh();
		}
		self.metrics
	}

	fn new_system() -> Option<System> {
		System::new_with_specifics(
			RefreshKind::nothing()
				.with_cpu(CpuRefreshKind::nothing().with_usage())
				.with_memory(MemoryRefreshKind::everything()),
		)
		.map_err(|e| warn!("Unable to initialize host metrics: {}", e))
		.ok()
	}

	fn refresh(&mut self) {
		if self.system.is_none() {
			self.system = Self::new_system();
			self.sampled_at = Instant::now();
			self.updated_at = None;
		}
		let Some(system) = self.system.as_mut() else {
			// Keep status requests available and retry after the normal cache age.
			self.updated_at = Some(Instant::now());
			return;
		};
		system.refresh_memory();
		if self.updated_at.is_none() {
			std::thread::sleep(
				mwc_crates::sysinfo::MINIMUM_CPU_UPDATE_INTERVAL
					.saturating_sub(self.sampled_at.elapsed()),
			);
		}
		system.refresh_cpu_usage();
		self.sampled_at = Instant::now();

		let cpus = system.cpus();
		let cpu_usage_sum = cpus.iter().map(|cpu| cpu.usage()).sum::<f32>();
		let host_cpu_usage = (cpu_usage_sum / max(1, cpus.len()) as f32) as f64;
		let total_ram = system.total_memory();
		let total_swap = system.total_swap();

		self.metrics = ProcessHostMetrics {
			host_cpu_usage,
			host_ram_usage: system.used_memory() as f64 / max(1u64, total_ram) as f64,
			host_swap_usage: system.used_swap() as f64 / max(1u64, total_swap) as f64,
		};
		self.updated_at = Some(Instant::now());
	}
}

/// Main interface into all node API functions.
/// Node APIs are split into two separate blocks of functionality
/// called the ['Owner'](struct.Owner.html) and ['Foreign'](struct.Foreign.html) APIs
///
/// Methods in this API are intended to be 'single use'.
///

pub struct Foreign<B, P>
where
	B: BlockChain,
	P: PoolAdapter,
{
	pub peers: Weak<mwc_p2p::Peers>,
	pub chain: Weak<Chain>,
	pub tx_pool: Weak<RecursiveRwLock<mwc_pool::TransactionPool<B, P>>>,
	pub sync_state: Weak<NodeSyncStatus>,
	pub process_status_cache: Arc<Mutex<ProcessStatusCache>>,
	start_time: Instant,
}

impl<B, P> Foreign<B, P>
where
	B: BlockChain,
	P: PoolAdapter,
{
	/// Create a new API instance with the chain, transaction pool, peers and `sync_state`. All subsequent
	/// API calls will operate on this instance of node API.
	///
	/// # Arguments
	/// * `peers` - A non-owning reference of the peers.
	/// * `chain` - A non-owning reference of the chain.
	/// * `tx_pool` - A non-owning reference of the transaction pool.
	/// * `sync_state` - A non-owning reference of the `sync_state`.
	///
	/// # Returns
	/// * An instance of the Node holding references to the current chain, transaction pool, peers and sync_state.
	///

	pub fn new(
		peers: Weak<mwc_p2p::Peers>,
		chain: Weak<Chain>,
		tx_pool: Weak<RecursiveRwLock<mwc_pool::TransactionPool<B, P>>>,
		sync_state: Weak<NodeSyncStatus>,
		start_time: Instant,
		process_status_cache: Arc<Mutex<ProcessStatusCache>>,
	) -> Self {
		Foreign {
			peers,
			chain,
			tx_pool,
			sync_state,
			process_status_cache,
			start_time,
		}
	}

	/// Gets block header given either a height, a hash or an unspent output commitment. Only one parameters is needed.
	/// If multiple parameters are provided only the first one in the list is used.
	///
	/// # Arguments
	/// * `height` - block height.
	/// * `hash` - block hash.
	/// * `commit` - output commitment.
	///
	/// # Returns
	/// * Result Containing:
	/// * A [`BlockHeaderPrintable`](types/struct.BlockHeaderPrintable.html)
	/// * or [`Error`](struct.Error.html) if an error is encountered.
	///

	pub fn get_header(
		&self,
		height: Option<u64>,
		hash: Option<Hash>,
		commit: Option<String>,
	) -> Result<BlockHeaderPrintable, Error> {
		let header_handler = HeaderHandler {
			chain: self.chain.clone(),
		};
		let hash = header_handler.parse_inputs(height, hash, commit)?;
		header_handler.get_header_v2(&hash)
	}

	/// Gets block details given either a height, a hash or an unspent output commitment. Only one parameters is needed.
	/// If multiple parameters are provided only the first one in the list is used.
	///
	/// # Arguments
	/// * `height` - block height.
	/// * `hash` - block hash.
	/// * `commit` - output commitment.
	/// * `include_proof` - include range proofs for outputs. Default: false
	/// * `include_merkle_proof` - include current-output-PMMR Merkle proofs for
	///   unspent coinbase outputs. These proofs are not tied to the returned
	///   block's header, even when an older block is requested. Default: false.
	///
	/// # Returns
	/// * Result Containing:
	/// * A [`BlockPrintable`](types/struct.BlockPrintable.html)
	/// * or [`Error`](struct.Error.html) if an error is encountered.
	///

	pub fn get_block(
		&self,
		height: Option<u64>,
		hash: Option<Hash>,
		commit: Option<String>,
		include_proof: Option<bool>,
		include_merkle_proof: Option<bool>,
	) -> Result<BlockPrintable, Error> {
		let block_handler = BlockHandler {
			chain: self.chain.clone(),
		};
		let hash = block_handler.parse_inputs(height, hash, commit)?;
		block_handler.get_block(
			&hash,
			include_proof.unwrap_or(true),
			include_merkle_proof.unwrap_or(false),
		)
	}

	/// Returns a [`BlockListing`](types/struct.BlockListing.html) of available blocks
	/// between `min_height` and `max_height`
	/// The method will query the database for blocks starting at the block height `min_height`
	/// and continue until `max_height`, stopping at the first block that isn't available.
	///
	/// # Arguments
	/// * `start_height` - starting height to lookup.
	/// * `end_height` - ending height to to lookup.
	/// * 'max` - The max number of blocks to return.
	///   Must be greater than 0.
	///   Note this is overriden with BLOCK_TRANSFER_LIMIT if BLOCK_TRANSFER_LIMIT is exceeded
	///
	/// # Returns
	/// * Result Containing:
	/// * A [`BlockListing`](types/struct.BlockListing.html)
	/// * or [`Error`](struct.Error.html) if an error is encountered.
	///

	pub fn get_blocks(
		&self,
		start_height: u64,
		end_height: u64,
		max: u64,
		include_proof: Option<bool>,
	) -> Result<BlockListing, Error> {
		let block_handler = BlockHandler {
			chain: self.chain.clone(),
		};
		block_handler.get_blocks(start_height, end_height, max, include_proof)
	}

	/// Returns the node version and block header version (used by mwc-wallet).
	///
	/// # Returns
	/// * Result Containing:
	/// * A [`Version`](types/struct.Version.html)
	/// * or [`Error`](struct.Error.html) if an error is encountered.
	///

	pub fn get_version(&self) -> Result<Version, Error> {
		let head = w(&self.chain)?
			.head_header()
			.map_err(|e| Error::Internal(format!("can't get head: {}", e)))?;

		Ok(Version {
			node_version: env!("CARGO_PKG_VERSION").to_owned(),
			block_header_version: head.version.into(),
		})
	}

	/// Returns details about the state of the current fork tip.
	///
	/// # Returns
	/// * Result Containing:
	/// * A [`ApiTip`]
	/// * or [`Error`](struct.Error.html) if an error is encountered.
	///

	pub fn get_tip(&self) -> Result<ApiTip, Error> {
		let chain_handler = ChainHandler {
			chain: self.chain.clone(),
		};
		chain_handler.get_tip()
	}

	/// Returns a [`LocatedTxKernel`](types/struct.LocatedTxKernel.html) based on the kernel excess.
	/// The `min_height` and `max_height` parameters are both optional.
	/// If not supplied, `min_height` will be set to 0 and `max_height` will be set to the head of the chain.
	/// The method will start at the block height `max_height` and traverse the kernel MMR backwards,
	/// until either the kernel is found or `min_height` is reached.
	///
	/// # Arguments
	/// * `excess` - kernel excess to look for.
	/// * `min_height` - minimum height to stop the lookup.
	/// * `max_height` - maximum height to start the lookup.
	///
	/// # Returns
	/// * Result Containing:
	/// * A [`LocatedTxKernel`](types/struct.LocatedTxKernel.html)
	/// * or [`Error`](struct.Error.html) if an error is encountered.
	///

	pub fn get_kernel(
		&self,
		excess: String,
		min_height: Option<u64>,
		max_height: Option<u64>,
	) -> Result<LocatedTxKernel, Error> {
		let kernel_handler = KernelHandler {
			chain: self.chain.clone(),
		};
		kernel_handler.get_kernel_v2(excess, min_height, max_height)
	}

	/// Retrieves details about specifics outputs. Supports retrieval of multiple outputs in a single request.
	/// Support retrieval by both commitment string and block height.
	///
	/// # Arguments
	/// * `commits` - a vector of unspent output commitments.
	/// * `include_proof` - whether or not to include the range proof in the response.
	/// * `include_merkle_proof` - whether to include a current-output-PMMR Merkle
	///   proof for each unspent coinbase output. It is not an origin-header proof;
	///   use the proof's `mmr_size` to select the matching output root.
	///   Requests enabling this option accept at most 100 commitment entries.
	///   Duplicate commitments retain legacy response behavior and count separately
	///   toward that limit.
	///
	/// # Returns
	/// * Result Containing:
	/// * An [`OutputPrintable`](types/struct.OutputPrintable.html)
	/// * or [`Error`](struct.Error.html) if an error is encountered.
	///

	pub fn get_outputs(
		&self,
		commits: Vec<String>,
		include_proof: Option<bool>,
		include_merkle_proof: Option<bool>,
	) -> Result<Vec<OutputPrintable>, Error> {
		let output_handler = OutputHandler {
			chain: self.chain.clone(),
		};
		output_handler.get_outputs_v2(
			Some(commits),
			None,
			None,
			include_proof,
			include_merkle_proof,
		)
	}

	/// UTXO traversal. Retrieves last utxos since a `start_index` until a `max`.
	///
	/// # Arguments
	/// * `start_index` - start index in the MMR.
	/// * `end_index` - optional index so stop in the MMR.
	/// * `max` - max index in the MMR.
	/// * `include_proof` - whether or not to include the range proof in the response.
	///
	/// # Returns
	/// * Result Containing:
	/// * An [`OutputListing`](types/struct.OutputListing.html)
	/// * or [`Error`](struct.Error.html) if an error is encountered.
	///

	pub fn get_unspent_outputs(
		&self,
		start_index: u64,
		end_index: Option<u64>,
		max: u64,
		include_proof: Option<bool>,
	) -> Result<OutputListing, Error> {
		let output_handler = OutputHandler {
			chain: self.chain.clone(),
		};
		output_handler.get_unspent_outputs(start_index, end_index, max, include_proof)
	}

	/// Retrieves the PMMR indices based on the provided block height(s).
	///
	/// # Arguments
	/// * `start_block_height` - start index in the MMR.
	/// * `end_block_height` - optional index so stop in the MMR.
	///
	/// # Returns
	/// * Result Containing:
	/// * An [`OutputListing`](types/struct.OutputListing.html)
	/// * or [`Error`](struct.Error.html) if an error is encountered.
	///

	pub fn get_pmmr_indices(
		&self,
		start_block_height: u64,
		end_block_height: Option<u64>,
	) -> Result<OutputListing, Error> {
		let chain = w(&self.chain)?;
		let range = chain
			.block_height_range_to_pmmr_indices(start_block_height, end_block_height)
			.map_err(|e| {
				let msg = format!(
					"Block PMMR range for heights {}-{:?}, {}",
					start_block_height, end_block_height, e
				);
				Error::chain_read_error(e, msg)
			})?;
		let out = OutputListing {
			last_retrieved_index: range.0,
			highest_index: range.1,
			outputs: vec![],
		};
		Ok(out)
	}

	pub fn get_connected_peers(&self) -> Result<Vec<PeerInfoDisplayLegacy>, Error> {
		let peers_connected_handler = PeersConnectedHandler {
			peers: self.peers.clone(),
		};
		peers_connected_handler
			.get_connected_peers()
			.map_err(|e| Error::Internal(format!("Unable to request the connected peers, {}", e)))
	}

	/// Returns the number of transaction in the transaction pool.
	///
	/// # Returns
	/// * Result Containing:
	/// * `usize`
	/// * or [`Error`](struct.Error.html) if an error is encountered.
	///

	pub fn get_pool_size(&self) -> Result<usize, Error> {
		let pool_handler = PoolHandler {
			tx_pool: self.tx_pool.clone(),
		};
		pool_handler.get_pool_size()
	}

	/// Returns up to 1,000 unconfirmed transactions in the transaction pool.
	/// Will not return transactions in the stempool.
	///
	/// # Returns
	/// * Result Containing:
	/// * A vector of transactions.
	/// * or [`Error`](struct.Error.html) if an error is encountered.
	///

	pub fn get_unconfirmed_transactions(&self) -> Result<Vec<Transaction>, Error> {
		let pool_handler = PoolHandler {
			tx_pool: self.tx_pool.clone(),
		};
		pool_handler.get_unconfirmed_transactions()
	}

	/// Validate public transaction metadata without inserting or relaying it.
	/// Signatures and rangeproofs cannot be represented by this request.
	///
	/// Transactions are ordered parent before child. Each transaction has its own
	/// `is_complete` scope for balance and fee checks. Only complete successful
	/// parents supply outputs to children in the temporary validation view.
	/// `allow_future_height` permits an absolute timelock and reports its required
	/// height. The response uses one current body-chain snapshot and an earlier
	/// local public-pool view, excludes private stempool state,
	/// and does not reserve inputs or promise later admission. Callers must
	/// still verify signatures, proofs, and protocol-specific terms locally.
	/// `expected_tip`, when supplied, must remain on the active body chain;
	/// newer blocks are allowed and validation uses the returned `checked_tip`.
	/// Malformed metadata returns a request error. If the node cannot finish
	/// validation, it returns an error without a transaction verdict.
	///
	/// Public-pool checks are intentionally best-effort. This node may not know
	/// a parent transaction, and its pool may still await reconciliation after
	/// a block updates the chain. The pool can change during chain validation.
	/// A missing parent can cause rejection; a stale parent can let a child's
	/// checks pass even when that parent is already invalid at `checked_tip`.
	/// This advisory endpoint intentionally neither waits for reconciliation
	/// nor revalidates pool ancestors. Normal transaction admission performs
	/// its own validation.
	pub fn testmempoolaccept(
		&self,
		request: mwc_core::core::transaction_preflight::MempoolAcceptRequest,
	) -> Result<mwc_core::core::transaction_preflight::MempoolAcceptResponse, Error> {
		request.validate_size().map_err(Error::RequestError)?;
		let chain = self
			.chain
			.upgrade()
			.ok_or_else(|| Error::Internal("chain is not available".into()))?;
		let pool_arc = self
			.tx_pool
			.upgrade()
			.ok_or_else(|| Error::Internal("pool is not available".into()))?;
		let secp = Secp256k1::with_caps(mwc_crates::secp::ContextFlag::Commit)?;
		// Do not examine stempool.
		let pool = pool_arc.read();
		let pool_state = request
			.transactions
			.iter()
			.map(|tx| pool.txpool.preflight_state(tx))
			.collect::<Result<Vec<_>, _>>()
			.map_err(|e| Error::Internal(e.to_string()))?;
		drop(pool);
		chain
			.test_mempool_accept(&request, &pool_state, &secp)
			.map_err(preflight_error_to_api_error)
	}

	/// Push new transaction to our local transaction pool.
	///
	/// Transactions accepted into the local pool are handed to the network adapter
	/// for relay on a best-effort basis. Adapter relay failures are logged by the
	/// pool and do not make this method fail after local acceptance.
	///
	/// # Arguments
	/// * `tx` - the Mwc transaction to push.
	/// * `fluff` - boolean to bypass Dandelion relay.
	///
	/// # Returns
	/// * Result Containing:
	/// * `Ok(())` if the transaction was accepted into the local transaction pool
	/// * or [`Error`](struct.Error.html) if an error is encountered.
	///
	pub fn push_transaction(
		&self,
		tx: Transaction,
		fluff: Option<bool>,
		secp: &mut Secp256k1,
	) -> Result<(), Error> {
		let context_id = self
			.chain
			.upgrade()
			.ok_or_else(|| Error::Internal("chain is not available".into()))?
			.get_context_id();
		let tx_hash = tx.hash(context_id)?;
		let pool_handler = PoolHandler {
			tx_pool: self.tx_pool.clone(),
		};
		pool_handler
			.push_transaction(tx, tx_hash, fluff, secp)
			.map_err(|e| {
				warn!(
					"Unable to push transaction {} into the pool, {}",
					tx_hash, e
				);
				e
			})
	}

	pub fn get_running_time(&self) -> u64 {
		let now = Instant::now();
		now.duration_since(self.start_time).as_secs()
	}
}

fn preflight_error_to_api_error(error: mwc_chain::Error) -> Error {
	match error {
		mwc_chain::Error::InvalidPreflightRequest(reason) => Error::RequestError(reason),
		other => Error::Chain(other),
	}
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn preflight_only_attributes_invalid_metadata_to_the_caller() {
		use mwc_chain::Error as ChainError;

		let invalid = ChainError::InvalidPreflightRequest("missing offset".into());
		assert!(matches!(
			preflight_error_to_api_error(invalid),
			Error::RequestError(reason) if reason == "missing offset"
		));
		let syncing = ChainError::ChainInSyncing("PIBD import in progress".into());
		assert!(matches!(
			preflight_error_to_api_error(syncing),
			Error::Chain(ChainError::ChainInSyncing(_))
		));
		let read_error = ChainError::IOErr(std::io::Error::other("read unavailable"));
		assert!(matches!(
			preflight_error_to_api_error(read_error),
			Error::Chain(ChainError::IOErr(_))
		));
	}
}
