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

//! Facade and handler for the rest of the blockchain implementation
//! and mostly the chain pipeline.

use crate::error::Error;
use crate::pibd_params::PibdParams;
use crate::pipe;
use crate::store;
use crate::txhashset;
use crate::txhashset::{Desegmenter, HeaderPMMR, Segmenter, TxHashSet, TxHashSetTrees};
use crate::types::{
	BlockStatus, ChainAdapter, ChainHeadReset, CommitPos, HashHeight, NodeSyncStatus, Options,
	PibdResetMode, SpentCommitmentRecord, SpentOutput, Tip, HEADERS_PER_BATCH,
};
use crate::ChainStateStore;
use crate::{
	store::Batch,
	txhashset::{ExtensionPair, HeaderExtension},
};
use mwc_core::consensus;
use mwc_core::core::hash::{Hash, Hashed};
use mwc_core::core::merkle_proof::MerkleProof;
use mwc_core::core::pmmr::{ReadablePMMR, VecBackend, PMMR};
use mwc_core::core::{
	Block, BlockHeader, BlockSums, Committed, Inputs, KernelFeatures, Output, OutputIdentifier,
	Transaction, TransactionBody, TxKernel,
};
use mwc_core::difficulty_cache::DifficultyCache;
use mwc_core::global::PibdArchive;
use mwc_core::pow;
use mwc_core::ser;
use mwc_core::ser::ProtocolVersion;
use mwc_core::{genesis, global};
use mwc_crates::log::{debug, error, info, warn};
use mwc_crates::parking_lot::RecursiveRwLock;
use mwc_crates::secp::pedersen::{Commitment, RangeProof};
use mwc_crates::secp::{ContextFlag, Secp256k1};
use mwc_util::{StopState, ToHex};
use std::cmp::min;
use std::collections::{HashMap, HashSet};

use std::fs;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Instant;

const SPENT_COMMITMENT_INDEX_CLEAR_CHUNK_SIZE: usize = 10_000;
const SPENT_COMMITMENT_INDEX_REBUILD_CHUNK_SIZE: usize = 1_000;
const HISTORICAL_BLOCK_DELETE_CHUNK: usize = 100;

/// Compare the portions of two block bodies committed by the header MMR roots.
///
/// Inputs are intentionally excluded because a block header does not commit
/// their individual identities. Outputs include their rangeproofs in the full
/// encoding, and kernels include their excess signatures.
pub(crate) fn bodies_equal_header_committed(
	context_id: u32,
	lhs: &TransactionBody,
	rhs: &TransactionBody,
) -> Result<bool, Error> {
	let version = ProtocolVersion::local();
	Ok(
		ser::serialize_network_vec(context_id, &lhs.outputs, version, true)?
			== ser::serialize_network_vec(context_id, &rhs.outputs, version, true)?
			&& ser::serialize_network_vec(context_id, &lhs.kernels, version, true)?
				== ser::serialize_network_vec(context_id, &rhs.kernels, version, true)?,
	)
}

/// Compare a candidate block from a legacy peer with a trusted stored block.
///
/// Protocol v0-v2 carries `(features, commitment)` for every input, while the
/// database stores only the commitment. Consequently, the same valid
/// block is `FeaturesAndCommit` on a legacy connection and `CommitOnly` after it
/// is stored. `Inputs::eq_by_hash` correctly treats nonempty cross-representation
/// inputs as unequal: for two unvalidated bodies, the missing feature cannot be
/// proven without the parent UTXO state. Using that strict comparison here,
/// however, lets a legacy replay of an already stored block miss the duplicate
/// filter and repeat the expensive block-processing path.
///
/// This helper is the narrow known-block exception. `stored` must be the already
/// validated block loaded from the block store. Serializing both complete bodies
/// for storage removes legacy input features and orders those inputs by commitment,
/// while still comparing every input commitment, output and rangeproof, kernel
/// and signature, plus the exact header. It requires no parent or UTXO lookup.
///
/// If the caller classifies an equal candidate as known, it is discarded and
/// the stored block remains authoritative, so a wrong legacy feature cannot
/// affect chain state. The deliberate tradeoff is that such a feature-only
/// mutation is suppressed as a duplicate instead of being used to ban a peer.
/// Callers still let a stored higher-work block continue to normal UTXO
/// validation when it needs reapplication.
///
/// Do not use this between two unvalidated bodies: their input features must
/// remain distinct until checked against the parent UTXO state.
pub(crate) fn blocks_equal_as_v3(
	context_id: u32,
	stored: &Block,
	candidate: &Block,
) -> Result<bool, Error> {
	Ok(store::blocks_equal_as_v3(context_id, stored, candidate)?)
}

/// Facade to the blockchain block processing pipeline and storage. Provides
/// the current view of the TxHashSet according to the chain state. Also
/// maintains locking for the pipeline to avoid conflicting processing.
pub struct Chain {
	db_root: String,
	store: Arc<store::ChainStateStore>, // Lock order (with children):   3
	adapter: Arc<dyn ChainAdapter + Send + Sync>,
	txhashset: Arc<RecursiveRwLock<txhashset::TxHashSet>>, // Lock order (with children):   2
	header_pmmr: Arc<RecursiveRwLock<HeaderPMMR<'static>>>, // Lock order  (with children):  1
	pibd_segmenter_current: RecursiveRwLock<Option<Segmenter>>,
	pibd_segmenter_legacy: RecursiveRwLock<Option<Segmenter>>,
	// POW verification function
	pow_verifier: fn(u32, &BlockHeader) -> Result<(), pow::Error>,
	archive_mode: bool,
	genesis: Block,
	cache_header_difficulty: Arc<RecursiveRwLock<DifficultyCache>>,
	pibd_params: Arc<PibdParams>,
	stop_state: Option<Arc<StopState>>,
	pibd_state_generation: Arc<AtomicU64>,
}

/// A coherent read-only view of the header PMMR, body PMMRs, and chain store.
///
/// Instances exist only for the duration of [`Chain::with_output_read_snapshot`].
/// Chain writers cannot change or reorganize the viewed state while the snapshot
/// is in use.
pub struct OutputReadSnapshot<'a> {
	chain: &'a Chain,
	header_pmmr: &'a HeaderPMMR<'a>,
	txhashset: &'a TxHashSetTrees<'a>,
	batch: &'a Batch<'a>,
}

impl OutputReadSnapshot<'_> {
	/// Context id associated with this chain snapshot.
	pub fn get_context_id(&self) -> u32 {
		self.batch.get_context_id()
	}

	/// Return the earliest retained block tip from this snapshot.
	pub fn get_tail_in_batch(&self) -> Result<Tip, Error> {
		self.batch
			.tail()
			.map_err(|e| Error::StoreErr(e, "output snapshot get tail".to_owned()))
	}

	/// Load a block header by hash from this snapshot and verify its store key.
	pub fn get_block_header_in_batch(&self, hash: &Hash) -> Result<BlockHeader, Error> {
		crate::checked_header_by_hash(
			self.get_context_id(),
			hash,
			"output snapshot get header by hash",
			|hash| self.batch.get_block_header(hash),
		)
	}

	/// Return unspent outputs by insertion index from this snapshot.
	pub fn unspent_outputs_by_pmmr_index_in_batch(
		&self,
		start_index: u64,
		max_count: u64,
		max_pmmr_index: Option<u64>,
	) -> Result<(u64, u64, Vec<Output>), Error> {
		let output_mmr_size = self.txhashset.output_mmr_size()?;
		let last_index = match max_pmmr_index {
			Some(index) => min(index, output_mmr_size),
			None => output_mmr_size,
		};
		let outputs =
			self.txhashset
				.outputs_by_pmmr_index(start_index, max_count, max_pmmr_index)?;
		let rangeproofs =
			self.txhashset
				.rangeproofs_by_pmmr_index(start_index, max_count, max_pmmr_index)?;
		let (index, output_vec) = combine_positioned_outputs_and_rangeproofs(outputs, rangeproofs)?;
		Ok((index, last_index, output_vec))
	}

	/// Return the header selected by the header PMMR at `height`.
	///
	/// This is a request-driven read path, not a PoW validation boundary. Normal
	/// writes validate headers before persistence, and startup validates
	/// persisted ancestry. Revalidating Cuckoo PoW here would let API clients turn
	/// cheap height lookups into expensive CPU work and create a DoS surface.
	/// The checks below intentionally provide inexpensive store/PMMR consistency
	/// checks only; raw local database modification is outside this threat model.
	pub fn get_header_by_height_in_batch(&self, height: u64) -> Result<BlockHeader, Error> {
		let hash = self.header_pmmr.get_header_hash_by_height(height)?;
		let header = self
			.batch
			.get_block_header(&hash)
			.map_err(|e| Error::StoreErr(e, format!("output snapshot get header {}", hash)))?;
		let actual_hash = header.hash(self.get_context_id())?;
		if header.height != height || actual_hash != hash {
			return Err(Error::InvalidPersistedChainState(format!(
				"output snapshot header entry {} at height {} resolved to header {} at height {}",
				hash, height, actual_hash, header.height
			)));
		}
		self.header_pmmr
			.authenticate_header_at_height(height, &header)?;
		Ok(header)
	}

	/// Return the header at `height` on the body chain ending at this snapshot's head.
	/// API height queries must use the same branch as the current output state,
	/// even while the header PMMR is ahead or on a competing fork.
	pub fn get_body_header_by_height_in_batch(&self, height: u64) -> Result<BlockHeader, Error> {
		let head = self
			.batch
			.head()
			.map_err(|e| Error::StoreErr(e, "output snapshot get body head".to_owned()))?;
		let (_, head) = canonical_tip_header("output snapshot body head", &head, &self.batch)?;
		if height > head.height {
			return Err(Error::InvalidHeaderHeight(height));
		}
		self.chain.body_chain_header_at_height_maybe_fast(
			self.header_pmmr,
			self.batch,
			&head,
			height,
		)
	}

	/// Load the full block whose complete header must equal `expected`.
	pub fn get_block_for_header_in_batch(&self, expected: &BlockHeader) -> Result<Block, Error> {
		let expected_hash = expected.hash(self.get_context_id())?;
		let stored_header = crate::checked_header_by_hash(
			self.get_context_id(),
			&expected_hash,
			"output snapshot get block for header",
			|hash| self.batch.get_block_header(hash),
		)?;
		if stored_header != *expected {
			return Err(Error::InvalidPersistedChainState(format!(
				"output snapshot stored header {} does not exactly match the requested header",
				expected_hash
			)));
		}
		crate::checked_block_for_header(
			self.get_context_id(),
			expected,
			"output snapshot",
			|hash| self.batch.get_block(hash),
		)
	}

	/// Return an unspent output identifier and its one-based PMMR position from
	/// this snapshot without loading its rangeproof.
	pub fn get_unspent_output_position_in_batch(
		&self,
		commit: Commitment,
	) -> Result<Option<(OutputIdentifier, CommitPos)>, Error> {
		let Some((output, pos)) = self.txhashset.lookup_unspent(commit, self.batch)? else {
			return Ok(None);
		};
		let body_head = self
			.batch
			.head()
			.map_err(|e| Error::StoreErr(e, "output snapshot get body head".to_owned()))?;
		if self
			.chain
			.body_chain_header_for_output_pos(self.header_pmmr, self.batch, &body_head, pos)?
			.is_none()
		{
			return Err(Error::InvalidPersistedChainState(format!(
				"output position index entry for commitment {} has invalid position {} or height {}",
				commit.to_hex(),
				pos.pos,
				pos.height
			)));
		}
		Ok(Some((output, pos)))
	}

	fn get_merkle_proof_in_batch(
		&self,
		output: &OutputIdentifier,
		pos: CommitPos,
	) -> Result<MerkleProof, Error> {
		let pos0 = pos.pos.checked_sub(1).ok_or_else(|| {
			Error::DataOverflow(format!(
				"OutputReadSnapshot::get_merkle_proof_in_batch pos={}",
				pos.pos
			))
		})?;
		let proof = self
			.txhashset
			.merkle_proof_in_batch(output.commitment(), pos0)?;
		if proof.mmr_size != self.txhashset.output_mmr_size()? {
			return Err(Error::InvalidPersistedChainState(format!(
				"merkle proof MMR size {} does not match output PMMR size {}",
				proof.mmr_size,
				self.txhashset.output_mmr_size()?
			)));
		}
		Ok(proof)
	}

	/// Return the zero-based PMMR position and current-state Merkle proof for an
	/// unspent commitment from this snapshot.
	pub fn get_output_pos_and_merkle_proof_in_batch(
		&self,
		commit: Commitment,
	) -> Result<(u64, MerkleProof), Error> {
		let Some((output, pos)) = self.get_unspent_output_position_in_batch(commit)? else {
			return Err(Error::OutputNotFound(commit.to_hex()));
		};
		let pos0 = pos.pos.checked_sub(1).ok_or_else(|| {
			Error::DataOverflow(format!(
				"OutputReadSnapshot::get_output_pos_and_merkle_proof_in_batch pos={}",
				pos.pos
			))
		})?;
		let proof = self.get_merkle_proof_in_batch(&output, pos)?;
		Ok((pos0, proof))
	}

	/// Read an output's unspent position and optional current-state Merkle proof
	/// from this snapshot.
	pub fn get_output_status_in_batch(
		&self,
		expected: &OutputIdentifier,
		include_merkle_proof: bool,
	) -> Result<(Option<CommitPos>, Option<MerkleProof>), Error> {
		let Some((stored, pos)) =
			self.get_unspent_output_position_in_batch(expected.commitment())?
		else {
			return Ok((None, None));
		};
		if !ser::hashes_equal(self.get_context_id(), &stored, expected)? {
			return Err(Error::TxHashSetErr(format!(
				"unspent output identifier mismatch for commitment {}",
				expected.commitment().to_hex()
			)));
		}
		let merkle_proof = if include_merkle_proof && expected.is_coinbase() {
			Some(self.get_merkle_proof_in_batch(&stored, pos)?)
		} else {
			None
		};
		Ok((Some(pos), merkle_proof))
	}

	/// Read a complete unspent output and its optional current-state Merkle proof
	/// from this snapshot.
	pub fn get_unspent_output_in_batch(
		&self,
		commit: Commitment,
		include_merkle_proof: bool,
	) -> Result<Option<(Output, OutputIdentifier, CommitPos, Option<MerkleProof>)>, Error> {
		let Some((stored, pos)) = self.get_unspent_output_position_in_batch(commit)? else {
			return Ok(None);
		};
		let pos0 = pos.pos.checked_sub(1).ok_or_else(|| {
			Error::DataOverflow(format!(
				"OutputReadSnapshot::get_unspent_output_in_batch pos={}",
				pos.pos
			))
		})?;
		let output = txhashset::utxo_view_in_batch(self.header_pmmr, self.txhashset)?
			.get_unspent_output_at_in_batch(pos0)?;
		if !ser::hashes_equal(self.get_context_id(), &output.identifier(), &stored)? {
			return Err(Error::InvalidPersistedChainState(format!(
				"output data at position {} does not match commitment {}",
				pos.pos,
				commit.to_hex()
			)));
		}
		let merkle_proof = if include_merkle_proof && stored.is_coinbase() {
			Some(self.get_merkle_proof_in_batch(&stored, pos)?)
		} else {
			None
		};
		Ok(Some((output, stored, pos, merkle_proof)))
	}
}

impl Chain {
	// Keep the PMMR and the header records on the same read transaction.
	fn with_header_read<T>(
		&self,
		f: impl FnOnce(&HeaderPMMR<'_>, &Batch<'_>) -> Result<T, Error>,
	) -> Result<T, Error> {
		let _guard = self.header_pmmr.read();
		let batch = self.store.batch_read()?;
		f(&HeaderPMMR::from_batch(&batch)?, &batch)
	}

	fn with_chain_read<T>(
		&self,
		f: impl FnOnce(&HeaderPMMR<'_>, &TxHashSet) -> Result<T, Error>,
	) -> Result<T, Error> {
		let headers = self.header_pmmr.read();
		let trees = self.txhashset.read();
		self.store.batch_read()?.check_body_ready()?;
		f(&headers, &trees)
	}

	/// Execute output-related reads against one coherent chain snapshot.
	///
	/// The supplied closure must not attempt a chain write. Header and body PMMR
	/// read locks, together with one database read transaction, remain held until
	/// the closure returns.
	pub fn with_output_read_snapshot<T, E, F>(&self, f: F) -> Result<T, E>
	where
		E: From<Error>,
		F: Fn(&OutputReadSnapshot<'_>) -> Result<T, E>,
	{
		let result = self
			.with_chain_read(|_, _| {
				let batch = self
					.store
					.batch_read()
					.map_err(|e| Error::StoreErr(e, "create output read snapshot".to_owned()))?;
				let snapshot = OutputReadSnapshot {
					chain: self,
					header_pmmr: &HeaderPMMR::from_batch(&batch)?,
					txhashset: &txhashset::TxHashSetTrees::from_batch(&batch, self.store.clone())?,
					batch: &batch,
				};
				Ok(f(&snapshot))
			})
			.map_err(E::from)?;
		result
	}

	/// Invalidate every PIBD producer or consumer derived from the current PMMR state.
	///
	/// Callers that can invalidate a PIBD session's PMMR snapshot must advance this
	/// generation while holding the PMMR locks. Taking either segmenter cache
	/// lock here would invert the lock order used by `segmenter()`.
	///
	/// Exhaustion fails closed instead of wrapping to a value held by an old
	/// Segmenter or Desegmenter. A process restart safely resets the generation
	/// because no in-memory PIBD objects survive it.
	fn advance_pibd_state_generation(&self) -> Result<(), Error> {
		self.pibd_state_generation
			.try_update(Ordering::SeqCst, Ordering::SeqCst, |generation| {
				generation.checked_add(1)
			})
			.map(|_| ())
			.map_err(|_| {
				Error::DataOverflow("PIBD state generation exhausted; restart is required".into())
			})
	}

	/// Initializes the blockchain and returns a new Chain instance. Does a
	/// check on the current chain head to make sure it exists and creates one
	/// based on the genesis block if necessary. Routine persisted blockchain
	/// validation is optional. Genesis verification always runs.
	pub fn init(
		secp: &Secp256k1,
		context_id: u32,
		db_root: String,
		adapter: Arc<dyn ChainAdapter + Send + Sync>,
		genesis: Block,
		pow_verifier: fn(u32, &BlockHeader) -> Result<(), pow::Error>,
		archive_mode: bool,
		invalid_blocks: HashSet<Hash>,
		sync_state: Option<Arc<NodeSyncStatus>>,
		stop_state: Option<Arc<StopState>>,
		skip_start_blockchain_validation: bool,
	) -> Result<Chain, Error> {
		validate_genesis_for_init(secp, context_id, &genesis, pow_verifier)?;
		if skip_start_blockchain_validation {
			warn!("init: skipping startup blockchain data validation");
		} else {
			println!(
				"Starting blockchain data validation. It might take few minutes, please wait..."
			);
		}

		let store = Arc::new(store::ChainStateStore::new(context_id, &db_root)?);

		let pibd_params = Arc::new(PibdParams::new());

		let mut txhashset = TxHashSet::open(store.clone());
		let mut header_pmmr = HeaderPMMR::new(&store);
		// Endorsements of a PIBD snapshot belong to the current session.
		// A successor full block confirms it and establishes BODY_TAIL.
		let restart_import = {
			let batch = store.batch_read()?;
			if batch.get_bool_flag(store::PIBD_IN_PROGRESS)? {
				// An interrupted import may have committed only part of the PMMRs.
				Some(PibdResetMode::Body)
			} else {
				match batch.head() {
					Ok(head) if head.height > 0 && !batch.block_exists(&head.last_block_h)? => {
						match batch.tail() {
							Err(mwc_store::Error::NotFoundErr(_)) => Some(PibdResetMode::Body),
							Ok(_) => None,
							Err(e) => return Err(e.into()),
						}
					}
					Ok(_) | Err(mwc_store::Error::NotFoundErr(_)) => None,
					Err(e) => return Err(e.into()),
				}
			}
		};
		setup_head(
			&genesis,
			&store,
			&mut header_pmmr,
			&mut txhashset,
			&secp,
			pow_verifier,
			stop_state.clone(),
			skip_start_blockchain_validation && restart_import.is_none(),
			restart_import,
		)?;

		// Initialize the output_pos index based on UTXO set
		// and NRD kernel_pos index based recent kernel history.
		let kernel_pos_index_complete = {
			let batch = store.batch_write()?;
			if batch.is_output_pos_index_complete()? {
				debug!("init: output_pos index is complete, skipping rebuild");
			} else {
				txhashset.init_output_pos_index(&batch, sync_state.clone(), stop_state.clone())?;
			}
			txhashset.init_recent_kernel_pos_index(
				&batch,
				sync_state.clone(),
				stop_state.clone(),
			)?;
			let complete = batch.is_kernel_pos_index_complete()?;
			batch.commit()?;
			complete
		};
		if !kernel_pos_index_complete {
			txhashset.init_kernel_pos_index_chunked(
				&store,
				sync_state.clone(),
				stop_state.clone(),
			)?;
		}
		Chain::init_spent_commitment_index(&store, stop_state.clone())?;

		let chain = Chain {
			db_root,
			store,
			adapter,
			txhashset: Arc::new(RecursiveRwLock::new(txhashset)),
			header_pmmr: Arc::new(RecursiveRwLock::new(header_pmmr)),
			pibd_segmenter_current: RecursiveRwLock::new(None),
			pibd_segmenter_legacy: RecursiveRwLock::new(None),
			pow_verifier,
			archive_mode,
			genesis: genesis,
			cache_header_difficulty: Arc::new(RecursiveRwLock::new(DifficultyCache::new())),
			pibd_params,
			stop_state,
			pibd_state_generation: Arc::new(AtomicU64::new(0)),
		};

		chain.apply_invalid_blocks(secp, invalid_blocks)?;

		Ok(chain)
	}

	/// Apply and set invalid blocks data.
	pub fn apply_invalid_blocks(
		&self,
		secp: &Secp256k1,
		invalid_blocks: HashSet<Hash>,
	) -> Result<(), Error> {
		// Publish the denylist before rewinding so concurrent block/header
		// processing cannot re-accept the denied hash after the rewind.
		pipe::init_invalid_block_hashes(self.get_context_id(), invalid_blocks.clone());
		self.rewind_bad_block(secp, &invalid_blocks)?;
		self.log_heads()?;
		Ok(())
	}

	/// Pibd params with envoronment monitoring
	pub fn get_pibd_params(&self) -> &Arc<PibdParams> {
		&self.pibd_params
	}

	/// Whether the body contains an unfinished PIBD import.
	pub fn is_pibd_in_progress(&self) -> Result<bool, Error> {
		let batch = self.store.batch_read()?;
		Ok(batch.get_bool_flag(store::PIBD_IN_PROGRESS)?)
	}

	/// Clear stored bodies and rebuild genesis state. `Both` also resets the
	/// header chain and removes non-genesis headers.
	pub fn reset_pibd_chain(&self, mode: PibdResetMode) -> Result<(), Error> {
		let mut header_pmmr = self.header_pmmr.write();
		let mut txhashset = self.txhashset.write();
		let secp = Secp256k1::with_caps(ContextFlag::Commit)?;
		self.advance_pibd_state_generation()?;
		crate::validation::reset(self.get_context_id());
		setup_head(
			&self.genesis,
			&self.store,
			&mut header_pmmr,
			&mut txhashset,
			&secp,
			self.pow_verifier,
			self.stop_state.clone(),
			true,
			Some(mode),
		)
	}

	/// Reset the selected body and/or header heads to a retained header.
	/// Header-only resets preserve body state and return false if their target
	/// became obsolete. Body resets require the target's full block.
	pub fn reset_chain_head(
		&self,
		secp: &Secp256k1,
		header: &BlockHeader,
		reset: ChainHeadReset,
	) -> Result<bool, Error> {
		let mut header_pmmr = self.header_pmmr.write();
		let mut txhashset = self.txhashset.write();
		let changed = reset_chain_head_state(
			&self.store,
			&mut header_pmmr,
			&mut txhashset,
			secp,
			header,
			reset,
		)?;
		if changed && !matches!(reset, ChainHeadReset::Headers { .. }) {
			self.advance_pibd_state_generation()?
		}
		Ok(changed)
	}

	/// Clear stored bodies and rebuild genesis PMMRs and indexes from scratch.
	/// Retains and validates the header chain for subsequent synchronization.
	pub fn reset_chain_head_to_genesis(&self) -> Result<(), Error> {
		let secp = Secp256k1::with_caps(ContextFlag::Commit)?;
		let mut header_pmmr = self.header_pmmr.write();
		let mut txhashset = self.txhashset.write();
		self.advance_pibd_state_generation()?;
		crate::validation::reset(self.get_context_id());
		setup_head(
			&self.genesis,
			&self.store,
			&mut header_pmmr,
			&mut txhashset,
			&secp,
			self.pow_verifier,
			self.stop_state.clone(),
			false,
			Some(PibdResetMode::Body),
		)
	}

	/// Are we running with archive_mode enabled?
	pub fn archive_mode(&self) -> bool {
		self.archive_mode
	}

	/// Return our shared header MMR handle.
	/// Note, caller is responsible for locking in correct order. See the comment at declaration
	#[cfg(test)]
	pub fn get_header_pmmr_for_test(&self) -> Arc<RecursiveRwLock<HeaderPMMR<'static>>> {
		self.header_pmmr.clone()
	}

	/// Return our shared txhashset instance.
	/// Note, caller is responsible for locking in correct order. See the comment at declaration
	#[cfg(test)]
	pub fn get_txhashset_for_test(&self) -> Arc<RecursiveRwLock<TxHashSet>> {
		self.txhashset.clone()
	}

	/// return genesis header
	pub fn genesis(&self) -> BlockHeader {
		self.genesis.header.clone()
	}

	/// Shared store instance.
	/// Note, caller is responsible for locking in correct order. See the comment at declaration
	#[cfg(any(test, feature = "test-support"))]
	pub fn get_store_for_tests(&self) -> Arc<store::ChainStateStore> {
		self.store.clone()
	}

	/// Known bad block that we must rewind prior to if seen on "current chain".
	///
	/// Missing denylisted headers are intentionally skipped without an active-chain
	/// membership check. This feature blocks known headers or blocks present in a
	/// healthy database; database corruption is explicitly outside its threat model
	/// and must be handled separately.
	pub fn rewind_bad_block(
		&self,
		secp: &Secp256k1,
		invalid_blocks: &HashSet<Hash>,
	) -> Result<(), Error> {
		let context_id = self.store.get_context_id();
		for hash in invalid_blocks {
			let header = match self.get_block_header(hash) {
				Ok(header) => header,
				Err(Error::StoreErr(mwc_store::Error::NotFoundErr(_), _)) => continue,
				Err(e) => return Err(e),
			};

			let header_hash = header.hash(context_id)?;
			if header_hash != *hash {
				return Err(Error::InvalidPersistedChainState(format!(
					"rewind_bad_block loaded header {} from denylisted key {}",
					header_hash, hash
				)));
			}

			let mut header_pmmr = self.header_pmmr.write();

			let read_batch = self.store.batch_read()?;
			let persisted_header_head = read_batch
				.header_head()
				.map_err(|e| Error::StoreErr(e, "header head".to_owned()))?;
			// `last_block_h` is the authoritative HEADER_HEAD selector. Rebuild
			// the redundant Tip fields before using its cached height to bound a
			// PMMR membership check.
			let (old_header_head_header, old_header_head) = canonical_tip_header(
				"rewind_bad_block HEADER_HEAD",
				&persisted_header_head,
				&read_batch,
			)?;
			let old_body_head = read_batch
				.head()
				.map_err(|e| Error::StoreErr(e, "chain head".to_owned()))?;

			// Establish whether the initially loaded denied header is relevant
			// before following its prev_hash. Canonical cleanup may retain an
			// off-chain child after deleting its formerly canonical parent; that
			// detached child must not turn an otherwise successful denylist pass
			// into a persistent missing-header error.
			let read_headers = HeaderPMMR::from_batch(&read_batch)?;
			let mut rewind_headers = self.is_on_current_chain_in_batch(
				&read_headers,
				Tip::try_from_header(&header)?,
				old_header_head.clone(),
			)?;
			let mut rewind_body =
				self.check_body_chain_membership(&read_batch, &header, &old_body_head)?;
			if !rewind_headers && !rewind_body {
				continue;
			}

			// The header is active on at least one durable chain. Missing or
			// malformed ancestry from this point is active-chain corruption and
			// must remain fatal.
			let mut ancestry_visited = HashSet::new();
			let mut prev_header = crate::checked_previous_header(
				context_id,
				&header,
				&mut ancestry_visited,
				"rewind_bad_block ancestry",
				|hash| read_batch.get_block_header(hash),
			)?;
			let mut denied_headers = vec![header.clone()];
			// A stronger implementation could batch all denied current-chain
			// blocks into one atomic rewind, but validation is expected to
			// report a single bad block in normal operation. Keep this per-hash
			// path, but do not choose a rewind target that is also denied if a
			// HashSet happens to visit adjacent bad blocks descendant-first.
			while invalid_blocks.contains(&prev_header.hash(context_id)?) {
				denied_headers.push(prev_header.clone());
				prev_header = crate::checked_previous_header(
					context_id,
					&prev_header,
					&mut ancestry_visited,
					"rewind_bad_block denied ancestry",
					|hash| read_batch.get_block_header(hash),
				)?;
			}
			let new_head = Tip::try_from_header(&prev_header)?;

			// HEADER_HEAD and BODY_HEAD may legitimately be on competing forks.
			// Determine membership independently, considering every adjacent denied
			// ancestor that the rewind target skips.
			for denied_header in denied_headers.iter().skip(1) {
				if rewind_headers {
					break;
				}
				if self.is_on_current_chain_in_batch(
					&read_headers,
					Tip::try_from_header(denied_header)?,
					old_header_head.clone(),
				)? {
					rewind_headers = true;
					break;
				}
			}

			for denied_header in denied_headers.iter().skip(1) {
				if rewind_body {
					break;
				}
				if self.check_body_chain_membership(&read_batch, denied_header, &old_body_head)? {
					rewind_body = true;
					break;
				}
			}
			debug!(
				"rewind_bad_block: found denied header {} at {}; rewind_headers={}, rewind_body={}",
				header_hash, header.height, rewind_headers, rewind_body
			);

			// Preflight the complete body cleanup path before changing state. Rewinding below BODY_TAIL would
			// leave the tail above HEAD and pointing at a deleted full block.
			let mut body_cleanup_headers = Vec::new();
			if rewind_body {
				let body_tail = read_batch
					.tail()
					.map_err(|e| Error::StoreErr(e, "body tail".to_owned()))?;
				if body_tail.height > old_body_head.height {
					return Err(Error::InvalidPersistedChainState(format!(
						"rewind_bad_block BODY_TAIL height {} is above BODY_HEAD height {}",
						body_tail.height, old_body_head.height
					)));
				}
				let canonical_tail = self.body_chain_header_at_height(
					&read_batch,
					&old_body_head,
					body_tail.height,
				)?;
				let canonical_tail_hash = canonical_tail.hash(context_id)?;
				let body_tail_hash = body_tail.hash(context_id)?;
				if canonical_tail_hash != body_tail_hash {
					return Err(Error::InvalidPersistedChainState(format!(
						"rewind_bad_block BODY_TAIL {} at height {} is not on the body chain; found {}",
						body_tail_hash, body_tail.height, canonical_tail_hash
					)));
				}
				if new_head.height < body_tail.height {
					return Err(Error::Other(format!(
						"rewind_bad_block cannot rewind BODY_HEAD to {} at height {} below BODY_TAIL {} at height {}; a full chain-state reset is required",
						new_head.hash(context_id)?,
						new_head.height,
						body_tail_hash,
						body_tail.height
					)));
				}

				let old_body_hash = old_body_head.hash(context_id)?;
				let mut current = read_batch.get_block_header(&old_body_hash)?;
				let computed_body_hash = current.hash(context_id)?;
				if computed_body_hash != old_body_hash {
					return Err(Error::InvalidPersistedChainState(format!(
						"rewind_bad_block BODY_HEAD selected {}, header hashes to {}",
						old_body_hash, computed_body_hash
					)));
				}
				let mut cleanup_visited = HashSet::new();
				while current.height > new_head.height {
					crate::checked_block_for_header(
						context_id,
						&current,
						"rewind_bad_block body cleanup preflight",
						|hash| read_batch.get_block(hash),
					)?;
					let previous = crate::checked_previous_header(
						context_id,
						&current,
						&mut cleanup_visited,
						"rewind_bad_block body cleanup ancestry",
						|hash| read_batch.get_block_header(hash),
					)?;
					body_cleanup_headers.push(current);
					current = previous;
				}
				if current != prev_header {
					return Err(Error::InvalidPersistedChainState(format!(
						"rewind_bad_block body cleanup reached {} at height {}, expected {} at height {}",
						current.hash(context_id)?,
						current.height,
						prev_header.hash(context_id)?,
						prev_header.height
					)));
				}
				// The loop above authenticates only descendants that will be
				// deleted. The target remains in the retained body window and
				// becomes BODY_HEAD, so require its exact full-block record too.
				crate::checked_block_for_header(
					context_id,
					&prev_header,
					"rewind_bad_block body target preflight",
					|hash| read_batch.get_block(hash),
				)?;
			}

			// Preflight the header cleanup path and every optional full block.
			// A full block must remain paired with its header until delete_block()
			// has removed its dependent records.
			let mut header_cleanup_headers = Vec::new();
			if rewind_headers {
				let mut current = old_header_head_header.clone();
				let mut cleanup_visited = HashSet::new();
				while current.height > new_head.height {
					let current_hash = current.hash(context_id)?;
					if read_batch.block_exists(&current_hash)? {
						crate::checked_block_for_header(
							context_id,
							&current,
							"rewind_bad_block header cleanup preflight",
							|hash| read_batch.get_block(hash),
						)?;
					}
					let previous = crate::checked_previous_header(
						context_id,
						&current,
						&mut cleanup_visited,
						"rewind_bad_block header cleanup ancestry",
						|hash| read_batch.get_block_header(hash),
					)?;
					header_cleanup_headers.push(current);
					current = previous;
				}
				if current != prev_header {
					return Err(Error::InvalidPersistedChainState(format!(
						"rewind_bad_block header cleanup reached {} at height {}, expected {} at height {}",
						current.hash(context_id)?,
						current.height,
						prev_header.hash(context_id)?,
						prev_header.height
					)));
				}
			}
			drop(read_batch);

			let mut body_txhashset = if rewind_body {
				Some(self.txhashset.write())
			} else {
				None
			};
			let mut batch = self.store.batch_write()?;

			if let Some(txhashset) = body_txhashset.as_deref_mut() {
				debug!(
					"rewind_bad_block: rewinding BODY_HEAD to {} at {}",
					prev_header.hash(context_id)?,
					prev_header.height
				);

				txhashset::extending(&mut header_pmmr, txhashset, &mut batch, |ext, batch| {
					self.rewind_and_apply_fork(secp, &prev_header, ext, batch)?;
					ext.extension.validate_roots_in_batch(&prev_header)?;
					ext.extension.validate_sizes_in_batch(&prev_header)?;
					// HEADER_HEAD is independent and may be on a competing fork.
					batch.save_body_head(&new_head)?;
					Ok(())
				})?;

				for removed_header in &body_cleanup_headers {
					batch.delete_block(&removed_header.hash(context_id)?)?;
				}
			}

			if rewind_headers {
				debug!(
					"rewind_bad_block: rewinding HEADER_HEAD to {} at {}",
					prev_header.hash(context_id)?,
					prev_header.height
				);
				txhashset::header_extending(&mut header_pmmr, &mut batch, |ext, batch| {
					self.rewind_and_apply_header_fork(&prev_header, ext, batch)?;
					batch.save_header_head(&new_head)?;
					Ok(())
				})?;

				for removed_header in &header_cleanup_headers {
					let removed_hash = removed_header.hash(context_id)?;
					// delete_block() requires the separately stored header, so the
					// full block and its dependent indices must be removed first.
					if batch.block_exists(&removed_hash)? {
						batch.delete_block(&removed_hash)?;
					}
					batch.delete_block_header(&removed_hash)?;
				}
			}

			self.advance_pibd_state_generation()?;
			batch.commit()?;
		}

		Ok(())
	}

	fn log_heads(&self) -> Result<(), Error> {
		let log_head = |name, head: Tip| -> Result<(), Error> {
			debug!(
				"{}: {} @ {} [{}]",
				name,
				head.total_difficulty.to_num(),
				head.height,
				head.hash(self.store.get_context_id())?,
			);
			Ok(())
		};
		log_head("head", self.head()?)?;
		let sync_head = self.header_head()?;
		log_head("header_head", sync_head)?;

		// Needed for Node State tracking...
		info!(
			"init: sync_head: {} @ {} [{}]",
			sync_head.total_difficulty.to_num(),
			sync_head.height,
			sync_head.last_block_h,
		);

		Ok(())
	}

	/// Validate and store one block. Missing parents are reported without caching
	/// the body; the caller can download it again once its ancestry is available.
	pub fn process_block(
		&self,
		secp: &mut Secp256k1,
		b: Block,
		opts: Options,
		source_peers: HashSet<String>,
	) -> Result<Option<Tip>, Error> {
		self.process_blocks(secp, std::slice::from_ref(&b), opts, source_peers)
	}

	/// Validate and commit a consecutive batch, including batches of one block.
	/// Blocks share a commit but retain individual rewind data down to the body tail.
	/// Retry failed batches singly to identify the supplier of a rejected block.
	pub fn process_blocks(
		&self,
		secp: &mut Secp256k1,
		blocks: &[Block],
		opts: Options,
		source_peers: HashSet<String>,
	) -> Result<Option<Tip>, Error> {
		let first = blocks
			.first()
			.ok_or_else(|| Error::InvalidBlocksSeries("empty block batch".into()))?;
		// Report failures only after processing has released its chain locks.
		let result = (|| {
			for block in blocks {
				pipe::validate_header_context_id(self.store.get_context_id(), &block.header)?;
			}
			self.check_block(first, opts)?;
			match self.process_blocks_impl(secp, blocks, opts) {
				Ok(tip) => Ok(tip),
				Err(error) => {
					// A duplicate may have been committed concurrently after the
					// initial check. Preserve its normal known-block classification.
					if error.is_known_block() {
						debug!("Block already accepted by a concurrent update: {}", error);
					} else if error.is_bad_data() {
						info!("Block rejected: {}", error);
					} else {
						debug!("Block processing failed: {}", error);
					}
					Err(error)
				}
			}
		})();
		if let Err(error) = &result {
			if blocks.len() == 1 {
				self.report_block_rejection(first, &source_peers, error);
			}
		}
		result
	}

	/// Validate a body reconstructed from local transactions. The compact-block
	/// sender did not supply this complete body, so a failed local guess must not
	/// be attributed to it. The caller can fall back to downloading the full body.
	pub fn process_reconstructed_block(
		&self,
		secp: &mut Secp256k1,
		b: Block,
		opts: Options,
	) -> Result<Option<Tip>, Error> {
		self.process_block(secp, b, opts, HashSet::new())
	}

	/// Report terminal outcomes after the processing call has released PMMR locks.
	/// Missing ancestry is retryable; missing inputs can be bad data.
	fn report_block_rejection(&self, block: &Block, source_peers: &HashSet<String>, error: &Error) {
		if !source_peers.is_empty()
			&& !error.is_known_block()
			&& !matches!(error, Error::Orphan(_))
			&& !(error.is_not_found() && !error.is_bad_data())
		{
			self.adapter.block_rejected(block, source_peers, error);
		}
	}

	/// We plan to support receiving blocks with CommitOnly inputs.
	/// We also need to support relaying blocks with FeaturesAndCommit inputs to peers.
	/// So we need a way to convert blocks from CommitOnly to FeaturesAndCommit.
	/// Validating the inputs against the utxo_view allows us to look the outputs up.
	pub fn convert_block_v2(&self, secp: &Secp256k1, block: Block) -> Result<Block, Error> {
		let context_id = self.store.get_context_id();
		debug!(
			"convert_block_v2: {} at {} ({} -> v2)",
			block.header.hash(context_id)?,
			block.header.height,
			block.inputs().version_str(),
		);

		if block.inputs().is_empty() {
			return Ok(Block {
				header: block.header,
				coinbase_opening: block.coinbase_opening,
				body: block
					.body
					.replace_inputs(self.get_context_id(), Inputs::FeaturesAndCommit(vec![]))?,
			});
		}

		let inputs: Vec<_> = {
			let mut header_pmmr = self.header_pmmr.write();
			let mut txhashset = self.txhashset.write();

			txhashset::extending_with_rollback(
				self.store.get_context_id(),
				&mut header_pmmr,
				&mut txhashset,
				|ext, batch| {
					let previous_header = crate::checked_previous_header(
						context_id,
						&block.header,
						&mut HashSet::new(),
						"convert_block_v2 predecessor",
						|hash| batch.get_block_header(hash),
					)?;
					self.rewind_and_apply_fork(secp, &previous_header, ext, batch)?;
					ext.extension
						.utxo_view_in_batch(ext.header_extension)
						.validate_inputs(&block.inputs(), batch)
						.map(|outputs| outputs.into_iter().map(|(out, _)| out).collect())
				},
			)
		}?;
		let inputs = Inputs::from_output_identifiers(context_id, inputs.as_slice())?;
		Ok(Block {
			header: block.header,
			coinbase_opening: block.coinbase_opening,
			body: block.body.replace_inputs(self.get_context_id(), inputs)?,
		})
	}

	fn determine_status(
		&self,
		head: Option<Tip>,
		prev: Tip,
		prev_head: Tip,
		fork_point: Tip,
	) -> BlockStatus {
		// If head is updated then we are either "next" block or we just experienced a "reorg" to new head.
		// Otherwise this is a "fork" off the main chain.
		if head.is_some() {
			let fork_point_is_prev_head = fork_point.height == prev_head.height
				&& fork_point.last_block_h == prev_head.last_block_h;

			if fork_point_is_prev_head {
				BlockStatus::Next { prev }
			} else {
				BlockStatus::Reorg {
					prev,
					prev_head,
					fork_point,
				}
			}
		} else {
			BlockStatus::Fork {
				prev,
				head: prev_head,
				fork_point,
			}
		}
	}

	/// Quick check for "known" duplicate block up to and including current chain head.
	/// Returns an error if this block is "known".
	pub fn is_known(&self, header: &BlockHeader) -> Result<(), Error> {
		let context_id = self.store.get_context_id();
		let head = self.head()?;
		let header_hash = header.hash(context_id)?;
		if head.hash(context_id)? == header_hash {
			return Err(Error::Unfit("duplicate block".into()));
		}
		if header.total_difficulty() <= head.total_difficulty {
			if self.block_exists(&header_hash)? {
				return Err(Error::Unfit("duplicate block".into()));
			}
		}
		Ok(())
	}

	fn check_exact_known_block(&self, b: &Block) -> Result<(), Error> {
		let context_id = self.store.get_context_id();
		let bh = b.hash(context_id)?;
		let existing = match self.store.get_block(&bh) {
			Ok(existing) => existing,
			Err(mwc_store::Error::NotFoundErr(_)) => return Ok(()),
			Err(e) => return Err(Error::StoreErr(e, "chain get exact known block".to_owned())),
		};

		// The store side is already validated v3 data. Normalize the legacy
		// candidate only for this known-block decision; see blocks_equal_as_v3.
		if !blocks_equal_as_v3(context_id, &existing, b)? {
			return Ok(());
		}

		let head = self.head()?;
		if bh == head.last_block_h || bh == head.prev_block_h {
			Err(Error::Unfit("already known in head".into()))
		} else if b.header.total_difficulty() > head.total_difficulty {
			// Stored blocks with more work may need to be applied again after a
			// reset or when a fork becomes the active body chain.
			Ok(())
		} else if b.header.height < head.height.saturating_sub(50) {
			Err(Error::OldBlock)
		} else {
			Err(Error::Unfit("already known in store".into()))
		}
	}

	/// Validate the header and require the parent body before full validation.
	fn check_block(&self, b: &Block, opts: Options) -> Result<(), Error> {
		// Keep valid header progress even when the body cannot yet be applied.
		self.process_block_header(&b.header, opts)?;
		if consensus::is_coinbase_binding_enabled(self.get_context_id(), b.header.height)
			&& b.coinbase_opening.is_none()
		{
			return Err(Error::BlockMissCoinbaseOpening);
		}
		// A different body under a known header still requires full validation.
		self.check_exact_known_block(b)?;
		let head = self.head()?;
		if b.header.prev_hash != head.last_block_h && !self.block_exists(&b.header.prev_hash)? {
			return Err(Error::Orphan("block parent is missing".into()));
		}
		Ok(())
	}

	/// Publish accepted blocks only after the outer transaction commits.
	fn process_blocks_impl(
		&self,
		secp: &mut Secp256k1,
		blocks: &[Block],
		opts: Options,
	) -> Result<Option<Tip>, Error> {
		let op_name = if blocks.len() == 1 {
			"process_block_single"
		} else {
			"process_block_series"
		};
		let (head, accepted, body_head) = {
			let mut header_pmmr = self.header_pmmr.write();
			let mut txhashset = self.txhashset.write();
			let context_id = self.store.get_context_id();
			let batch = self.store.batch_write()?;
			batch.check_body_ready()?;
			let mut body_head = batch.head()?;
			let mut ctx = self.new_ctx(opts, batch, &mut header_pmmr, &mut txhashset)?;

			let (head, fork_point) = pipe::process_blocks_series_in_batch(
				self.store.get_context_id(),
				blocks,
				&mut ctx,
				secp,
			)?;

			// Prepare callback data before publishing the transaction.
			let mut fork_point = Tip::try_from_header(&fork_point)?;
			let mut accepted = Vec::with_capacity(blocks.len());
			for b in blocks {
				let prev = ctx
					.batch
					.get_previous_header(&b.header)
					.map_err(|e| Error::StoreErr(e, format!("{} get previous header", op_name)))?;
				let tip = Tip::try_from_header(&b.header)?;
				let block_head = (tip.total_difficulty > body_head.total_difficulty).then_some(tip);
				let status = self.determine_status(
					block_head,
					Tip::try_from_header(&prev)?,
					body_head,
					fork_point,
				);
				accepted.push((status, b.hash(context_id)?));
				if let Some(tip) = block_head {
					body_head = tip;
					fork_point = tip;
				}
			}
			ctx.batch.commit()?;

			(head, accepted, body_head)
		};

		if blocks.len() > 1 {
			info!(
				"Accepted {} blocks in series, heights {}..{}",
				blocks.len(),
				blocks[0].header.height,
				blocks[blocks.len() - 1].header.height
			);
		}
		for (b, (status, block_hash)) in blocks.iter().zip(accepted) {
			if blocks.len() == 1 {
				info!(
					"Accepted single block {} for height {}",
					block_hash, b.header.height
				);
			}
			self.adapter.block_accepted(secp, b, status, body_head);
		}

		Ok(head)
	}

	/// Process a block header received during "header first" propagation.
	/// Note: This will update header MMR and corresponding header_head
	/// if total work increases (on the header chain).
	pub fn process_block_header(&self, bh: &BlockHeader, opts: Options) -> Result<(), Error> {
		let context_id = self.store.get_context_id();
		pipe::validate_header_context_id(context_id, bh)?;
		pipe::validate_header_hash(context_id, &bh.hash(context_id)?)?;
		// Most propagated headers are repeats. Check an exact stored header in a
		// read-only snapshot before taking the two write locks. The header_pmmr read lock serializes this
		// check against header-state writers (e.g. reset_chain_head): without it a
		// downward transition could commit a lower HEADER_HEAD concurrently, and a
		// header classified as non-improving against the old head would be skipped
		// even though it must now be reapplied. The check inside the locked
		// pipeline stays authoritative for stored headers that now need reapplying.
		let is_known = self.with_header_read(|_, batch| {
			let header_head = batch.header_head()?;
			pipe::is_exact_known_header(context_id, bh, &header_head, batch)
		})?;
		if is_known {
			return Ok(());
		}
		let mut header_pmmr = self.header_pmmr.write();
		let mut txhashset = self.txhashset.write();
		let batch = self.store.batch_write()?;
		let mut ctx = self.new_ctx(opts, batch, &mut header_pmmr, &mut txhashset)?;
		pipe::process_block_header_in_batch(context_id, bh, &mut ctx)?;
		ctx.batch.commit()?;
		Ok(())
	}

	/// Attempt to add new headers to the header chain (or fork).
	/// We update header_head here if our total work increases.
	/// Returns true if the committed batch added any new headers. Known headers
	/// may still advance a rewound head or supply the next sync locator.
	pub fn sync_block_headers(
		&self,
		headers: &[BlockHeader],
		opts: Options,
	) -> Result<bool, Error> {
		if headers.is_empty() {
			return Ok(false);
		}
		let context_id = self.store.get_context_id();
		for header in headers {
			pipe::validate_header_context_id(context_id, header)?;
		}
		// Check the selected chain and stored headers in one read snapshot before
		// taking the write locks.
		if self.with_header_read(|header_pmmr, batch| {
			pipe::are_headers_known(context_id, headers, header_pmmr, batch)
		})? {
			return Ok(false);
		}
		{
			let mut header_pmmr = self.header_pmmr.write();
			let mut txhashset = self.txhashset.write();
			let batch = self.store.batch_write()?;

			// Sync the chunk of block headers, updating header_head if total work increases.
			let mut ctx = self.new_ctx(opts, batch, &mut header_pmmr, &mut txhashset)?;
			let has_new_headers =
				pipe::process_block_headers_in_batch(context_id, headers, &mut ctx)?;
			ctx.batch.commit()?;

			Ok(has_new_headers)
		}
	}

	/// Build a new block processing context.
	pub fn new_ctx<'a>(
		&'a self,
		opts: Options,
		batch: store::Batch<'a>,
		header_pmmr: &'a mut HeaderPMMR<'static>,
		txhashset: &'a mut txhashset::TxHashSet,
	) -> Result<pipe::BlockContext<'a>, Error> {
		Ok(pipe::BlockContext {
			opts,
			pow_verifier: self.pow_verifier,
			header_pmmr,
			txhashset,
			batch,
			difficulty_cache: self.cache_header_difficulty.write(),
		})
	}

	/// Returns Ok(Some((out, pos))) if output is unspent.
	/// Returns Ok(None) if output is spent.
	/// Returns Err if something went wrong beyond not finding the output.
	pub fn get_unspent(
		&self,
		commit: Commitment,
	) -> Result<Option<(OutputIdentifier, CommitPos)>, Error> {
		Ok(self
			.get_unspent_with_validated_height(commit)?
			.map(|(out, pos, _)| (out, pos)))
	}

	fn get_unspent_with_validated_height(
		&self,
		commit: Commitment,
	) -> Result<Option<(OutputIdentifier, CommitPos, BlockHeader)>, Error> {
		let mut attempted_repair = false;
		loop {
			let read_res = self.with_output_read_snapshot(|snapshot| -> Result<_, Error> {
				let batch = snapshot.batch;
				match snapshot.txhashset.lookup_unspent(commit, batch)? {
					Some((out, pos)) => {
						let body_head = batch
							.head()
							.map_err(|e| Error::StoreErr(e, "chain get unspent head".to_owned()))?;
						match self.body_chain_header_for_output_pos(
							snapshot.header_pmmr,
							batch,
							&body_head,
							pos,
						)? {
							Some(header) => Ok(Ok(Some((out, pos, header)))),
							None => Ok(Err(pos)),
						}
					}
					None => Ok(Ok(None)),
				}
			})?;

			let invalid_pos = match read_res {
				Ok(Some(output)) => return Ok(Some(output)),
				Ok(None) => {
					if attempted_repair {
						return Err(Error::Other(format!(
							"output_pos index entry missing for commit {} after rebuild",
							commit.to_hex(),
						)));
					}
					return Ok(None);
				}
				Err(invalid_pos) => invalid_pos,
			};

			if attempted_repair {
				return Err(Error::Other(format!(
					"output_pos index height remains invalid for commit {} at pos {} height {} after rebuild",
					commit.to_hex(),
					invalid_pos.pos,
					invalid_pos.height,
				)));
			}

			warn!(
				"output_pos index height invalid for commit {} at pos {} height {}; rebuilding output_pos index",
				commit.to_hex(),
				invalid_pos.pos,
				invalid_pos.height,
			);
			self.rebuild_output_pos_index(&commit, invalid_pos)?;
			attempted_repair = true;
		}
	}

	fn body_chain_header_for_output_pos(
		&self,
		header_pmmr: &HeaderPMMR<'_>,
		batch: &Batch<'_>,
		body_head: &Tip,
		pos: CommitPos,
	) -> Result<Option<BlockHeader>, Error> {
		// `body_head.height` is a redundant cache, so let the lookup canonicalize
		// `last_block_h` before treating a position above the body head as absent.
		let header = match self.body_chain_header_at_height_maybe_fast(
			header_pmmr,
			batch,
			body_head,
			pos.height,
		) {
			Ok(header) => header,
			Err(Error::ChainInSyncing(_)) => return Ok(None),
			Err(err) => return Err(err),
		};
		let prev_output_mmr_size = if pos.height == 0 {
			0
		} else {
			crate::checked_previous_header(
				self.store.get_context_id(),
				&header,
				&mut HashSet::new(),
				"body_chain_header_for_output_pos predecessor",
				|hash| batch.get_block_header(hash),
			)?
			.output_mmr_size
		};

		if pos.pos > prev_output_mmr_size && pos.pos <= header.output_mmr_size {
			Ok(Some(header))
		} else {
			Ok(None)
		}
	}

	/// Retrieves an unspent output using its PMMR position
	pub fn get_unspent_output_at(&self, pos0: u64) -> Result<Output, Error> {
		self.with_chain_read(|header_pmmr, txhashset| {
			txhashset::utxo_view(header_pmmr, txhashset, |utxo, _| {
				utxo.get_unspent_output_at_in_batch(pos0)
			})
		})
	}

	/// Validate the supplied input/output commitments and unsigned kernel data
	/// for all requested transactions against one body-chain snapshot. Complete,
	/// successful parents fund later children in a temporary view. Public pool
	/// state comes only from the API's local pool snapshot. Those entries
	/// were validated at admission and may still await reconciliation with
	/// this body-chain tip; preflight uses them on a best-effort basis.
	/// Signatures and rangeproofs are not supplied. This check does not insert
	/// the transaction into the mempool or relay it.
	pub fn test_mempool_accept(
		&self,
		request: &mwc_core::core::transaction_preflight::MempoolAcceptRequest,
		pool_state: &[mwc_core::core::transaction_preflight::PreflightPoolState],
		secp: &Secp256k1,
	) -> Result<mwc_core::core::transaction_preflight::MempoolAcceptResponse, Error> {
		use mwc_core::core::transaction_preflight::{
			MempoolAcceptResponse, PreflightDependencies, PreflightPoolState,
		};
		let context_id = self.get_context_id();
		request.validate_size().map_err(Error::Other)?;
		if !pool_state.is_empty() && pool_state.len() != request.transactions.len() {
			return Err(Error::Other(
				"Preflight pool state does not match request".into(),
			));
		}
		let transactions = request
			.transactions
			.iter()
			.map(|tx| tx.validation_transaction(context_id, secp))
			.collect::<Result<Vec<_>, _>>()
			.map_err(Error::Other)?;
		txhashset::with_body_snapshot(&self.store, |headers, body, batch| {
			let head = batch.head_header()?;
			let tip = head.hash(context_id)?;
			let next_height = head
				.height
				.checked_add(1)
				.ok_or_else(|| Error::DataOverflow("preflight height".into()))?;
			self.rewind_and_apply_header_fork(&head, headers, batch)?;
			let mut response = MempoolAcceptResponse::new(request, tip, head.height);
			if let Some(expected) = request.expected_tip {
				let on_chain = match batch.get_block_header(&expected) {
					Ok(anchor) if anchor.height <= head.height => {
						headers.get_header_hash_by_height_in_batch(anchor.height)? == Some(expected)
					}
					Ok(_) => false,
					Err(err) if err.store_error_is_not_found() => false,
					Err(err) => return Err(err.into()),
				};
				if !on_chain {
					response.reject(
						"tip",
						"Requested anchor is not on the current body chain".into(),
					);
					return Ok(response);
				}
			}
			if !batch.is_kernel_pos_index_complete()? {
				return Err(Error::KernelPosIndexIncomplete);
			}
			let utxo = body.utxo_view_in_batch(headers);
			#[cfg(test)]
			tests::pause_snapshot_if_requested();
			let mut dependencies = PreflightDependencies::default();
			let empty_pool = PreflightPoolState::default();
			for (index, (request, tx)) in request.transactions.iter().zip(&transactions).enumerate()
			{
				let result = &mut response.transactions[index];
				// Check mined kernels before any balance, UTXO or replay checks.
				// The full kernel index has no replay-window age limit.
				let mut already_confirmed = false;
				for kernel in &request.kernels {
					if let Some(excess) = kernel.excess {
						if batch
							.kernel_pos_iter(&excess)?
							.next()
							.transpose()?
							.is_some()
						{
							already_confirmed = true;
							break;
						}
					}
				}
				if already_confirmed {
					result.reject(
						"already_confirmed",
						"Transaction kernel already confirmed on the current chain".into(),
					);
					continue;
				}
				let pool = pool_state.get(index).unwrap_or(&empty_pool);
				result.already_known = pool.already_known;
				for conflict in &pool.conflicts {
					result.reject("pool", conflict.clone());
				}
				request.check_balance(tx, secp, result);
				result.valid_from_height = tx.lock_height();
				let mut available = dependencies.check(request, result);
				// Intentionally trust pool parents' admission-time validation here.
				// Preflight does not wait for pool reconciliation or revalidate
				// pool ancestors, so a stale parent can temporarily fund a child
				// in this advisory result. Normal admission validates independently.
				available.extend_from_slice(&pool.available_inputs);
				if !request.allow_future_height && result.valid_from_height > next_height {
					result.reject(
						"height",
						format!(
							"Transaction is locked until height {}",
							result.valid_from_height
						),
					);
				}
				if request.is_complete {
					let fee = tx.fee()?;
					if fee < tx.accept_fee(context_id)? {
						result.reject("fee", "Transaction fee is below node policy".into());
					}
				}
				if head.version < mwc_core::core::HeaderVersion(4)
					&& tx.kernels().iter().any(|k| k.is_nrd())
				{
					result.reject(
						"kernels",
						"NRD kernels are not active at this height".into(),
					);
				}
				if !tx.outputs().is_empty() {
					result.record(
						"replay",
						pipe::check_against_spent_output(
							&tx.body,
							head.height,
							None,
							None,
							headers,
							batch,
						),
					);
				}
				result.record("outputs", utxo.validate_outputs(tx.outputs(), batch));
				let check_inputs = || -> Result<(), Error> {
					let mut chain_inputs = Vec::new();
					for input in &request.inputs {
						let output = if let Some(output) = available
							.iter()
							.find(|o| o.commitment() == input.commitment)
						{
							*output
						} else {
							let one =
								Inputs::CommitOnly(vec![mwc_core::core::CommitWrapper::from(
									input.commitment,
								)]);
							let outputs = utxo.validate_inputs(&one, batch)?;
							let output = outputs[0].0;
							chain_inputs.push(output);
							output
						};
						if input
							.features
							.is_some_and(|features| features != output.features)
						{
							return Err(Error::InputMismatch(input.commitment));
						}
					}
					let inputs = Inputs::from_output_identifiers(context_id, &chain_inputs)?;
					utxo.verify_coinbase_maturity(context_id, &inputs, next_height, batch)
				};
				match check_inputs() {
					Err(Error::AlreadySpent(commitment)) => result.reject(
						"input_missing",
						format!("Input is not unspent: {:?}", commitment),
					),
					result_inputs => result.record("inputs", result_inputs),
				}
				dependencies.remember(request, result);
			}
			Ok(response.finish())
		})
	}

	/// Whether any transaction kernel is already mined on the current body chain.
	/// Read the full kernel index in one chain snapshot, without an age limit.
	pub fn has_mined_kernel(&self, tx: &Transaction) -> Result<bool, Error> {
		self.with_chain_read(|_, _| {
			let batch = self.store.batch_read()?;
			if !batch.is_kernel_pos_index_complete()? {
				return Err(Error::KernelPosIndexIncomplete);
			}
			for kernel in tx.kernels() {
				if batch
					.kernel_pos_iter(&kernel.excess)?
					.next()
					.transpose()?
					.is_some()
				{
					return Ok(true);
				}
			}
			Ok(false)
		})
	}

	/// Validate the tx against the current UTXO set and recent kernels (NRD relative lock heights).
	pub fn validate_tx(&self, tx: &Transaction) -> Result<(), Error> {
		self.validate_tx_against_utxo(tx)?;
		self.validate_tx_kernels(tx)?;
		Ok(())
	}

	/// Validate candidate outputs against the current UTXO set without checking
	/// transaction inputs or kernels.
	pub fn validate_outputs(&self, outputs: &[Output]) -> Result<(), Error> {
		self.with_chain_read(|header_pmmr, txhashset| {
			txhashset::utxo_view(header_pmmr, txhashset, |utxo, batch| {
				utxo.validate_outputs(outputs, batch)
			})
		})
	}

	/// Validates NRD relative height locks against "recent" kernel history.
	/// Applies the kernels to the current kernel MMR in a temporary extension.
	/// The extension and the db batch are discarded.
	/// The batch ensures duplicate NRD kernels within the tx are handled correctly.
	fn validate_tx_kernels(&self, tx: &Transaction) -> Result<(), Error> {
		let has_nrd_kernel = tx.kernels().iter().any(|k| match k.features {
			KernelFeatures::NoRecentDuplicate { .. } => true,
			_ => false,
		});
		if !has_nrd_kernel {
			return Ok(());
		}

		let mut header_pmmr = self.header_pmmr.write();
		let mut txhashset = self.txhashset.write();

		txhashset::extending_with_rollback(
			self.store.get_context_id(),
			&mut header_pmmr,
			&mut txhashset,
			|ext, batch| {
				let head = batch.head()?;
				let next_block_height = head.height.checked_add(1).ok_or_else(|| {
					Error::DataOverflow(format!(
						"Chain::validate_tx_kernels, head.height={}",
						head.height
					))
				})?;
				ext.extension
					.apply_kernels(tx.kernels(), next_block_height, batch, false)
			},
		)
	}

	fn validate_tx_against_utxo(
		&self,
		tx: &Transaction,
	) -> Result<Vec<(OutputIdentifier, CommitPos)>, Error> {
		self.with_chain_read(|header_pmmr, txhashset| {
			txhashset::utxo_view(header_pmmr, txhashset, |utxo, batch| {
				utxo.validate_tx(tx, batch)
			})
		})
	}

	/// Validates inputs against the current utxo.
	/// Each input must spend an unspent output.
	/// Returns the vec of output identifiers and their pos of the outputs
	/// that would be spent by the inputs.
	pub fn validate_inputs(
		&self,
		inputs: &Inputs,
	) -> Result<Vec<(OutputIdentifier, CommitPos)>, Error> {
		self.with_chain_read(|header_pmmr, txhashset| {
			txhashset::utxo_view(header_pmmr, txhashset, |utxo, batch| {
				utxo.validate_inputs(inputs, batch)
			})
		})
	}

	fn next_block_height(&self) -> Result<u64, Error> {
		let bh = self.head_header()?;
		bh.height.checked_add(1).ok_or_else(|| {
			Error::DataOverflow(format!("Chain::next_block_height, bh.height={}", bh.height))
		})
	}

	/// Verify we are not attempting to spend a coinbase output
	/// that has not yet sufficiently matured.
	pub fn verify_coinbase_maturity(&self, inputs: &Inputs) -> Result<(), Error> {
		self.with_chain_read(|header_pmmr, txhashset| {
			txhashset::utxo_view(header_pmmr, txhashset, |utxo, batch| {
				let head = batch
					.head()
					.map_err(|e| Error::StoreErr(e, "coinbase maturity head".to_owned()))?;
				let height = head.height.checked_add(1).ok_or_else(|| {
					Error::DataOverflow(format!(
						"Chain::verify_coinbase_maturity, head.height={}",
						head.height
					))
				})?;
				utxo.verify_coinbase_maturity(self.store.get_context_id(), inputs, height, batch)?;
				Ok(())
			})
		})
	}

	/// Verify that the tx has a lock_height that is less than or equal to
	/// the height of the next block.
	pub fn verify_tx_lock_height(&self, tx: &Transaction) -> Result<(), Error> {
		let height = self.next_block_height()?;
		if tx.lock_height() <= height {
			Ok(())
		} else {
			Err(Error::TxLockHeight)
		}
	}

	/// replay attack  check
	/// when the pipe adds the block the chain, it will also do this check based on the block headerversion
	/// (need to be version 3 or bigger)
	/// Do we need to do the check here? we are doing check for every tx regardless of the kernel version.
	pub fn replay_attack_check(&self, tx: &Transaction) -> Result<(), Error> {
		let mut header_pmmr = self.header_pmmr.write();

		let batch_read = self.store.batch_read()?;
		batch_read.check_body_ready()?;
		txhashset::header_extending_readonly(&mut header_pmmr, batch_read, |ext, batch| {
			let body_header = batch.head_header()?;
			self.rewind_and_apply_header_fork(&body_header, ext, batch)?;
			pipe::check_against_spent_output(&tx.body, body_header.height, None, None, ext, batch)?;
			Ok(())
		})
	}

	/// Validate the current chain state.
	/// Explicit API requests rerun the selected txhashset checks.
	pub fn validate(&self, secp: &Secp256k1, fast_validation: bool) -> Result<(), Error> {
		let mut header_pmmr = self.header_pmmr.write();
		let mut txhashset = self.txhashset.write();

		crate::validation::reset_txhashset(self.get_context_id(), fast_validation);
		// We want to lock first and read the header next. Otherwise after the lock header might be different
		let header = self.store.head_header()?;

		// Now create an extension from the txhashset and validate against the
		// latest block header. Rewind the extension to the specified header to
		// ensure the view is consistent.
		txhashset::extending_with_rollback(
			self.store.get_context_id(),
			&mut header_pmmr,
			&mut txhashset,
			|ext, batch| {
				self.rewind_and_apply_fork(secp, &header, ext, batch)?;
				ext.extension.validate_in_batch(
					&self.genesis.header,
					fast_validation,
					None,
					&header,
					None,
					secp,
				)?;
				Ok(())
			},
		)
	}

	/// Sets prev_root on a brand new block header by applying the previous header to the header MMR.
	pub fn set_prev_root_only(&self, header: &mut BlockHeader) -> Result<(), Error> {
		let prev_root = {
			let mut header_pmmr = self.header_pmmr.write();

			let batch_read = self.store.batch_read()?;
			txhashset::header_extending_readonly(&mut header_pmmr, batch_read, |ext, batch| {
				let prev_header = crate::checked_previous_header(
					self.store.get_context_id(),
					header,
					&mut HashSet::new(),
					"set_prev_root_only predecessor",
					|hash| batch.get_block_header(hash),
				)?;
				self.rewind_and_apply_header_fork(&prev_header, ext, batch)?;
				ext.root_in_batch()
			})
		}?;

		// Set the prev_root on the header.
		header.prev_root = prev_root;

		Ok(())
	}

	/// Sets the txhashset roots on a brand new block by applying the block on
	/// the current txhashset state.
	pub fn set_txhashset_roots(&self, secp: &Secp256k1, b: &mut Block) -> Result<(), Error> {
		let (prev_root, roots, sizes) = {
			let mut header_pmmr = self.header_pmmr.write();
			let mut txhashset = self.txhashset.write();

			txhashset::extending_with_rollback(
				self.store.get_context_id(),
				&mut header_pmmr,
				&mut txhashset,
				|ext, batch| {
					let previous_header = crate::checked_previous_header(
						self.store.get_context_id(),
						&b.header,
						&mut HashSet::new(),
						"set_txhashset_roots predecessor",
						|hash| batch.get_block_header(hash),
					)?;
					self.rewind_and_apply_fork(secp, &previous_header, ext, batch)?;

					// rewind_and_apply_fork checks roots and sizes only for blocks
					// it reapplies. If the parent is already on the body chain, the rewind
					// only truncates to the positions in its header. Verify the parent state
					// before deriving new consensus roots.
					ext.extension.validate_roots_in_batch(&previous_header)?;
					ext.extension.validate_sizes_in_batch(&previous_header)?;

					let extension = &mut ext.extension;
					let header_extension = &mut ext.header_extension;

					// Retrieve the header root before we apply the new block
					let prev_root = header_extension.root_in_batch()?;

					// Apply the latest block to the chain state via the extension.
					extension.apply_block(b, header_extension, batch)?;

					Ok((
						prev_root,
						extension.roots_in_batch()?,
						extension.sizes_in_batch(),
					))
				},
			)
		}?;

		// Set the output and kernel MMR sizes.
		// Note: We need to do this *before* calculating the roots as the output_root
		// depends on the output_mmr_size
		{
			// Carefully destructure these correctly...
			let (output_mmr_size, _, kernel_mmr_size) = sizes;
			b.header.output_mmr_size = output_mmr_size;
			b.header.kernel_mmr_size = kernel_mmr_size;
		}

		// Set the prev_root on the header.
		b.header.prev_root = prev_root;

		// Set the output, rangeproof and kernel MMR roots.
		b.header.output_root = roots.output_root;
		b.header.range_proof_root = roots.rproof_root;
		b.header.kernel_root = roots.kernel_root;

		Ok(())
	}

	/// Return a Merkle proof for the given unspent output against the current
	/// output PMMR state.
	///
	/// Historical/origin-header proofs are intentionally not supported. PMMR
	/// compaction preserves the roots needed for proofs at the current MMR size,
	/// but may roll an old peak into a larger pruned-subtree root. Supporting
	/// arbitrary old headers would therefore require retaining additional state
	/// for every historical header. Callers must verify the returned proof against
	/// an output root whose MMR size equals `proof.mmr_size`, normally the current
	/// head observed for this request.
	pub fn get_merkle_proof<T: AsRef<OutputIdentifier>>(
		&self,
		out_id: T,
	) -> Result<MerkleProof, Error> {
		let out_id = out_id.as_ref();
		let commit = out_id.commitment();
		self.with_output_read_snapshot(|snapshot| {
			let context_id = snapshot.get_context_id();
			let Some((stored_out, pos)) =
				snapshot.txhashset.lookup_unspent(commit, snapshot.batch)?
			else {
				return Err(Error::OutputSpent);
			};
			if !ser::hashes_equal(context_id, &stored_out, out_id)? {
				return Err(Error::TxHashSetErr(format!(
					"unspent output identifier mismatch for commitment {}",
					commit.to_hex()
				)));
			}
			snapshot.get_merkle_proof_in_batch(&stored_out, pos)
		})
	}

	/// Return a Merkle proof valid for the current output PMMR state for a
	/// commitment looked up through the output-position index.
	///
	/// This is the commitment-only variant used by the legacy txhashset API. It
	/// has the same current-state-only contract as [`Chain::get_merkle_proof`].
	pub fn get_merkle_proof_for_pos(&self, commit: Commitment) -> Result<MerkleProof, Error> {
		self.with_chain_read(|_, txhashset| txhashset.merkle_proof(commit))
	}

	/// Rewind and apply fork with the chain specific header validation (denylist) rules.
	/// If we rewind and re-apply a "denied" block then validation will fail.
	fn rewind_and_apply_fork(
		&self,
		secp: &Secp256k1,
		header: &BlockHeader,
		ext: &mut ExtensionPair,
		batch: &Batch,
	) -> Result<BlockHeader, Error> {
		let (header, _) =
			pipe::rewind_and_apply_fork(self.store.get_context_id(), header, ext, batch, secp)?;
		Ok(header)
	}

	/// Rewind and apply fork with the chain specific header validation (denylist) rules.
	/// If we rewind and re-apply a "denied" header then validation will fail.
	fn rewind_and_apply_header_fork(
		&self,
		header: &BlockHeader,
		ext: &mut HeaderExtension,
		batch: &Batch,
	) -> Result<(), Error> {
		pipe::rewind_and_apply_header_fork(self.store.get_context_id(), header, ext, batch)
	}

	/// Cache each archive independently so alternating requests do not repeatedly
	/// rebuild its bitmap. Validate peer requests before calling this.
	pub fn segmenter(&self, archive: PibdArchive) -> Result<Segmenter, Error> {
		let slot = match archive {
			PibdArchive::Current => &self.pibd_segmenter_current,
			PibdArchive::Legacy => &self.pibd_segmenter_legacy,
		};
		loop {
			let archive_header = self.txhashset_archive_header(archive)?;

			if let Some(x) = slot.read().as_ref() {
				if x.header() == &archive_header && x.is_current() {
					return Ok(x.clone());
				}
			}

			// We have no current cached segmenter. Take the write lock before
			// initializing so concurrent callers do not all run the expensive path.
			let mut cache = slot.write();
			if let Some(x) = cache.as_ref() {
				if x.header() == &archive_header && x.is_current() {
					return Ok(x.clone());
				}
			}

			let segmenter = self.init_segmenter(archive, &archive_header)?;
			if !segmenter.is_current() || self.txhashset_archive_header(archive)? != archive_header
			{
				drop(cache);
				continue;
			}

			*cache = Some(segmenter.clone());
			// Close the window between construction and cache publication. An old
			// entry is harmless because Segmenter also guards every data method,
			// but remove it eagerly so the next request rebuilds immediately.
			if !segmenter.is_current() {
				*cache = None;
				drop(cache);
				continue;
			}
			return Ok(segmenter);
		}
	}

	/// Root hash for the header hashes MMR at the provided txhashset archive header.
	pub fn header_hashes_root(&self, header: &BlockHeader) -> Result<Hash, Error> {
		let context_id = self.store.get_context_id();
		let header_hash = header.hash(context_id)?;
		self.with_header_read(|header_pmmr, _| {
			let current_header_hash = header_pmmr.get_header_hash_by_height(header.height)?;
			if current_header_hash != header_hash {
				return Err(Error::ChainInSyncing(format!(
					"archive header {} at {} no longer matches current header {}",
					header_hash, header.height, current_header_hash
				)));
			}

			let mut segm_header_pmmr_backend: VecBackend<Hash> = VecBackend::new(context_id);
			let mut segm_header_pmmr = PMMR::new(&mut segm_header_pmmr_backend);
			let hash_num = txhashset::calc_header_hashes_from_target_height(header.height);
			for i in 0..hash_num {
				let data = header_pmmr
					.get_header_hash_by_height(i * HEADERS_PER_BATCH as u64)
					.map_err(|e| {
						Error::Other(format!(
							"header_hashes_root internal error, header data is expected below horizon, {}",
							e
						))
					})?;
				segm_header_pmmr.push(&data).map_err(|s| {
					Error::SyncError(format!("Unable to create Headers hash MMR, {}", s))
				})?;
			}
			Ok(segm_header_pmmr.root()?)
		})
	}

	/// Build the cached archive bitmap and header hashes from one committed snapshot.
	fn init_segmenter(
		&self,
		archive: PibdArchive,
		header: &BlockHeader,
	) -> Result<Segmenter, Error> {
		let now = Instant::now();
		let context_id = self.store.get_context_id();
		let header_hash = header.hash(context_id)?;
		debug!(
			"init_segmenter: initializing new segmenter for {} at {}",
			header_hash, header.height
		);

		let (bitmap_snapshot, segm_header_pmmr_backend, state_generation) = {
			// A header-only rewind in `rewind_bad_block` advances the generation
			// under the header write lock without locking the txhashset. Hold the
			// read lock to avoid pairing an old snapshot with the new generation.
			let (batch, state_generation) = {
				let _headers = self.header_pmmr.read();
				(
					self.store.batch_read()?,
					self.pibd_state_generation.load(Ordering::SeqCst),
				)
			};
			batch.check_body_ready()?;

			#[cfg(test)]
			tests::pause_snapshot_if_requested();

			let header_pmmr = HeaderPMMR::from_batch(&batch)?;
			let txhashset = TxHashSetTrees::from_batch(&batch, self.store.clone())?;

			// `last_block_h` is the authoritative HEAD selector. Rebuild the
			// redundant Tip fields from its selected header in one DB snapshot
			// before deriving the archive period. In particular, a stale cached
			// height must not make an older, otherwise valid archive acceptable.
			let archive_height = {
				let persisted_body_head = batch
					.head()
					.map_err(|e| Error::StoreErr(e, "init_segmenter HEAD".to_owned()))?;
				let (_, canonical_body_head) =
					canonical_tip_header("init_segmenter HEAD", &persisted_body_head, &batch)?;
				archive.height(context_id, canonical_body_head.height)
			};
			if header.height != archive_height {
				return Err(Error::ChainInSyncing(format!(
					"archive header {} at {} no longer matches current archive height {}",
					header_hash, header.height, archive_height
				)));
			}

			let current_header_hash = header_pmmr.get_header_hash_by_height(archive_height)?;
			if current_header_hash != header_hash {
				return Err(Error::ChainInSyncing(format!(
					"archive header {} at {} no longer matches current header {}",
					header_hash, header.height, current_header_hash
				)));
			}
			let local_output_mmr_size = txhashset.output_mmr_size()?;
			let local_kernel_mmr_size = txhashset.kernel_mmr_size()?;
			let local_rangeproof_mmr_size = txhashset.rangeproof_mmr_size()?;

			if header.output_mmr_size > local_output_mmr_size
				|| header.kernel_mmr_size > local_kernel_mmr_size
				|| header.output_mmr_size > local_rangeproof_mmr_size
			{
				return Err(Error::ChainInSyncing(format!(
					"Header expected mmr size: output:{} kernel:{}.  Chains mmr size: output:{} kernel:{} rangeproof:{}",
					header.output_mmr_size,
					header.kernel_mmr_size,
					local_output_mmr_size,
					local_kernel_mmr_size,
					local_rangeproof_mmr_size
				)));
			}

			// Creating headers hashes PIBD data. With that we can download headers in parallel.
			let mut segm_header_pmmr_backend: VecBackend<Hash> = VecBackend::new(context_id);
			{
				let mut segm_header_pmmr = PMMR::new(&mut segm_header_pmmr_backend);

				let hash_num = txhashset::calc_header_hashes_from_target_height(header.height);
				for i in 0..hash_num {
					let data = header_pmmr
						.get_header_hash_by_height(i * HEADERS_PER_BATCH as u64)
						.map_err(|e| {
							Error::Other(format!(
								"init_segmenter internal error, header data is expected below horizon, {}",
								e
							))
						})?;
					segm_header_pmmr.push(&data).map_err(|s| {
						Error::SyncError(format!("Unable to create Headers hash MMR, {}", s))
					})?;
				}
			}

			let output_pmmr = txhashset.output_pmmr_at(header);
			let output_pmmr_root = output_pmmr
				.root()
				.map_err(|e| Error::Other(format!("Invalid output_pmmr, {}", e)))?;
			if header.output_root != output_pmmr_root {
				return Err(Error::InvalidRoot("output PMMR root mismatch".into()));
			}

			let rangeproof_pmmr = txhashset.rangeproof_pmmr_at(header);
			let rangeproof_pmmr_root = rangeproof_pmmr
				.root()
				.map_err(|e| Error::Other(format!("Invalid rangeproof_pmmr, {}", e)))?;
			if header.range_proof_root != rangeproof_pmmr_root {
				return Err(Error::InvalidRoot("rangeproof PMMR root mismatch".into()));
			}

			let kernel_pmmr = txhashset.kernel_pmmr_at(header);
			let kernel_pmmr_root = kernel_pmmr
				.root()
				.map_err(|e| Error::Other(format!("Invalid kernel_pmmr, {}", e)))?;
			if header.kernel_root != kernel_pmmr_root {
				return Err(Error::InvalidRoot("kernel PMMR root mismatch".into()));
			}

			let bitmap_snapshot = txhashset.archive_bitmap_in_batch(header, &batch)?;
			(bitmap_snapshot, segm_header_pmmr_backend, state_generation)
		};

		debug!("init_segmenter: done, took {}ms", now.elapsed().as_millis());

		Segmenter::new_guarded(
			Arc::new(RecursiveRwLock::new(segm_header_pmmr_backend)),
			self.txhashset.clone(),
			bitmap_snapshot,
			header.clone(),
			self.pibd_state_generation.clone(),
			state_generation,
		)
	}

	/// Start a new PIBD import. Keep the selected headers and replace the body
	/// with genesis before accepting the first segment.
	pub fn init_desegmenter(
		&self,
		archive_header_height: u64,
		bitmap_root_hash: Hash,
	) -> Result<Desegmenter, Error> {
		let archive_header = self.get_header_by_height(archive_header_height)?;
		let mut header_pmmr = self.header_pmmr.write();
		let mut trees = self.txhashset.write();
		let mut batch = self.store.batch_write()?;
		HeaderPMMR::from_batch(&batch)?
			.authenticate_header_at_height(archive_header_height, &archive_header)?;
		self.advance_pibd_state_generation()?;
		let session = Desegmenter::new_guarded(
			self.txhashset.clone(),
			self.header_pmmr.clone(),
			archive_header,
			bitmap_root_hash,
			self.genesis.header.clone(),
			self.store.clone(),
			self.pibd_state_generation.clone(),
			self.pibd_state_generation.load(Ordering::SeqCst),
		)?;
		initialize_body(
			&self.genesis,
			&mut header_pmmr,
			&mut trees,
			&mut batch,
			&Secp256k1::with_caps(ContextFlag::Commit)?,
		)?;
		batch.save_body_tail(&Tip::try_from_header(&self.genesis.header)?)?;
		batch.set_bool_flag(store::PIBD_IN_PROGRESS, true)?;
		batch.commit()?;
		Ok(session)
	}

	/// Resolve a supported snapshot against the canonical body head.
	pub fn txhashset_archive_header(&self, archive: PibdArchive) -> Result<BlockHeader, Error> {
		let context_id = self.store.get_context_id();
		// Derive the archive period from the header selected by HEAD rather than
		// trusting its redundant cached height. Keep the selector and selected
		// header in one MDBX snapshot.
		let body_head = {
			let batch = self.store.batch_read()?;
			let persisted_body_head = batch
				.head()
				.map_err(|e| Error::StoreErr(e, "txhashset archive HEAD".to_owned()))?;
			let (_, canonical_body_head) =
				canonical_tip_header("txhashset archive HEAD", &persisted_body_head, &batch)?;
			canonical_body_head
		};
		let txhashset_height = archive.height(context_id, body_head.height);

		debug!(
			"txhashset_archive_header: body_head - {}, {}, txhashset height - {}",
			body_head.last_block_h, body_head.height, txhashset_height,
		);

		let archive_header = self.get_header_by_height(txhashset_height)?;
		if !self.is_on_body_chain(&archive_header, body_head.clone())? {
			return Err(Error::ChainInSyncing(format!(
				"archive header {} at {} is not on body chain ending at {} at {}",
				archive_header.hash(context_id)?,
				archive_header.height,
				body_head.last_block_h,
				body_head.height,
			)));
		}

		Ok(archive_header)
	}

	/// Return the Block Header at the txhashset horizon, considering only the
	/// contents of the header PMMR
	pub fn txhashset_archive_header_header_only(
		&self,
		archive: PibdArchive,
	) -> Result<BlockHeader, Error> {
		let header_head = self.header_head()?;
		let txhashset_height = archive.height(self.store.get_context_id(), header_head.height);
		self.get_header_by_height(txhashset_height)
	}

	/// Finds the "fork point" where header chain diverges from full block chain.
	/// If we are syncing this will correspond to the last full block where
	/// the next header is known but we do not yet have the full block.
	/// i.e. This is the last known full block and all subsequent blocks are missing.
	pub fn fork_point(&self) -> Result<BlockHeader, Error> {
		self.with_header_read(|header_pmmr, batch| {
			let context_id = self.store.get_context_id();
			let stored_body_head = batch.head()?;
			let stored_header_head = batch.header_head()?;
			// Verify the header stored under the HEAD selector hashes back to it,
			// and rebuild the Tip from the header so `height` is not a stale cache.
			let (mut current, _) = canonical_tip_header("HEAD", &stored_body_head, batch)?;
			// Header-chain membership is bounded by HEADER_HEAD, not the body HEAD.
			// A higher-work header fork may legitimately end below the body HEAD.
			let (_, header_head) = canonical_tip_header("HEADER_HEAD", &stored_header_head, batch)?;
			let mut visited = HashSet::new();
			while !self.is_on_current_chain_in_batch(
				header_pmmr,
				Tip::try_from_header(&current)?,
				header_head,
			)? {
				current = crate::checked_previous_header(
					context_id,
					&current,
					&mut visited,
					"fork_point body ancestry",
					|hash| batch.get_block_header(hash),
				)?;
			}
			Ok(current)
		})
	}

	/// Specific tmp dir.
	/// Normally it's ~/.mwc/main/tmp for mainnet
	/// or ~/.mwc/floo/tmp for floonet
	pub fn get_tmp_dir(&self) -> PathBuf {
		let mut tmp_dir = PathBuf::from(self.db_root.clone());
		tmp_dir = match tmp_dir.parent() {
			Some(parent) => parent.to_path_buf(),
			None => tmp_dir,
		};
		tmp_dir.push("tmp");
		tmp_dir
	}

	fn validate_tmpfile_name(tmpfile_name: &str) -> Result<(), Error> {
		if tmpfile_name.is_empty() || tmpfile_name.contains('/') || tmpfile_name.contains('\\') {
			return Err(Error::Other(format!(
				"Invalid tmp file name: {}",
				tmpfile_name
			)));
		}

		let mut components = Path::new(tmpfile_name).components();
		match (components.next(), components.next()) {
			(Some(Component::Normal(_)), None) => Ok(()),
			_ => Err(Error::Other(format!(
				"Invalid tmp file name: {}",
				tmpfile_name
			))),
		}
	}

	/// Get a tmp file path in above specific tmp dir (create tmp dir if not exist)
	/// Delete file if tmp file already exists
	pub fn get_tmpfile_pathname(&self, tmpfile_name: String) -> Result<PathBuf, Error> {
		Self::validate_tmpfile_name(&tmpfile_name)?;

		let mut tmp = self.get_tmp_dir();
		mwc_util::file::ensure_owner_only_dir_all(&tmp)?;
		tmp.push(tmpfile_name);
		match fs::remove_file(&tmp) {
			Ok(()) => {}
			Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
			Err(e) => return Err(e.into()),
		}
		Ok(tmp)
	}

	/// Cleanup old blocks from the db.
	/// Determine the cutoff height from the horizon and the current block height.
	/// *Only* runs if we are not in archive mode.
	fn remove_historical_blocks(
		&self,
		new_tail: &BlockHeader,
		stop_state: &StopState,
	) -> Result<(), Error> {
		if self.archive_mode() {
			return Ok(());
		}
		if stop_state.is_stopped() {
			return Err(Error::Stopped);
		}

		debug!(
			"remove_historical_blocks: new_tail height: {}",
			new_tail.height
		);

		let hashes_to_delete = {
			let batch = self.store.batch_read()?;
			let mut hashes_to_delete: Vec<(Hash, u64)> = Vec::new();
			let context_id = self.store.get_context_id();
			// Remove old blocks (including short lived fork blocks) which height < tail.height
			for block in batch.blocks_iter()? {
				if stop_state.is_stopped() {
					return Err(Error::Stopped);
				}
				let block = block?;
				let block_hash = block.hash(context_id)?;
				let expected_header = batch.get_block_header(&block_hash).map_err(|e| {
					Error::StoreErr(
						e,
						format!("historical block cleanup load header {}", block_hash),
					)
				})?;
				if block.header != expected_header {
					return Err(Error::InvalidPersistedChainState(format!(
						"historical block cleanup full block {} does not exactly match its separately stored header",
						block_hash
					)));
				}
				if block.header.height < new_tail.height {
					hashes_to_delete.push((block_hash, block.header.height));
				}
			}
			hashes_to_delete
		};
		let mut count = 0;
		for hashes in hashes_to_delete.chunks(HISTORICAL_BLOCK_DELETE_CHUNK) {
			if stop_state.is_stopped() {
				return Err(Error::Stopped);
			}
			let batch = self.store.batch_write()?;
			// Re-read BODY_TAIL in the same transaction as the deletes. A
			// concurrent reset_pibd_chain / reset_chain_head_to_genesis may
			// have lowered the tail to genesis and recreated blocks below our
			// stale cutoff; those blocks are required chain state again and
			// must not be deleted.
			let stored_current_tail = batch
				.tail()
				.map_err(|e| Error::StoreErr(e, "historical block cleanup load tail".to_owned()))?;
			let (current_tail_header, current_tail) = canonical_tip_header(
				"historical block cleanup BODY_TAIL",
				&stored_current_tail,
				&batch,
			)?;
			if current_tail.height < new_tail.height {
				// Tail moved backward under us (chain reset). The cutoff this
				// cleanup was started with is void; abort and let a later
				// compaction re-derive a correct one.
				return Err(Error::InvalidPersistedChainState(format!(
					"historical block cleanup tail moved backward: started at {}, now {}",
					new_tail.height, current_tail.height
				)));
			}
			let new_tail_on_current_chain = body_chain_ancestor_at_height(
				self.store.get_context_id(),
				&batch,
				&current_tail_header,
				new_tail.height,
				"historical block cleanup BODY_TAIL ancestry",
			)?;
			if new_tail_on_current_chain != *new_tail {
				return Err(Error::InvalidPersistedChainState(format!(
					"historical block cleanup cutoff {} at height {} is not an ancestor of current BODY_TAIL {} at height {}",
					new_tail.hash(self.store.get_context_id())?,
					new_tail.height,
					current_tail.last_block_h,
					current_tail.height
				)));
			}
			for (hash, height) in hashes {
				if stop_state.is_stopped() {
					return Err(Error::Stopped);
				}
				// Skip candidates no longer below the current tail.
				if *height >= current_tail.height {
					continue;
				}
				// The full block may already have been removed after the read
				// pass. Only that initial absence is benign; failures after
				// loading the block, such as a missing separately stored
				// header, must abort. Note the reverse direction — a block
				// recreated by a concurrent reset — is not benign either and
				// is handled by the tail revalidation above.
				if batch.delete_block_if_exists(hash)? {
					count += 1;
				}
			}
			if stop_state.is_stopped() {
				return Err(Error::Stopped);
			}
			batch.commit()?;
		}
		debug!(
			"remove_historical_blocks: removed {} blocks in chunks of {}. tail height: {}",
			count, HISTORICAL_BLOCK_DELETE_CHUNK, new_tail.height
		);
		Ok(())
	}

	fn compact_eligibility_for_heights(
		context_id: u32,
		tail_height: u64,
		head_height: u64,
	) -> Result<(bool, u64), Error> {
		let horizon = u64::from(global::cut_through_horizon(context_id));
		let threshold = horizon + horizon / 10;
		let next_compact = tail_height.checked_add(threshold).ok_or_else(|| {
			Error::DataOverflow(format!(
				"compact eligibility height overflow: tail_height={}, threshold={}",
				tail_height, threshold
			))
		})?;
		Ok((next_compact <= head_height, next_compact))
	}

	fn validate_compact_tail_ancestry(
		context_id: u32,
		batch: &Batch<'_>,
		body_chain_anchor: &BlockHeader,
		body_tail_header: &BlockHeader,
		body_tail: &Tip,
		operation: &str,
	) -> Result<(), Error> {
		let tail_on_body_chain = body_chain_ancestor_at_height(
			context_id,
			batch,
			body_chain_anchor,
			body_tail.height,
			operation,
		)?;
		if tail_on_body_chain != *body_tail_header {
			return Err(Error::InvalidPersistedChainState(format!(
				"{} BODY_TAIL {} at height {} is not on the durable body chain",
				operation, body_tail.last_block_h, body_tail.height
			)));
		}
		Ok(())
	}

	fn compact_eligibility(&self) -> Result<(bool, u64), Error> {
		// `last_block_h` is the authoritative selector for both tips. Derive the
		// heights from the selected headers in one snapshot instead of trusting
		// their redundant persisted height fields.
		let batch = self.store.batch_read()?;
		let stored_tail = batch
			.tail()
			.map_err(|e| Error::StoreErr(e, "compact eligibility BODY_TAIL".to_owned()))?;
		let (tail_header, tail) =
			canonical_tip_header("compact eligibility BODY_TAIL", &stored_tail, &batch)?;
		let stored_head = batch
			.head()
			.map_err(|e| Error::StoreErr(e, "compact eligibility HEAD".to_owned()))?;
		let (head_header, head) =
			canonical_tip_header("compact eligibility HEAD", &stored_head, &batch)?;
		if tail.height > head.height {
			return Err(Error::InvalidPersistedChainState(format!(
				"compact eligibility BODY_TAIL height {} is above HEAD height {}",
				tail.height, head.height
			)));
		}
		let context_id = self.store.get_context_id();
		let eligibility =
			Self::compact_eligibility_for_heights(context_id, tail.height, head.height)?;
		// If compaction is skipped, no later planning pass will authenticate the
		// relationship between these individually valid selectors. The ineligible
		// interval is bounded by the compact threshold, so this traversal is short.
		if !eligibility.0 {
			Self::validate_compact_tail_ancestry(
				context_id,
				&batch,
				&head_header,
				&tail_header,
				&tail,
				"compact eligibility",
			)?;
		}
		Ok(eligibility)
	}

	/// Triggers chain compaction.
	///
	/// * compacts the txhashset based on current prune_list
	/// * removes historical blocks and associated data from the db (unless archive mode)
	///
	pub fn compact(&self, stop_state: Arc<StopState>) -> Result<(), Error> {
		if stop_state.is_stopped() {
			return Err(Error::Stopped);
		}
		// A node may be restarted multiple times in a short period of time.
		// We compact at most once per 60 blocks in this situation by comparing
		// current "head" and "tail" height to our cut-through horizon and
		// allowing an additional 60 blocks in height before allowing a further compaction.
		let (should_compact, next_compact) = self.compact_eligibility()?;
		if !should_compact {
			debug!(
				"compact: skipping startup compaction (next at {})",
				next_compact
			);
			return Ok(());
		}

		let context_id = self.store.get_context_id();

		let cleanup_tail = {
			// Take a write lock on the txhashet and start a new writeable db batch.
			let _header_guard = self.header_pmmr.read();
			let mut txhashset = self.txhashset.write();
			if stop_state.is_stopped() {
				return Err(Error::Stopped);
			}
			let batch = self.store.batch_write()?;
			batch.check_body_ready()?;
			let stored_body_head = batch.head()?;
			let (body_head_header, body_head) =
				canonical_tip_header("compact HEAD", &stored_body_head, &batch)?;
			let stored_header_head = batch.header_head()?;
			canonical_tip_header("compact HEADER_HEAD", &stored_header_head, &batch)?;
			let stored_body_tail = batch.tail()?;
			let (body_tail_header, body_tail) =
				canonical_tip_header("compact BODY_TAIL", &stored_body_tail, &batch)?;

			if body_tail.height > body_head.height {
				return Err(Error::InvalidPersistedChainState(format!(
					"compact BODY_TAIL height {} is above HEAD height {}",
					body_tail.height, body_head.height
				)));
			}
			// A queued compact call may have become ineligible while waiting.
			// Repeat the decision from these canonical tips in this same snapshot.
			let (should_compact, next_compact) = Self::compact_eligibility_for_heights(
				context_id,
				body_tail.height,
				body_head.height,
			)?;
			if !should_compact {
				Self::validate_compact_tail_ancestry(
					context_id,
					&batch,
					&body_head_header,
					&body_tail_header,
					&body_tail,
					"compact queued eligibility",
				)?;
				debug!(
					"compact: skipping queued compaction (next at {})",
					next_compact
				);
				return Ok(());
			}

			let horizon_height = body_head
				.height
				.saturating_sub(global::cut_through_horizon(context_id) as u64);
			let horizon_header =
				self.body_chain_header_at_height(&batch, &body_head, horizon_height)?;
			let horizon_hash = horizon_header.hash(context_id)?;
			let header_pmmr = HeaderPMMR::from_batch(&batch)?;
			let header_pmmr_hash = header_pmmr.get_header_hash_by_height(horizon_height)?;
			if header_pmmr_hash != horizon_hash {
				return Err(Error::ChainInSyncing(format!(
					"compact horizon {} at {} is not on current header chain",
					horizon_hash, horizon_height
				)));
			}
			let body_head_hash = body_head.hash(context_id)?;
			let header_pmmr_body_hash = header_pmmr.get_header_hash_by_height(body_head.height)?;
			if header_pmmr_body_hash != body_head_hash {
				return Err(Error::ChainInSyncing(format!(
					"compact body head {} at {} is not on current header chain",
					body_head_hash, body_head.height
				)));
			}

			let target_body_tail = Tip::try_from_header(&horizon_header)?;
			if target_body_tail.height < body_tail.height {
				return Err(Error::InvalidPersistedChainState(format!(
					"compact target BODY_TAIL height {} is below current BODY_TAIL height {}",
					target_body_tail.height, body_tail.height
				)));
			}
			// The target is on the body chain and is now known to be at or above
			// BODY_TAIL, so validate the current tail by traversing only the short
			// interval between them instead of walking down from HEAD a second time.
			Self::validate_compact_tail_ancestry(
				context_id,
				&batch,
				&horizon_header,
				&body_tail_header,
				&body_tail,
				"compact BODY_TAIL ancestry",
			)?;
			crate::checked_block_for_header(
				context_id,
				&horizon_header,
				"compact target BODY_TAIL preflight",
				|hash| batch.get_block(hash),
			)?;

			txhashset.compact(&horizon_header, &batch)?;
			if stop_state.is_stopped() {
				return Err(Error::Stopped);
			}

			batch.save_body_tail(&target_body_tail)?;

			// Rebuilding discards old NRD entries until incremental pruning is available.
			txhashset.init_recent_kernel_pos_index(&batch, None, Some(stop_state.clone()))?;

			// Commit all the above db changes.
			batch.commit()?;
			Some(horizon_header)
		};

		if let Some(cleanup_tail) = cleanup_tail {
			self.remove_historical_blocks(&cleanup_tail, stop_state.as_ref())?;
		}
		Ok(())
	}

	/// Returns up to distance unpruned outputs found by scanning backward in
	/// the output sum tree. Pruned outputs do not count toward distance.
	pub fn get_last_n_output(&self, distance: u64) -> Result<Vec<(Hash, OutputIdentifier)>, Error> {
		self.with_chain_read(|_, txhashset| Ok(txhashset.last_n_output(distance)?))
	}

	/// As above, for rangeproofs.
	pub fn get_last_n_rangeproof(&self, distance: u64) -> Result<Vec<(Hash, RangeProof)>, Error> {
		self.with_chain_read(|_, txhashset| Ok(txhashset.last_n_rangeproof(distance)?))
	}

	/// As above, for kernels.
	pub fn get_last_n_kernel(&self, distance: u64) -> Result<Vec<(Hash, TxKernel)>, Error> {
		self.with_chain_read(|_, txhashset| Ok(txhashset.last_n_kernel(distance)?))
	}

	/// Return Commit's MMR position
	pub fn get_output_pos(&self, commit: &Commitment) -> Result<u64, Error> {
		self.with_chain_read(|_, txhashset| Ok(txhashset.get_output_pos(commit)?))
	}

	/// outputs by insertion index
	pub fn unspent_outputs_by_pmmr_index(
		&self,
		start_index: u64,
		max_count: u64,
		max_pmmr_index: Option<u64>,
	) -> Result<(u64, u64, Vec<Output>), Error> {
		self.with_output_read_snapshot(|snapshot| {
			snapshot.unspent_outputs_by_pmmr_index_in_batch(start_index, max_count, max_pmmr_index)
		})
	}

	/// Return unspent outputs as above, but bounded between a particular range of blocks
	pub fn block_height_range_to_pmmr_indices(
		&self,
		start_block_height: u64,
		end_block_height: Option<u64>,
	) -> Result<(u64, u64), Error> {
		self.with_header_read(|header_pmmr, batch| {
			let body_head = batch
				.head()
				.map_err(|e| Error::StoreErr(e, "block height range body head".to_owned()))?;
			let end_block_height = match end_block_height {
				Some(h) => h.min(body_head.height),
				None => body_head.height,
			};
			if start_block_height > end_block_height {
				return Err(Error::Other(format!(
					"Invalid block height range: start_block_height={} is greater than end_block_height={}",
					start_block_height, end_block_height
				)));
			}

			// Resolve bounds from the fully validated body chain. The header PMMR can
			// be ahead of, or forked away from, the body head during header-first sync.
			let start_mmr_size = if start_block_height == 0 {
				// Note PMMR are 1 based, for the first PMMR index is 1.
				1
			} else {
				let start_header = self.body_chain_header_at_height_maybe_fast(
					header_pmmr,
					batch,
					&body_head,
					start_block_height - 1,
				)?;
				start_header.output_mmr_size.checked_add(1).ok_or_else(|| {
					Error::DataOverflow(format!(
						"Chain::block_height_range_to_pmmr_indices, start_header.output_mmr_size={}",
						start_header.output_mmr_size
					))
				})?
			};
			let end_header = self.body_chain_header_at_height_maybe_fast(
				header_pmmr,
				batch,
				&body_head,
				end_block_height,
			)?;
			let end_mmr_size = end_header.output_mmr_size;
			Ok((start_mmr_size, end_mmr_size))
		})
	}

	/// Tip (head) of the block chain.
	pub fn head(&self) -> Result<Tip, Error> {
		self.store
			.head()
			.map_err(|e| Error::StoreErr(e, "chain head".to_owned()))
	}

	/// Tail of the block chain in this node after compact (cross-block cut-through)
	pub fn tail(&self) -> Result<Tip, Error> {
		self.store
			.tail()
			.map_err(|e| Error::StoreErr(e, "chain tail".to_owned()))
	}

	/// Tip (head) of the header chain.
	pub fn header_head(&self) -> Result<Tip, Error> {
		self.store
			.header_head()
			.map_err(|e| Error::StoreErr(e, "header head".to_owned()))
	}

	/// Block header for the chain head
	pub fn head_header(&self) -> Result<BlockHeader, Error> {
		self.store
			.head_header()
			.map_err(|e| Error::StoreErr(e, "chain head header".to_owned()))
	}

	/// Load a full block and require its complete header to equal `expected`.
	pub fn get_block_for_header(&self, expected: &BlockHeader) -> Result<Block, Error> {
		self.with_chain_read(|_, _| {
			let batch = self
				.store
				.batch_read()
				.map_err(|e| Error::StoreErr(e, "chain get block for header batch".to_owned()))?;
			let expected_hash = expected.hash(self.store.get_context_id())?;
			let stored_header = crate::checked_header_by_hash(
				self.store.get_context_id(),
				&expected_hash,
				"chain get block for header",
				|hash| batch.get_block_header(hash),
			)?;
			if stored_header != *expected {
				return Err(Error::InvalidPersistedChainState(format!(
					"chain get block for header stored header {} does not exactly match the requested header",
					expected_hash
				)));
			}
			crate::checked_block_for_header(
				self.store.get_context_id(),
				expected,
				"chain get block for header",
				|hash| batch.get_block(hash),
			)
		})
	}

	/// Gets the earliest stored block (tail)
	pub fn get_tail(&self) -> Result<Tip, Error> {
		self.store
			.tail()
			.map_err(|e| Error::StoreErr(e, "chain get tail".to_owned()))
	}

	/// Gets a block header by hash
	pub fn get_block_header(&self, h: &Hash) -> Result<BlockHeader, Error> {
		crate::checked_header_by_hash(self.store.get_context_id(), h, "chain get header", |hash| {
			self.store.get_block_header(hash)
		})
	}

	/// Get previous block header.
	pub fn get_previous_header(&self, header: &BlockHeader) -> Result<BlockHeader, Error> {
		self.store
			.get_previous_header(header)
			.map_err(|e| Error::StoreErr(e, "chain get previous header".to_owned()))
	}

	/// Get block_sums by header hash.
	pub fn get_block_sums(&self, h: &Hash) -> Result<BlockSums, Error> {
		self.store
			.get_block_sums(h)
			.map_err(|e| Error::StoreErr(e, "chain get block_sums".to_owned()))
	}

	/// Return the header at `height` on the body chain ending at head().
	/// Resolve the head and height together so a concurrent reorg cannot mix branches.
	pub fn get_body_header_by_height(&self, height: u64) -> Result<BlockHeader, Error> {
		self.with_output_read_snapshot(|snapshot| {
			snapshot.get_body_header_by_height_in_batch(height)
		})
	}

	/// Gets the block header selected by the header PMMR at the provided height.
	/// Note: Takes a read lock on the header_pmmr.
	///
	/// Do not add PoW verification to this request-reachable getter. Header PoW is
	/// authenticated during admission and controlled startup. Repeating
	/// Cuckoo verification per lookup would expose attacker-controlled CPU work;
	/// this method deliberately performs only cheap persisted-state consistency
	/// checks and trusts those validation boundaries.
	pub fn get_header_by_height(&self, height: u64) -> Result<BlockHeader, Error> {
		self.with_header_read(|header_pmmr, batch| {
			let hash = header_pmmr.get_header_hash_by_height(height)?;
			let header = batch
				.get_block_header(&hash)
				.map_err(|e| Error::StoreErr(e, format!("chain get header by height {}", hash)))?;
			let actual_hash = header.hash(self.store.get_context_id())?;
			if header.height != height || actual_hash != hash {
				return Err(Error::InvalidPersistedChainState(format!(
					"header PMMR entry {} at height {} resolved to header {} at height {}",
					hash, height, actual_hash, header.height
				)));
			}
			header_pmmr.authenticate_header_at_height(height, &header)?;
			Ok(header)
		})
	}

	fn set_spent_commitment_record_index_complete(
		store: &ChainStateStore,
		complete: bool,
	) -> Result<(), Error> {
		let batch = store.batch_write().map_err(|e| {
			Error::StoreErr(
				e,
				"spent commitment index completeness write batch".to_owned(),
			)
		})?;
		batch.set_spent_commitment_record_index_complete(complete)?;
		batch.commit().map_err(|e| {
			Error::StoreErr(e, "spent commitment index completeness commit".to_owned())
		})
	}

	fn clear_spent_commitment_index(store: &ChainStateStore) -> Result<(), Error> {
		loop {
			let batch = store.batch_write().map_err(|e| {
				Error::StoreErr(e, "clear spent commitment index write batch".to_owned())
			})?;
			let deleted = batch
				.clear_spent_commitment_index_chunk(SPENT_COMMITMENT_INDEX_CLEAR_CHUNK_SIZE)?;
			batch.commit().map_err(|e| {
				Error::StoreErr(e, "clear spent commitment index commit".to_owned())
			})?;
			if deleted == 0 {
				return Ok(());
			}
		}
	}

	/// Resolve the persisted body HEAD and walk its canonical ancestry to the
	/// cut-through horizon boundary. The returned headers are strictly above the
	/// boundary: rewinding to `window_start` undoes only those blocks, and PMMR
	/// compaction does not preserve leaf data spent by the boundary block itself.
	/// Callers pass the body `HEAD` selector, never `HEADER_HEAD`.
	fn canonical_body_headers_in_horizon(
		context_id: u32,
		persisted_body_head: &Tip,
		batch: &Batch<'_>,
		operation: &str,
	) -> Result<(BlockHeader, Tip, u64, Vec<BlockHeader>), Error> {
		let (mut body_head, canonical_head) =
			canonical_tip_header(operation, persisted_body_head, batch)?;
		let selected_body_head = body_head.clone();
		let window_start = canonical_head
			.height
			.saturating_sub(u64::from(global::cut_through_horizon(context_id)));

		let mut headers = Vec::new();
		let mut visited = HashSet::new();
		while body_head.height > window_start {
			let current_hash = body_head.hash(context_id)?;
			let current_height = body_head.height;
			let previous_hash = body_head.prev_hash;
			headers.push(body_head.clone());
			body_head = crate::checked_previous_header(
				context_id,
				&body_head,
				&mut visited,
				operation,
				|hash| batch.get_block_header(hash),
			)
			.map_err(|e| match e {
				Error::StoreErr(store_err, _) if store_err.store_error_is_not_found() => {
					Error::InvalidPersistedChainState(format!(
						"{}: canonical body block {} at height {} is missing predecessor {}",
						operation, current_hash, current_height, previous_hash
					))
				}
				other => other,
			})?;
		}
		Ok((selected_body_head, canonical_head, window_start, headers))
	}

	pub(crate) fn init_spent_commitment_index(
		store: &ChainStateStore,
		stop_state: Option<Arc<StopState>>,
	) -> Result<(), Error> {
		let batch = store
			.batch_read()
			.map_err(|e| Error::StoreErr(e, "spent occurrence index read batch".into()))?;
		let complete = batch.is_spent_commitment_record_index_complete()?;
		let head = match batch.head() {
			Ok(head) => head,
			Err(e) if e.store_error_is_not_found() => return Ok(()),
			Err(e) => {
				return Err(Error::StoreErr(
					e,
					"spent occurrence index read head".into(),
				));
			}
		};

		if complete {
			return Ok(());
		}

		// `last_block_h` is the authoritative body HEAD selector; use its selected
		// header rather than the redundant persisted Tip height. The same helper
		// supplies the canonical body window for the rebuild.
		let (header, canonical_head, window_start, mut canonical_headers) =
			Self::canonical_body_headers_in_horizon(
				store.get_context_id(),
				&head,
				&batch,
				"spent occurrence index HEAD",
			)?;
		if canonical_head.height != 0 {
			// PIBD only retains full bodies from BODY_TAIL onward.
			match batch.tail() {
				Ok(tail) => canonical_headers.retain(|header| header.height >= tail.height),
				Err(mwc_store::Error::NotFoundErr(_)) => {}
				Err(e) => return Err(Error::StoreErr(e, "spent index BODY_TAIL".into())),
			}
			// An incomplete index left by a crash or an older version is rebuilt
			// from retained canonical body blocks above the horizon boundary. Every
			// consumer is bounded by one cut-through horizon from the head: the replay
			// check ignores spends below half the horizon, rewinds beyond one horizon
			// are rejected with RewindBeyondHorizon, and compaction authenticates only
			// blocks in the compact window. Walking body HEAD ancestry avoids archive
			// history, pre-PIBD bodies, and retained bodies on competing forks.
			info!(
				"Rebuilding spent occurrence index from canonical body blocks at HEAD {} height {} (window start {})",
				canonical_head.last_block_h, canonical_head.height, window_start
			);
			drop(batch);
			return Self::rebuild_spent_commitment_index(
				store,
				window_start,
				canonical_headers,
				stop_state,
			);
		}

		// Genesis has no inputs, so an empty index can be established without
		// trusting any persisted spent-position cache.
		let block = crate::checked_block_for_header(
			store.get_context_id(),
			&header,
			"spent occurrence index genesis",
			|hash| batch.get_block(hash),
		)?;
		if !block.inputs().is_empty() {
			return Err(Error::InvalidPersistedChainState(
				"genesis block contains inputs while initializing spent occurrence index".into(),
			));
		}
		drop(batch);
		Self::init_empty_spent_commitment_record_index(store)
	}

	/// Rebuild the exact spent-occurrence index from canonical full blocks
	/// strictly above `window_start`.
	///
	/// `canonical_headers` is the bounded ancestry selected by the persisted body
	/// HEAD. Only those exact block hashes are loaded, so archive history at or
	/// below the horizon and retained bodies from other forks are never scanned.
	/// Each loaded body must match its separately stored canonical header. Exact output
	/// positions come from the per-block spent index cache, whose commitment
	/// multiset is cross-checked against the body inputs before use.
	///
	/// The replay check ignores spends older than half the horizon, rewinds beyond
	/// one horizon are rejected, and compaction only authenticates this body-chain
	/// window. Older and noncanonical records are therefore not rebuild inputs.
	fn rebuild_spent_commitment_index(
		store: &ChainStateStore,
		window_start: u64,
		mut canonical_headers: Vec<BlockHeader>,
		stop_state: Option<Arc<StopState>>,
	) -> Result<(), Error> {
		let now = Instant::now();
		let context_id = store.get_context_id();
		Self::set_spent_commitment_record_index_complete(store, false)?;
		Self::clear_spent_commitment_index(store)?;

		// The ancestry walk returns HEAD first. Rebuild oldest-to-newest so records
		// for a reused commitment have stable body-chain order.
		canonical_headers.reverse();
		let mut processed = 0u64;
		for chunk in canonical_headers.chunks(SPENT_COMMITMENT_INDEX_REBUILD_CHUNK_SIZE) {
			if let Some(stop_state) = stop_state.as_ref() {
				if stop_state.is_stopped() {
					return Err(Error::Stopped);
				}
			}
			if let Some(first) = chunk.first() {
				info!(
					"Building spent commitment index, processing {} canonical blocks from height {}, starting from hash {}",
					chunk.len(),
					first.height,
					first.hash(context_id)?
				);
			}
			let batch = store.batch_write().map_err(|e| {
				Error::StoreErr(e, "spent occurrence index rebuild write batch".into())
			})?;
			for header in chunk {
				if header.height <= window_start {
					return Err(Error::InvalidPersistedChainState(format!(
						"spent occurrence index rebuild: canonical header at height {} is not above window start {}",
						header.height, window_start
					)));
				}
				let block_hash = header.hash(context_id)?;
				let block = crate::checked_block_for_header(
					context_id,
					header,
					"spent occurrence index rebuild canonical body",
					|hash| batch.get_block(hash),
				)?;
				let spent = Self::load_spent_index_for_rebuild(&batch, block_hash, &block)?;
				for (commitment, position) in &spent {
					batch
						.save_spent_commitments(
							commitment,
							SpentCommitmentRecord {
								spending_block: HashHeight {
									hash: block_hash,
									height: header.height,
								},
								spent_output: *position,
							},
						)
						.map_err(|e| {
							Error::StoreErr(
								e,
								format!(
									"spent occurrence index rebuild save record for {}",
									block_hash
								),
							)
						})?;
				}
			}
			processed += chunk.len() as u64;
			batch
				.commit()
				.map_err(|e| Error::StoreErr(e, "spent occurrence index rebuild commit".into()))?;
			debug!(
				"spent occurrence index rebuild: processed {} canonical blocks",
				processed
			);
		}
		Self::set_spent_commitment_record_index_complete(store, true)?;
		info!(
			"Rebuilt spent occurrence index from {} canonical blocks above height {} in {}s",
			processed,
			window_start,
			now.elapsed().as_secs()
		);
		Ok(())
	}

	fn block_input_commitments(block: &Block) -> Vec<Commitment> {
		match block.inputs() {
			Inputs::CommitOnly(inputs) => inputs.iter().map(|input| input.commitment()).collect(),
			Inputs::FeaturesAndCommit(inputs) => {
				inputs.iter().map(|input| input.commitment()).collect()
			}
		}
	}

	/// Check spent commitments against the authenticated body before using their
	/// exact positions. Commitments can be reused after an earlier spend.
	fn load_spent_index_for_rebuild(
		batch: &Batch<'_>,
		block_hash: Hash,
		block: &Block,
	) -> Result<Vec<(Commitment, CommitPos)>, Error> {
		let spent_index = match batch.get_spent_index(&block_hash) {
			Ok(spent_index) => spent_index,
			Err(e)
				if e.store_error_is_not_found()
					&& Self::block_input_commitments(block).is_empty() =>
			{
				// Inputless blocks (notably genesis) may have no entry.
				return Ok(Vec::new());
			}
			Err(e) if e.store_error_is_not_found() => {
				return Err(Error::InvalidPersistedChainState(format!(
					"spent occurrence index rebuild: retained full block {} at height {} has no spent index",
					block_hash, block.header.height
				)));
			}
			Err(e) => {
				return Err(Error::StoreErr(
					e,
					format!(
						"spent occurrence index rebuild load spent index {}",
						block_hash
					),
				));
			}
		};
		Self::validate_spent_index_against_body(block_hash, block, &spent_index)?;
		Ok(spent_index
			.iter()
			.map(|spent| (spent.commitment, spent.position))
			.collect())
	}

	/// Cross-check a retained block's spent index cache against its
	/// authenticated body. The cache supplies exact output positions only; the
	/// multiset of spent commitments must match the body inputs exactly.
	fn validate_spent_index_against_body(
		block_hash: Hash,
		block: &Block,
		spent_index: &[SpentOutput],
	) -> Result<(), Error> {
		let input_commitments = Self::block_input_commitments(block);
		let mut counts: HashMap<Commitment, u64> = HashMap::with_capacity(input_commitments.len());
		for commitment in input_commitments {
			*counts.entry(commitment).or_insert(0) += 1;
		}
		for spent in spent_index {
			let count = counts.get_mut(&spent.commitment).ok_or_else(|| {
				Error::InvalidPersistedChainState(format!(
					"spent occurrence index rebuild: spent index of block {} contains commitment {:?} that is not a body input",
					block_hash, spent.commitment
				))
			})?;
			*count -= 1;
			if *count == 0 {
				counts.remove(&spent.commitment);
			}
		}
		if !counts.is_empty() {
			return Err(Error::InvalidPersistedChainState(format!(
				"spent occurrence index rebuild: body inputs of block {} are missing from its spent index",
				block_hash
			)));
		}
		Ok(())
	}

	pub(crate) fn init_empty_spent_commitment_record_index(
		store: &ChainStateStore,
	) -> Result<(), Error> {
		// PIBD restores state, not old block bodies. Replay protection is
		// intentionally best effort after that point: this empty index describes
		// the locally retained post-snapshot block window and is populated as body
		// sync validates subsequent blocks. It must not be used as a reason to
		// reset the chain during PIBD or a reorg.
		info!("Initializing empty spent commitment replay index for PIBD state");
		Self::set_spent_commitment_record_index_complete(store, false)?;
		Self::clear_spent_commitment_index(store)?;
		Self::set_spent_commitment_record_index_complete(store, true)?;
		Ok(())
	}

	/// Gets the block header in which a given output appears in the txhashset.
	pub fn get_header_for_output(&self, commit: Commitment) -> Result<BlockHeader, Error> {
		match self.get_unspent_with_validated_height(commit)? {
			Some((_, _, header)) => Ok(header),
			None => Err(Error::OutputNotFound(format!(
				"Not found commit {}",
				commit.to_hex()
			))),
		}
	}

	fn rebuild_output_pos_index(
		&self,
		commit: &Commitment,
		invalid_pos: CommitPos,
	) -> Result<(), Error> {
		let txhashset = self.txhashset.read();

		let batch = self
			.store
			.batch_write()
			.map_err(|e| Error::StoreErr(e, "rebuild output_pos index write batch".to_owned()))?;

		batch.check_body_ready()?;
		match batch.get_output_pos_height(commit)? {
			Some(current_pos) if current_pos == invalid_pos => {
				batch.delete_output_pos_height(commit)?;
			}
			_ => {}
		}

		txhashset.init_output_pos_index(&batch, None, None)?;

		return batch
			.commit()
			.map_err(|e| Error::StoreErr(e, "rebuild output_pos index commit".to_owned()));
	}

	/// Gets the kernel with a given excess and the block height it is included in.
	pub fn get_kernel_height(
		&self,
		excess: &Commitment,
		min_height: Option<u64>,
		max_height: Option<u64>,
	) -> Result<Option<(TxKernel, u64, u64)>, Error> {
		self.with_chain_read(|_, txhashset| {
			let batch = self
				.store
				.batch_read()
				.map_err(|e| Error::StoreErr(e, "chain kernel_pos read batch".to_owned()))?;
			let head = batch
				.head()
				.map_err(|e| Error::StoreErr(e, "chain head".to_owned()))?;

			if let (Some(min), Some(max)) = (min_height, max_height) {
				if min > max {
					return Ok(None);
				}
			}
			let min_height = min_height.unwrap_or(0);
			if min_height > head.height {
				return Ok(None);
			}
			let max_height = max_height
				.filter(|h| *h <= head.height)
				.unwrap_or(head.height);

			// Chunked rebuild commits partial kernel_pos entries while this flag is false.
			// A missing entry is not a reliable cache miss until the full index is complete.
			if !batch.is_kernel_pos_index_complete()? {
				return Err(Error::KernelPosIndexIncomplete);
			}

			let header_pmmr = HeaderPMMR::from_batch(&batch)?;
			let txhashset = txhashset.snapshot(&batch)?;
			let mut found = None;
			for pos in batch.kernel_pos_iter(excess)? {
				let kernel_pos = pos?;
				let kernel = txhashset
					.get_kernel_by_mmr_index(kernel_pos.pos)?
					.ok_or_else(|| {
						Error::TxHashSetErr(format!(
							"kernel_pos index points to missing kernel at pos {} for excess {:?}",
							kernel_pos.pos, excess
						))
					})?;
				if kernel.excess() != *excess {
					return Err(Error::TxHashSetErr(format!(
						"kernel_pos index mismatch for excess {:?}: index points to {:?} at pos {}",
						excess,
						kernel.excess(),
						kernel_pos.pos
					)));
				}

				let header = self.find_header_for_kernel_index(
					&header_pmmr,
					&batch,
					&head,
					kernel_pos.pos,
					Some(0),
					Some(head.height),
				)?;
				let height = header.height;
				if height != kernel_pos.height {
					return Err(Error::TxHashSetErr(format!(
						"kernel_pos index height mismatch for excess {:?}: pos {} indexed at height {}, actual height {}",
						excess, kernel_pos.pos, kernel_pos.height, height
					)));
				}

				if height < min_height {
					continue;
				}
				if height > max_height {
					break;
				}
				found = Some((kernel, height, kernel_pos.pos));
			}

			Ok(found)
		})
	}
	/// Gets the block header in which a given kernel mmr index appears in the txhashset.
	pub fn get_header_for_kernel_index(
		&self,
		kernel_mmr_index: u64,
		min_height: Option<u64>,
		max_height: Option<u64>,
	) -> Result<BlockHeader, Error> {
		self.with_header_read(|header_pmmr, batch| {
			let body_head = batch
				.head()
				.map_err(|e| Error::StoreErr(e, "chain head".to_owned()))?;
			self.find_header_for_kernel_index(
				header_pmmr,
				batch,
				&body_head,
				kernel_mmr_index,
				min_height,
				max_height,
			)
		})
	}

	fn find_header_for_kernel_index(
		&self,
		header_pmmr: &HeaderPMMR<'_>,
		batch: &Batch<'_>,
		body_head: &Tip,
		kernel_mmr_index: u64,
		min_height: Option<u64>,
		max_height: Option<u64>,
	) -> Result<BlockHeader, Error> {
		let get_body_header = |height| {
			self.body_chain_header_at_height_maybe_fast(header_pmmr, batch, body_head, height)
		};

		let min_height = min_height.unwrap_or(0);
		let head_height = body_head.height;
		let max_height = max_height.unwrap_or(head_height);

		if kernel_mmr_index == 0 {
			return Err(Error::DataOverflow(
				"Chain::get_header_for_kernel_index, kernel_mmr_index=0".to_string(),
			));
		}
		if min_height > max_height {
			return Err(Error::DataOverflow(format!(
				"Chain::get_header_for_kernel_index, min_height={}, max_height={}",
				min_height, max_height
			)));
		}
		if max_height > head_height {
			return Err(Error::InvalidHeaderHeight(max_height));
		}

		let min_prev_kernel_mmr_size = if min_height == 0 {
			0
		} else {
			// min_height - 1 is safe because min_height>0
			let prev_height = min_height - 1;
			get_body_header(prev_height)?.kernel_mmr_size
		};
		let max_header = get_body_header(max_height)?;
		if kernel_mmr_index <= min_prev_kernel_mmr_size
			|| kernel_mmr_index > max_header.kernel_mmr_size
		{
			return Err(Error::DataOverflow(format!(
				"Chain::get_header_for_kernel_index, kernel_mmr_index={}, min_height={}, max_height={}",
				kernel_mmr_index, min_height, max_height
			)));
		}

		let mut min = min_height;
		let mut max = max_height;
		while min < max {
			// All operations are safe because min/max and result less or equal to max
			let search_height = min + (max - min) / 2;
			let h = get_body_header(search_height)?;
			if kernel_mmr_index <= h.kernel_mmr_size {
				max = search_height;
			} else {
				min = search_height.checked_add(1).ok_or_else(|| {
					Error::DataOverflow(format!(
						"Chain::get_header_for_kernel_index, search_height={}",
						search_height
					))
				})?;
			}
		}

		let header = get_body_header(min)?;
		let prev_kernel_mmr_size = if min == 0 {
			0
		} else {
			// safe because min>0
			let prev_height = min - 1;
			get_body_header(prev_height)?.kernel_mmr_size
		};
		if kernel_mmr_index <= prev_kernel_mmr_size || kernel_mmr_index > header.kernel_mmr_size {
			return Err(Error::DataOverflow(format!(
				"Chain::get_header_for_kernel_index, kernel_mmr_index={}, height={}",
				kernel_mmr_index, header.height
			)));
		}
		Ok(header)
	}

	fn is_on_current_chain_in_batch(
		&self,
		header_pmmr: &HeaderPMMR<'_>,
		x: Tip,
		header_head: Tip,
	) -> Result<bool, Error> {
		if x.height > header_head.height {
			return Ok(false);
		}

		if x.hash(self.store.get_context_id())?
			== header_pmmr.get_header_hash_by_height(x.height)?
		{
			Ok(true)
		} else {
			Ok(false)
		}
	}

	fn body_chain_header_at_height(
		&self,
		batch: &Batch<'_>,
		body_head: &Tip,
		height: u64,
	) -> Result<BlockHeader, Error> {
		// Treat last_block_h as the authoritative selector. Verify the header
		// stored under it hashes back to that selector and rebuild the redundant
		// Tip fields before consulting the cached height.
		let (mut current, canonical_head) = canonical_tip_header("BODY_HEAD", body_head, batch)?;
		if height > canonical_head.height {
			return Err(Error::ChainInSyncing(format!(
				"body chain head is at {}, below requested height {}",
				canonical_head.height, height
			)));
		}

		let context_id = self.store.get_context_id();
		let mut visited = HashSet::new();
		while current.height > height {
			current = crate::checked_previous_header(
				context_id,
				&current,
				&mut visited,
				"body_chain_header_at_height ancestry",
				|hash| batch.get_block_header(hash),
			)?;
		}
		if current.height != height {
			return Err(Error::Other(format!(
				"body chain header traversal stopped at height {}, below requested height {}",
				current.height, height
			)));
		}
		Ok(current)
	}

	fn body_chain_header_at_height_maybe_fast(
		&self,
		header_pmmr: &HeaderPMMR<'_>,
		batch: &Batch<'_>,
		body_head: &Tip,
		height: u64,
	) -> Result<BlockHeader, Error> {
		// Canonicalize the body-chain anchor before using either its height or
		// its selected header. This also protects the zero-step fast return.
		let (mut current, canonical_head) = canonical_tip_header("BODY_HEAD", body_head, batch)?;
		if height > canonical_head.height {
			return Err(Error::ChainInSyncing(format!(
				"body chain head is at {}, below requested height {}",
				canonical_head.height, height
			)));
		}

		let context_id = self.store.get_context_id();
		let stored_header_head = batch.header_head().map_err(|e| {
			Error::StoreErr(e, "body chain header fast path header head".to_owned())
		})?;
		// HEADER_HEAD.height is another redundant cache. Verify the selected
		// header and derive the PMMR fast-path bound from that header instead.
		let (_, canonical_header_head) =
			canonical_tip_header("HEADER_HEAD", &stored_header_head, batch)?;
		let header_head_height = canonical_header_head.height;
		let mut visited = HashSet::new();

		loop {
			if current.height == height {
				return Ok(current);
			}
			if current.height < height {
				return Err(Error::Other(format!(
					"body chain header traversal stopped at height {}, below requested height {}",
					current.height, height
				)));
			}

			if current.height <= header_head_height {
				let header_pmmr_hash = header_pmmr.get_header_hash_by_height(current.height)?;
				if current.hash(context_id)? == header_pmmr_hash {
					header_pmmr.authenticate_header_at_height(current.height, &current)?;
					let hash = header_pmmr.get_header_hash_by_height(height)?;
					let header = batch.get_block_header(&hash).map_err(|e| {
						Error::StoreErr(e, "body chain header fast path get header".to_owned())
					})?;
					if header.height != height || header.hash(context_id)? != hash {
						return Err(Error::InvalidPersistedChainState(format!(
							"body chain header fast path entry {} at height {} resolved to header {} at height {}",
							hash,
							height,
							header.hash(context_id)?,
							header.height
						)));
					}
					header_pmmr.authenticate_header_at_height(height, &header)?;
					return Ok(header);
				}
			}

			current = crate::checked_previous_header(
				context_id,
				&current,
				&mut visited,
				"body_chain_header_at_height_maybe_fast ancestry",
				|hash| batch.get_block_header(hash),
			)?;
		}
	}

	/// Whether an advertised height/work pair matches this chain or claims more work.
	/// This is a supplier-selection hint, not proof of a block's identity or availability.
	pub fn is_known_or_better_tip(
		&self,
		height: u64,
		difficulty: mwc_core::pow::Difficulty,
		head: Tip,
	) -> Result<bool, Error> {
		self.with_header_read(|header_pmmr, batch| {
			let (_, head) = canonical_tip_header("peer comparison tip", &head, batch)?;
			if difficulty > head.total_difficulty {
				return Ok(true);
			}
			if height > head.height {
				return Ok(false);
			}
			let header =
				self.body_chain_header_at_height_maybe_fast(header_pmmr, batch, &head, height)?;
			Ok(header.total_difficulty() == difficulty)
		})
	}

	fn is_on_body_chain(&self, header: &BlockHeader, body_head: Tip) -> Result<bool, Error> {
		let batch = self.store.batch_read()?;
		self.check_body_chain_membership(&batch, header, &body_head)
	}

	fn check_body_chain_membership(
		&self,
		batch: &Batch<'_>,
		header: &BlockHeader,
		body_head: &Tip,
	) -> Result<bool, Error> {
		let (_, canonical_head) = canonical_tip_header("BODY_HEAD", body_head, batch)?;
		if header.height > canonical_head.height {
			return Ok(false);
		}

		let current = self.body_chain_header_at_height(batch, &canonical_head, header.height)?;

		Ok(current == *header)
	}

	/// Gets multiple headers at the provided heights.
	/// Note: Uses the sync pmmr, not the header pmmr.
	/// Note: This is based on the provided sync_head to support syncing against a fork.
	pub fn get_locator_hashes(&self, sync_head: Tip, heights: &[u64]) -> Result<Vec<Hash>, Error> {
		let context_id = self.store.get_context_id();
		let sync_head_hash = sync_head.hash(context_id)?;

		let mut header_pmmr = self.header_pmmr.write();

		let batch_read = self.store.batch_read()?;
		txhashset::header_extending_readonly(&mut header_pmmr, batch_read, |ext, batch| {
			let header = batch.get_block_header(&sync_head_hash)?;
			self.rewind_and_apply_header_fork(&header, ext, batch)?;

			let mut hashes = Vec::with_capacity(heights.len());

			for h in heights {
				if *h > sync_head.height {
					return Err(Error::InvalidHeaderHeight(*h));
				}

				let hash = ext.get_header_hash_by_height_in_batch(*h)?.ok_or_else(|| {
						Error::Other(format!(
							"missing header PMMR entry for locator height {} after rewinding to sync head {} at height {}",
							h, sync_head_hash, sync_head.height
						))
					})?;
				hashes.push(hash);
			}

			Ok(hashes)
		})
	}

	/// Builds an iterator on blocks starting from the current chain head and
	/// running backward. Specialized to return information pertaining to block
	/// difficulty calculation (timestamp and previous difficulties).
	pub fn difficulty_iter(&self) -> Result<store::DifficultyIter<'_>, Error> {
		let head = self.head()?;
		self.difficulty_iter_from(head.last_block_h)
	}

	/// Builds an iterator on blocks starting from the provided block hash and
	/// running backward. Specialized to return information pertaining to block
	/// difficulty calculation (timestamp and previous difficulties).
	pub fn difficulty_iter_from(&self, start: Hash) -> Result<store::DifficultyIter<'_>, Error> {
		Ok(store::DifficultyIter::new(start, self.store.clone()))
	}

	/// Check whether we have a block without reading it
	pub fn block_exists(&self, h: &Hash) -> Result<bool, Error> {
		self.store
			.block_exists(h)
			.map_err(|e| Error::StoreErr(e, "chain block exists".to_owned()))
	}

	/// Locate headers from the body chain ending at head().
	pub fn locate_headers(
		&self,
		locator: &[Hash],
		block_header_num: u32,
	) -> Result<Vec<mwc_core::core::BlockHeader>, crate::Error> {
		debug!("locator: {:?}", locator);

		// Pin the body head and locator matching to one read snapshot. The header
		// PMMR may be ahead or on another fork, so use it only through the body-chain lookup.
		let headers = self.with_header_read(|header_pmmr, batch| {
			let head = batch
				.head()
				.map_err(|e| Error::StoreErr(e, "locate headers body head".to_owned()))?;
			let (_, head) = canonical_tip_header("locate headers body head", &head, batch)?;
			let context_id = self.store.get_context_id();
			let mut common_height = None;
			for hash in locator {
				let header = match batch.get_block_header(hash) {
					Ok(header) => header,
					Err(mwc_store::Error::NotFoundErr(_)) => continue,
					Err(e) => return Err(Error::StoreErr(e, "locate headers locator".to_owned())),
				};
				if header.height > head.height {
					continue;
				}
				let body_header = self.body_chain_header_at_height_maybe_fast(
					header_pmmr,
					batch,
					&head,
					header.height,
				)?;
				if body_header.hash(context_id)? == *hash {
					common_height = Some(header.height);
					break;
				}
			}
			let Some(hh) = common_height else {
				return Ok(vec![]);
			};
			let count = u64::from(block_header_num).min(head.height - hh);
			if count == 0 {
				return Ok(vec![]);
			}
			// count is bounded by head.height - hh, so the end cannot overflow.
			let mut current =
				self.body_chain_header_at_height_maybe_fast(header_pmmr, batch, &head, hh + count)?;
			let mut headers = vec![current.clone()];
			let mut visited = HashSet::new();
			for _ in 1..count {
				current = crate::checked_previous_header(
					context_id,
					&current,
					&mut visited,
					"locate headers body ancestry",
					|hash| batch.get_block_header(hash),
				)?;
				headers.push(current.clone());
			}
			headers.reverse();
			Ok(headers)
		})?;

		debug!("returning headers: {}", headers.len());
		Ok(headers)
	}

	/// App sesion id, defines network
	pub fn get_context_id(&self) -> u32 {
		self.store.get_context_id()
	}
}

fn body_chain_ancestor_at_height(
	context_id: u32,
	batch: &store::Batch<'_>,
	body_head: &BlockHeader,
	height: u64,
	operation: &str,
) -> Result<BlockHeader, Error> {
	if height > body_head.height {
		return Err(Error::InvalidPersistedChainState(format!(
			"{} requested height {} above body head height {}",
			operation, height, body_head.height
		)));
	}

	let mut current = body_head.clone();
	let mut visited = HashSet::new();
	while current.height > height {
		current = crate::checked_previous_header(
			context_id,
			&current,
			&mut visited,
			operation,
			|hash| batch.get_block_header(hash),
		)?;
	}
	if current.height != height {
		return Err(Error::InvalidPersistedChainState(format!(
			"{} stopped at height {}, below requested height {}",
			operation, current.height, height
		)));
	}
	Ok(current)
}

fn reset_chain_head_state(
	store: &store::ChainStateStore,
	header_pmmr: &mut HeaderPMMR<'static>,
	txhashset: &mut TxHashSet,
	secp: &Secp256k1,
	target: &BlockHeader,
	reset: ChainHeadReset,
) -> Result<bool, Error> {
	let context_id = store.get_context_id();
	pipe::validate_header_context_id(context_id, target)?;
	let mut batch = store.batch_write()?;
	if let ChainHeadReset::Headers { expected_head } = reset {
		if batch.header_head()?.last_block_h != expected_head {
			return Ok(false);
		}
	} else {
		batch.check_body_ready()?;
	}
	let (header, head) =
		canonical_tip_header("reset target", &Tip::try_from_header(target)?, &batch)?;
	if matches!(reset, ChainHeadReset::Headers { .. }) {
		let (_, current) =
			canonical_tip_header("header reset HEADER_HEAD", &batch.header_head()?, &batch)?;
		let (_, body) = canonical_tip_header("header reset HEAD", &batch.head()?, &batch)?;
		if header != *target {
			return Err(Error::InvalidPersistedChainState(
				"Header reset target differs from its stored header".into(),
			));
		}
		if head.last_block_h == current.last_block_h
			|| (head.last_block_h != body.last_block_h
				&& (head.total_difficulty <= body.total_difficulty
					|| head.total_difficulty >= current.total_difficulty))
		{
			return Ok(false);
		}
		if head.last_block_h != body.last_block_h
			&& (head.height > current.height
				|| HeaderPMMR::from_batch(&batch)?.get_header_hash_by_height(head.height)?
					!= head.last_block_h)
		{
			return Err(Error::InvalidPersistedChainState(
				"Header reset target is outside the selected header chain".into(),
			));
		}
	} else {
		// A zero-step reset and a rewind to an existing ancestor do not otherwise
		// load the target block.
		crate::checked_block_for_header(
			context_id,
			&header,
			"reset_chain_head target preflight",
			|hash| batch.get_block(hash),
		)?;

		let (tail_header, tail) = match batch.tail() {
			Ok(stored_tail) => canonical_tip_header("BODY_TAIL", &stored_tail, &batch)?,
			Err(mwc_store::Error::NotFoundErr(_)) => {
				let stored_head = batch.head()?;
				let (head_header, canonical_head) =
					canonical_tip_header("HEAD", &stored_head, &batch)?;
				if canonical_head.height != 0 {
					return Err(Error::InvalidPersistedChainState(format!(
						"reset_chain_head BODY_TAIL is missing for HEAD at height {}",
						canonical_head.height
					)));
				}
				(head_header, canonical_head)
			}
			Err(e) => return Err(Error::StoreErr(e, "reset_chain_head load BODY_TAIL".into())),
		};
		if head.height < tail.height {
			return Err(Error::Other(format!(
				"reset_chain_head cannot reset HEAD to height {} below BODY_TAIL at height {}",
				head.height, tail.height
			)));
		}
		let mut target_at_tail = header.clone();
		let mut visited = HashSet::new();
		while target_at_tail.height > tail.height {
			target_at_tail = crate::checked_previous_header(
				context_id,
				&target_at_tail,
				&mut visited,
				"reset_chain_head target ancestry",
				|hash| batch.get_block_header(hash),
			)?;
		}
		if target_at_tail != tail_header {
			return Err(Error::Other(format!(
				"reset_chain_head target ancestry does not contain BODY_TAIL {} at height {}",
				tail.last_block_h, tail.height
			)));
		}

		// Rewind and reapply blocks to reset the output/rangeproof/kernel MMR.
		txhashset::extending(header_pmmr, txhashset, &mut batch, |ext, batch| {
			pipe::rewind_and_apply_fork(context_id, &header, ext, batch, secp)?;
			ext.extension.validate_roots_in_batch(&header)?;
			ext.extension.validate_sizes_in_batch(&header)?;
			batch.save_body_tail(&tail)?;
			batch.save_body_head(&head)?;
			Ok(())
		})?;
	}

	if !matches!(reset, ChainHeadReset::Body) {
		txhashset::header_extending(header_pmmr, &mut batch, |ext, batch| {
			pipe::rewind_and_apply_header_fork(context_id, &header, ext, batch)?;
			batch.save_header_head(&head)?;
			Ok(())
		})?;
	}

	batch.commit()?;
	Ok(true)
}

fn combine_positioned_outputs_and_rangeproofs(
	outputs: (u64, Vec<(u64, OutputIdentifier)>),
	rangeproofs: (u64, Vec<(u64, RangeProof)>),
) -> Result<(u64, Vec<Output>), Error> {
	if outputs.0 != rangeproofs.0 || outputs.1.len() != rangeproofs.1.len() {
		return Err(Error::TxHashSetErr(String::from(
			"Output and rangeproof sets don't match",
		)));
	}

	let index = outputs.0;
	let mut output_vec = Vec::with_capacity(outputs.1.len());
	for ((output_pos, output), (rangeproof_pos, rangeproof)) in
		outputs.1.into_iter().zip(rangeproofs.1.into_iter())
	{
		// output_pos and rangeproof_pos are 1-based PMMR indexes.
		if output_pos != rangeproof_pos {
			return Err(Error::TxHashSetErr(format!(
				"Output and rangeproof PMMR positions don't match: output position {}, rangeproof position {}",
				output_pos, rangeproof_pos
			)));
		}
		output_vec.push(Output::new(
			output.features,
			output.commitment(),
			rangeproof,
		));
	}
	Ok((index, output_vec))
}

/// Clear the body and install genesis. The caller commits all heads,
/// PMMRs, indexes and membership together.
fn initialize_body(
	genesis: &Block,
	headers: &mut HeaderPMMR<'static>,
	trees: &mut TxHashSet,
	batch: &mut Batch<'_>,
	secp: &Secp256k1,
) -> Result<(), Error> {
	let context_id = batch.get_context_id();
	let tip = Tip::try_from_header(&genesis.header)?;
	crate::validation::reset_body(context_id);
	batch.db.clear_body()?;
	batch.set_spent_commitment_record_index_complete(true)?;
	save_genesis_block_metadata(genesis, &genesis.hash(context_id)?, batch, secp, context_id)?;
	batch.save_body_head(&tip)?;
	txhashset::extending(headers, trees, batch, |ext, child| {
		ext.extension
			.apply_block(genesis, ext.header_extension, child)?;
		ext.extension.validate_roots_in_batch(&genesis.header)?;
		ext.extension.validate_sizes_in_batch(&genesis.header)?;
		child.set_output_pos_index_complete(true)?;
		child.set_kernel_pos_index_complete(true)?;
		ext.extension
			.validate_output_pos_index_once(child, &genesis.header)
	})
}
fn validate_genesis_context_id(genesis: &Block, context_id: u32) -> Result<(), Error> {
	let genesis_context_id = genesis.header.pow.proof.context_id;
	if genesis_context_id != context_id {
		error!(
			"genesis proof context_id mismatch: expected {}, got {}",
			context_id, genesis_context_id
		);
		return Err(Error::InvalidGenesisHash);
	}
	Ok(())
}

fn validate_genesis_for_init(
	secp: &Secp256k1,
	context_id: u32,
	genesis: &Block,
	pow_verifier: fn(u32, &BlockHeader) -> Result<(), pow::Error>,
) -> Result<(), Error> {
	validate_genesis_context_id(genesis, context_id)?;

	if genesis.header.height != 0 {
		return Err(Error::InvalidGenesisHash);
	}

	if !consensus::valid_header_version(context_id, genesis.header.height, genesis.header.version) {
		return Err(Error::InvalidBlockVersion(genesis.header.version));
	}

	if !genesis.header.pow.is_primary(context_id) && !genesis.header.pow.is_secondary() {
		return Err(Error::LowEdgebits);
	}

	// Mainnet and Floonet genesis blocks are fixed consensus identities. Their
	// historical Cuckarood29 proofs do not pass the current runtime verifier:
	// the verifier now requires a 42-edge proof to be parity-balanced, while
	// both hardcoded genesis proofs are 23 even / 19 odd. Re-mining or editing
	// those proofs would change the genesis hash, so accept only the exact
	// hardcoded genesis block by canonical serialization. Testing chain types
	// may still rely on the supplied PoW verifier for custom genesis blocks.
	match global::get_chain_type(context_id) {
		global::ChainTypes::Floonet | global::ChainTypes::Mainnet => {
			if is_known_hardcoded_genesis(secp, context_id, genesis)? {
				return Ok(());
			}
			return Err(Error::InvalidGenesisHash);
		}
		global::ChainTypes::AutomatedTesting | global::ChainTypes::UserTesting => {
			// Accepted risk: custom testing genesis blocks are intentionally
			// validated only far enough to initialize local test chain state.
			// We validate the context/header/PoW here, and setup_head later
			// checks kernel sums plus PMMR roots and sizes, but we do not run
			// the normal Block::validate/TransactionBody::validate checks for
			// rangeproofs, kernel signatures, coinbase rules, lock heights, or
			// NRD feature rules. These chain types are for synthetic test
			// chains, so custom testing genesis blocks do not need the full
			// production body validation required by Mainnet/Floonet genesis.
		}
	}

	match pow_verifier(context_id, &genesis.header) {
		Ok(()) => Ok(()),
		Err(pow::Error::Verification(e)) => {
			debug!(
				"init: invalid PoW for genesis header with cuckoo edge_bits {}: {}",
				genesis.header.pow.edge_bits(),
				e
			);
			Err(Error::InvalidPow)
		}
		Err(e) => {
			debug!(
				"init: PoW verifier failed for genesis header with cuckoo edge_bits {}: {}",
				genesis.header.pow.edge_bits(),
				e
			);
			Err(e.into())
		}
	}
}

fn is_known_hardcoded_genesis(
	secp: &Secp256k1,
	context_id: u32,
	genesis: &Block,
) -> Result<bool, Error> {
	match global::get_chain_type(context_id) {
		global::ChainTypes::Floonet => is_exact_genesis_match(
			context_id,
			genesis,
			&genesis::genesis_floo(secp, context_id),
		),
		global::ChainTypes::Mainnet => is_exact_genesis_match(
			context_id,
			genesis,
			&genesis::genesis_main(secp, context_id),
		),
		global::ChainTypes::AutomatedTesting | global::ChainTypes::UserTesting => Ok(false),
	}
}

fn is_exact_genesis_match(
	context_id: u32,
	genesis: &Block,
	expected_genesis: &Block,
) -> Result<bool, Error> {
	let mut genesis_bytes = Vec::new();
	ser::serialize_network_default(context_id, &mut genesis_bytes, genesis, true)?;

	let mut expected_bytes = Vec::new();
	ser::serialize_network_default(context_id, &mut expected_bytes, expected_genesis, true)?;

	Ok(genesis_bytes == expected_bytes)
}

fn validate_genesis_matches_header_pmmr_in_batch(
	genesis_hash: &Hash,
	header_pmmr: &HeaderPMMR<'_>,
) -> Result<(), Error> {
	if header_pmmr.size()? == 0 {
		return Ok(());
	}

	let stored_genesis_hash = header_pmmr.get_header_hash_by_height(0)?;
	if stored_genesis_hash != *genesis_hash {
		error!(
			"genesis hash mismatch: expected {}, got {}",
			stored_genesis_hash, genesis_hash
		);
		return Err(Error::InvalidGenesisHash);
	}
	Ok(())
}

fn genesis_block_sums(
	genesis: &Block,
	context_id: u32,
	secp: &Secp256k1,
) -> Result<BlockSums, Error> {
	if genesis.inputs().is_empty() && genesis.outputs().is_empty() && genesis.kernels().is_empty() {
		if !genesis.header.total_kernel_offset().is_zero() {
			return Err(Error::Committed(
				mwc_core::core::committed::Error::KernelSumMismatch,
			));
		}
		return Ok(BlockSums::empty());
	}

	let (utxo_sum, kernel_sum) = (BlockSums::empty(), genesis as &dyn Committed)
		.verify_kernel_sums(
			genesis.header.overage(context_id)?,
			genesis.header.total_kernel_offset(),
			secp,
		)?;
	Ok(BlockSums::new(utxo_sum, kernel_sum))
}

fn save_genesis_block_metadata(
	genesis: &Block,
	genesis_hash: &Hash,
	batch: &store::Batch<'_>,
	secp: &Secp256k1,
	context_id: u32,
) -> Result<(), Error> {
	batch.save_block(genesis)?;
	batch.save_spent_index(genesis_hash, &[])?;
	batch.save_block_sums(genesis_hash, genesis_block_sums(genesis, context_id, secp)?)?;
	Ok(())
}

/// Rebuild the redundant fields of a persisted chain-tip cache from the
/// trusted block-header store.
///
/// Trust policy: `persisted.last_block_h` is the authoritative head selector,
/// and the header stored under that key is authoritative after its recomputed
/// hash has been verified against the selector. The remaining Tip fields
/// (`height`, `prev_block_h`, and `total_difficulty`) are cached copies that may
/// be repaired from the header. Header validity, PoW, and selection of the
/// winning fork have already been established before data reaches this store
/// and are intentionally not revalidated here.
fn canonical_tip_header(
	name: &str,
	persisted: &Tip,
	batch: &store::Batch<'_>,
) -> Result<(BlockHeader, Tip), Error> {
	let header = batch
		.get_block_header(&persisted.last_block_h)
		.map_err(|e| {
			Error::StoreErr(
				e,
				format!("chain init load {} header {}", name, persisted.last_block_h),
			)
		})?;
	let canonical = Tip::try_from_header(&header)?;
	if canonical.last_block_h != persisted.last_block_h {
		return Err(Error::InvalidPersistedChainState(format!(
			"{} header key/hash mismatch: selected {}, header hashes to {}",
			name, persisted.last_block_h, canonical.last_block_h
		)));
	}
	Ok((header, canonical))
}

/// Permit implicit genesis initialization only for an empty chain store.
///
/// A missing selector alongside any persisted chain state indicates corruption.
fn ensure_missing_head_is_fresh(
	batch: &store::Batch<'_>,
	header_pmmr: &HeaderPMMR<'_>,
	txhashset: &TxHashSet,
) -> Result<(), Error> {
	match batch.head() {
		Ok(_) => return Ok(()),
		Err(mwc_store::Error::NotFoundErr(_)) => {}
		Err(e) => return Err(Error::StoreErr(e, "fresh-chain preflight HEAD".into())),
	}

	let mut existing_state = Vec::new();
	match batch.header_head() {
		Ok(head) => existing_state.push(format!(
			"HEADER_HEAD {} at height {}",
			head.last_block_h, head.height
		)),
		Err(mwc_store::Error::NotFoundErr(_)) => {}
		Err(e) => {
			return Err(Error::StoreErr(
				e,
				"fresh-chain preflight HEADER_HEAD".into(),
			));
		}
	}
	match batch.tail() {
		Ok(tail) => existing_state.push(format!(
			"BODY_TAIL {} at height {}",
			tail.last_block_h, tail.height
		)),
		Err(mwc_store::Error::NotFoundErr(_)) => {}
		Err(e) => return Err(Error::StoreErr(e, "fresh-chain preflight BODY_TAIL".into())),
	}

	if header_pmmr.size()? != 0 {
		existing_state.push(format!("header PMMR size {}", header_pmmr.size()?));
	}
	let txhashset = txhashset.snapshot(batch)?;
	let body_sizes = (
		txhashset.output_mmr_size()?,
		txhashset.rangeproof_mmr_size()?,
		txhashset.kernel_mmr_size()?,
	);
	if body_sizes != (0, 0, 0) {
		existing_state.push(format!(
			"body PMMR sizes output/rangeproof/kernel {}/{}/{}",
			body_sizes.0, body_sizes.1, body_sizes.2
		));
	}
	if batch
		.has_any_block_headers()
		.map_err(|e| Error::StoreErr(e, "fresh-chain preflight block-header records".into()))?
	{
		existing_state.push("persisted block-header records".into());
	}
	if batch
		.has_any_full_blocks()
		.map_err(|e| Error::StoreErr(e, "fresh-chain preflight full-block records".into()))?
	{
		existing_state.push("persisted full-block records".into());
	}
	if batch
		.has_any_auxiliary_chain_state()
		.map_err(|e| Error::StoreErr(e, "fresh-chain preflight auxiliary records".into()))?
	{
		existing_state.push("persisted auxiliary chain records or cache flags".into());
	}

	if existing_state.is_empty() {
		return Ok(());
	}

	let msg = format!(
		"HEAD is missing from non-fresh chain state ({}). Automatic genesis rebuild is disabled; inspect the chain data and explicitly clean or reset it before restarting",
		existing_state.join(", ")
	);
	error!("{}", msg);
	Err(Error::InvalidPersistedChainState(msg))
}

/// Check that the retained body chain is continuous during startup validation.
/// Follow HEAD's ancestry; HEADER_HEAD may be on another fork.
fn validate_retained_block_bodies(
	head: &BlockHeader,
	batch: &Batch<'_>,
	stop_state: Option<&StopState>,
) -> Result<(), Error> {
	let context_id = batch.get_context_id();
	let tail = match batch.tail() {
		Ok(tail) => canonical_tip_header("retained BODY_TAIL", &tail, batch)?.0,
		// A fresh genesis-only chain has no BODY_TAIL until its first full block.
		Err(mwc_store::Error::NotFoundErr(_)) if head.height == 0 => head.clone(),
		Err(mwc_store::Error::NotFoundErr(_)) => {
			return Err(Error::InvalidPersistedChainState(format!(
				"Missing BODY_TAIL for retained body head {} at height {}",
				head.hash(context_id)?,
				head.height
			)));
		}
		Err(e) => return Err(Error::StoreErr(e, "startup retained body tail".into())),
	};
	if tail.height > head.height {
		return Err(Error::InvalidPersistedChainState(format!(
			"Retained body tail height {} exceeds head height {}",
			tail.height, head.height
		)));
	}

	let started = Instant::now();
	let mut last_progress = started;
	info!(
		"Checking retained block bodies from height {} down to {}",
		head.height, tail.height
	);
	let mut current = head.clone();
	let mut visited = HashSet::new();
	loop {
		if stop_state.is_some_and(StopState::is_stopped) {
			return Err(Error::Stopped);
		}
		let hash = current.hash(context_id)?;
		if !batch.block_exists(&hash).map_err(|e| {
			Error::StoreErr(
				e,
				format!("startup block {} at height {}", hash, current.height),
			)
		})? {
			return Err(Error::InvalidPersistedChainState(format!(
				"Missing retained block body {} at height {} (BODY_TAIL {}, HEAD {}). Restore the missing block or resync the node",
				hash.to_hex(),
				current.height,
				tail.height,
				head.height
			)));
		}
		if current.height == tail.height {
			if current != tail {
				return Err(Error::InvalidPersistedChainState(format!(
					"Retained body tail {} at height {} is not on the body head's ancestry",
					tail.hash(context_id)?,
					tail.height
				)));
			}
			break;
		}
		current = crate::checked_previous_header(
			context_id,
			&current,
			&mut visited,
			"startup retained body ancestry",
			|hash| batch.get_block_header(hash),
		)?;
		if last_progress.elapsed().as_secs() >= 30 {
			info!(
				"Checking retained block bodies: reached height {}",
				current.height
			);
			last_progress = Instant::now();
		}
	}
	info!(
		"Retained block body check finished in {}s",
		started.elapsed().as_secs()
	);
	Ok(())
}

fn setup_head(
	genesis: &Block,
	store: &store::ChainStateStore,
	header_pmmr: &mut HeaderPMMR<'static>,
	txhashset: &mut txhashset::TxHashSet,
	secp: &Secp256k1,
	pow_verifier: fn(u32, &BlockHeader) -> Result<(), pow::Error>,
	stop_state: Option<Arc<StopState>>,
	skip_start_blockchain_validation: bool,
	reset: Option<PibdResetMode>,
) -> Result<(), Error> {
	let context_id = store.get_context_id();
	validate_genesis_context_id(genesis, context_id)?;

	let mut batch = store.batch_write()?;
	let headers = HeaderPMMR::from_batch(&batch)?;
	if reset.is_none() {
		ensure_missing_head_is_fresh(&batch, &headers, txhashset)?;
	}
	let genesis_hash = genesis.hash(context_id)?;
	validate_genesis_matches_header_pmmr_in_batch(&genesis_hash, &headers)?;
	{
		match batch.get_block_header(&genesis_hash) {
			Ok(stored) => {
				if stored != genesis.header {
					return Err(Error::InvalidPersistedChainState(format!(
						"stored genesis header {} does not exactly match configured genesis",
						genesis_hash
					)));
				}
			}
			Err(mwc_store::Error::NotFoundErr(_)) => {
				batch.save_block_header(&genesis.header)?;
			}
			Err(e) => return Err(Error::StoreErr(e, "chain init load genesis header".into())),
		}
	}
	if matches!(reset, Some(PibdResetMode::Both)) {
		crate::validation::reset(context_id);
		txhashset::header_extending(header_pmmr, &mut batch, |ext, b| {
			ext.rewind_in_batch(&genesis.header)?;
			b.clear_header_data_except_genesis(&genesis_hash)?;
			b.save_header_head(&Tip::try_from_header(&genesis.header)?)?;
			Ok(())
		})?;
	} else if headers.size()? == 0 {
		txhashset::header_extending(header_pmmr, &mut batch, |ext, b| {
			ext.apply_header_in_batch(&genesis.header)?;
			if !skip_start_blockchain_validation {
				ext.validate_persisted_ancestry(
					&genesis.header,
					b,
					pow_verifier,
					stop_state.as_deref(),
				)?;
			}
			b.save_header_head(&Tip::try_from_header(&genesis.header)?)?;
			Ok(())
		})?;
	} else {
		let stored = batch.header_head()?;
		let (header, tip) = canonical_tip_header("HEADER_HEAD", &stored, &batch)?;
		headers.init_head_in_batch(&tip)?;
		if stored != tip {
			batch.save_header_head(&tip)?;
		}
		if !skip_start_blockchain_validation {
			txhashset::header_extending(header_pmmr, &mut batch, |ext, b| {
				ext.validate_persisted_ancestry(&header, b, pow_verifier, stop_state.as_deref())
			})?;
		}
	}
	let existing_head = if reset.is_some() {
		None
	} else {
		match batch.head() {
			Ok(head) => Some(head),
			Err(mwc_store::Error::NotFoundErr(_)) => None,
			Err(e) => return Err(e.into()),
		}
	};
	if let Some(stored_head) = existing_head {
		let (header, head) = canonical_tip_header("HEAD", &stored_head, &batch)?;
		if stored_head != head {
			warn!(
				"Repairing inconsistent HEAD cache: stored {:?}, canonical {:?}",
				stored_head, head
			);
			batch.save_body_head(&head)?;
		}
		if !skip_start_blockchain_validation {
			crate::checked_block_for_header(
				context_id,
				&header,
				"setup_head durable HEAD preflight",
				|hash| batch.get_block(hash),
			)?;
			// Missing retained bodies cannot be repaired by rewinding: undoing
			// a block requires its body. Report the error and stop startup.
			if let Err(e) = validate_retained_block_bodies(&header, &batch, stop_state.as_deref()) {
				if !matches!(e, Error::Stopped) {
					error!("Startup retained block check failed: {}", e);
				}
				return Err(e);
			}
		}
		txhashset::extending(header_pmmr, txhashset, &mut batch, |ext, batch| {
			let extension = &mut ext.extension;
			extension.validate_sizes_in_batch(&header)?;
			if skip_start_blockchain_validation {
				return Ok(());
			}
			let sums = extension.validate_in_batch(
				&genesis.header,
				true,
				None,
				&header,
				stop_state.clone(),
				secp,
			)?;
			extension.validate_output_pos_index_once(batch, &header)?;
			if let Some((utxo_sum, kernel_sum)) = sums {
				let header_hash = header.hash(context_id)?;
				let block_sums = if header.height == 0 {
					genesis_block_sums(genesis, context_id, secp)?
				} else {
					BlockSums::new(utxo_sum, kernel_sum)
				};
				// Refresh the derived cache only when validation calculated sums.
				batch.save_block_sums(&header_hash, block_sums)?;
			}
			Ok(())
		})?;
	} else {
		initialize_body(genesis, header_pmmr, txhashset, &mut batch, secp)?;
		if reset.is_some() {
			batch.save_body_tail(&Tip::try_from_header(&genesis.header)?)?;
		}
	}
	batch.commit()?;
	Ok(())
}

#[cfg(test)]
mod tests {
	use super::*;
	use crate::tests::chain_test_helper::{
		clean_output_dir, genesis_block, init_chain, mine_chain,
	};
	use crate::tests::reject_pow;
	use crate::types::SpentOutput;
	use mwc_core::core::pmmr;
	use mwc_core::core::pmmr::Backend;
	use mwc_core::core::{CommitWrapper, Input, OutputFeatures};
	use mwc_core::libtx::{aggsig, proof::ProofBuilder, reward as reward_builder};
	use mwc_core::ser::PMMRIndexHashable;
	use mwc_crates::croaring::Bitmap;
	use mwc_crates::rand::rngs::SysRng;
	use mwc_crates::secp::SecretKey;
	use mwc_keychain::{ExtKeychain, Keychain};
	use std::sync::mpsc;
	use std::time::Duration;

	fn reject_non_genesis_pow(_: u32, header: &BlockHeader) -> Result<(), pow::Error> {
		if header.height == 0 {
			Ok(())
		} else {
			Err(pow::Error::Verification(
				"forced non-genesis PoW failure".into(),
			))
		}
	}

	fn test_output_identifier() -> OutputIdentifier {
		let secp = Secp256k1::with_caps(ContextFlag::Commit).unwrap();
		let commit = secp.commit_value(1).unwrap();
		OutputIdentifier::new(OutputFeatures::Plain, &commit)
	}

	fn test_rangeproof() -> RangeProof {
		RangeProof::zero()
	}

	fn test_input(features: OutputFeatures) -> Input {
		let secp = Secp256k1::with_caps(ContextFlag::Commit).unwrap();
		let commit = secp.commit_value(1).unwrap();
		Input::new(features, commit)
	}

	#[derive(Default)]
	struct RecordingAdapter {
		accepted: RecursiveRwLock<Vec<(Hash, BlockStatus)>>,
		rejected: RecursiveRwLock<Vec<(Hash, HashSet<String>)>>,
		// Full terminal reports, including local failures that must not blame peers.
		reported: RecursiveRwLock<Vec<(Block, HashSet<String>, bool)>>,
	}

	impl ChainAdapter for RecordingAdapter {
		fn block_accepted(
			&self,
			_secp: &mut Secp256k1,
			block: &Block,
			status: BlockStatus,
			_body_head: Tip,
		) {
			let context_id = block.header.pow.proof.context_id;
			self.accepted
				.write()
				.push((block.hash(context_id).unwrap(), status));
		}

		fn block_rejected(&self, block: &Block, source_peers: &HashSet<String>, err: &Error) {
			let bad_peer_data = err.is_bad_data() && !err.is_known_block();
			self.reported
				.write()
				.push((block.clone(), source_peers.clone(), bad_peer_data));
			// A context mismatch is rejected before hashing untrusted context data.
			if bad_peer_data && !matches!(err, Error::InvalidHeaderContext { .. }) {
				if let Ok(hash) = block.hash(block.header.pow.proof.context_id) {
					self.rejected.write().push((hash, source_peers.clone()));
				}
			}
		}
	}

	fn init_chain_with_recording_adapter(
		chain_dir: &str,
		secp: &Secp256k1,
		genesis: Block,
		adapter: Arc<RecordingAdapter>,
	) -> Chain {
		Chain::init(
			secp,
			0,
			chain_dir.to_owned(),
			adapter,
			genesis,
			pow::verify_size,
			false,
			HashSet::new(),
			None,
			None,
			false,
		)
		.unwrap()
	}

	fn make_imported_archive(chain: &Chain) -> Hash {
		let archive = chain.head().unwrap();
		let batch = chain.store.batch_write().unwrap();
		let sums = batch.get_block_sums(&archive.last_block_h).unwrap();
		// PIBD imports historical PMMR data without retaining archive bodies.
		for height in 1..=archive.height {
			let hash = chain
				.header_pmmr
				.read()
				.get_header_hash_by_height(height)
				.unwrap();
			batch.delete_block(&hash).unwrap();
		}
		batch.delete_body_tail().unwrap();
		batch.save_block_sums(&archive.last_block_h, sums).unwrap();

		batch.commit().unwrap();
		Chain::init_empty_spent_commitment_record_index(&chain.store).unwrap();
		archive.last_block_h
	}

	// Restart after importing an archive but before receiving its first full
	// successor block. Startup must reset the body to genesis and validate the
	// retained headers once, even when normal startup validation is disabled.
	#[test]
	fn pibd_restart_resets_import_without_archive_body() {
		static ANCESTOR_CHECKS: AtomicU64 = AtomicU64::new(0);
		fn count_ancestor_checks(context_id: u32, header: &BlockHeader) -> Result<(), pow::Error> {
			if header.height == 1 {
				ANCESTOR_CHECKS.fetch_add(1, Ordering::SeqCst);
			}
			pow::verify_size(context_id, header)
		}
		for skip_validation in [false, true] {
			let dir = mwc_crates::tempfile::tempdir().unwrap();
			let path = dir.path().to_str().unwrap();
			let chain = mine_chain(path, 3);
			let genesis = chain.genesis.clone();
			let headers = chain.header_head().unwrap();
			let archive = make_imported_archive(&chain);
			assert!(!chain.store.block_exists(&archive).unwrap());
			// Detection must precede rebuilding indexes from absent bodies.
			let batch = chain.store.batch_write().unwrap();
			batch
				.set_spent_commitment_record_index_complete(false)
				.unwrap();
			batch.commit().unwrap();
			drop(chain);
			let secp = Secp256k1::with_caps(ContextFlag::Commit).unwrap();
			ANCESTOR_CHECKS.store(0, Ordering::SeqCst);
			let restarted = Chain::init(
				&secp,
				0,
				path.to_owned(),
				Arc::new(crate::types::NoopAdapter {}),
				genesis,
				count_ancestor_checks,
				false,
				HashSet::new(),
				None,
				None,
				skip_validation,
			)
			.unwrap();
			assert_eq!(
				restarted.head().unwrap(),
				Tip::try_from_header(&restarted.genesis.header).unwrap()
			);
			assert_eq!(restarted.store.tail().unwrap(), restarted.head().unwrap());
			assert_eq!(
				restarted.txhashset.read().output_mmr_size().unwrap(),
				restarted.genesis.header.output_mmr_size
			);
			assert_eq!(restarted.header_head().unwrap(), headers);
			assert_eq!(
				ANCESTOR_CHECKS.load(Ordering::SeqCst),
				1,
				"validate the retained header ancestry exactly once"
			);

			assert!(restarted
				.store
				.batch_read()
				.unwrap()
				.is_spent_commitment_record_index_complete()
				.unwrap());
		}
	}

	// Start PIBD on a populated chain and stop with a partial kernel PMMR.
	// Normal body access must stay blocked until restart discards the import.
	// The selected headers and global upgrade flag must survive both resets.
	#[test]
	fn interrupted_pibd_resets_body_and_preserves_headers() {
		let dir = mwc_crates::tempfile::tempdir().unwrap();
		let path = dir.path().to_str().unwrap();
		let chain = mine_chain(path, 3);
		let genesis = chain.genesis.clone();
		let head = chain.head().unwrap();
		let headers = chain.header_head().unwrap();
		let block = chain
			.get_block_for_header(&chain.get_header_by_height(1).unwrap())
			.unwrap();
		let mut secp = Secp256k1::with_caps(ContextFlag::Commit).unwrap();
		let batch = chain.store.batch_write().unwrap();
		batch.set_bool_flag("upgrade", true).unwrap();
		batch.commit().unwrap();
		let session = chain
			.init_desegmenter(head.height, Hash::default())
			.unwrap();
		assert_eq!(chain.head().unwrap().height, 0);
		assert_eq!(chain.header_head().unwrap(), headers);
		assert!(!chain.store.block_exists(&head.last_block_h).unwrap());
		assert!(matches!(
			chain.get_last_n_output(1),
			Err(Error::ChainInSyncing(_))
		));
		assert!(matches!(
			chain.process_block(&mut secp, block, Options::NONE, HashSet::new()),
			Err(Error::ChainInSyncing(_))
		));
		// A committed partial import is not a valid genesis txhashset.
		let batch = chain.store.batch_write().unwrap();
		assert!(batch.get_bool_flag(store::PIBD_IN_PROGRESS).unwrap());
		batch
			.db
			.set(mwc_store::Table::STATE, b"kernel_size", &99u64)
			.unwrap();
		batch.commit().unwrap();
		drop(session);
		drop(chain);

		let restarted = init_chain(&secp, path, genesis.clone());
		let batch = restarted.store.batch_read().unwrap();
		assert!(!batch.get_bool_flag(store::PIBD_IN_PROGRESS).unwrap());
		assert!(batch.get_bool_flag("upgrade").unwrap());
		assert_eq!(batch.header_head().unwrap(), headers);
		assert_eq!(
			batch.head().unwrap(),
			Tip::try_from_header(&genesis.header).unwrap()
		);
		assert_eq!(batch.tail().unwrap(), batch.head().unwrap());
		assert_eq!(
			restarted
				.get_header_by_height(head.height)
				.unwrap()
				.hash(0)
				.unwrap(),
			head.last_block_h
		);
		restarted
			.txhashset
			.read()
			.roots()
			.unwrap()
			.validate(&genesis.header)
			.unwrap();
	}

	// Import all four segment types from a second chain and hold a read batch
	// across final validation. Only a new reader should see the archive head,
	// completed indexes and cleared import flag together.
	#[test]
	fn pibd_publishes_validated_state_and_indexes_together() {
		use crate::txhashset::StateSegment;
		use mwc_core::core::pmmr::segment::SegmentType;
		global::release_context_data(0);
		global::init_global_chain_type(0, global::ChainTypes::AutomatedTesting).unwrap();
		global::init_global_nrd_enabled(0, false).unwrap();
		let dir = mwc_crates::tempfile::tempdir().unwrap();
		let chain = mine_chain(dir.path().to_str().unwrap(), 3);
		let header = chain.head_header().unwrap();
		let hash = header.hash(0).unwrap();
		let bitmap = txhashset::extending_with_rollback(
			0,
			&mut chain.header_pmmr.write(),
			&mut chain.txhashset.write(),
			|pair, _| pair.extension.build_bitmap_accumulator_in_batch(),
		)
		.unwrap();
		let source = Segmenter::new(
			Arc::new(RecursiveRwLock::new(VecBackend::new(0))),
			chain.txhashset.clone(),
			bitmap,
			header.clone(),
		)
		.unwrap();
		let root = source.bitmap_root().unwrap();
		// The receiving chain clears its own body before downloading from the source.
		let dest = mwc_crates::tempfile::tempdir().unwrap();
		let mut secp = Secp256k1::with_caps(ContextFlag::Commit).unwrap();
		let receiver = init_chain(&secp, dest.path().to_str().unwrap(), chain.genesis.clone());
		for height in 1..=header.height {
			let block = chain
				.get_block_for_header(&chain.get_header_by_height(height).unwrap())
				.unwrap();
			receiver
				.process_block(&mut secp, block, Options::NONE, HashSet::new())
				.unwrap();
		}
		let chain = receiver;
		let abandoned = chain.init_desegmenter(header.height, root).unwrap();
		let session = chain.init_desegmenter(header.height, root).unwrap();
		assert!(!abandoned.is_current());
		assert!(session
			.validate_complete_state(
				Arc::new(NodeSyncStatus::new(false)),
				Arc::new(StopState::new())
			)
			.is_err());
		assert!(!chain.store.block_exists(&hash).unwrap());
		assert_eq!(chain.head().unwrap().height, 0);
		for kind in [
			SegmentType::Bitmap,
			SegmentType::RangeProof,
			SegmentType::Kernel,
			SegmentType::Output,
		] {
			for id in session.next_segments(&kind, 0, 100).unwrap() {
				let segment = match kind {
					SegmentType::Bitmap => {
						StateSegment::Bitmap(source.bitmap_segment(id.identifier).unwrap())
					}
					SegmentType::RangeProof => {
						StateSegment::RangeProof(source.rangeproof_segment(id.identifier).unwrap())
					}
					SegmentType::Kernel => {
						StateSegment::Kernel(source.kernel_segment(id.identifier).unwrap())
					}
					SegmentType::Output => {
						StateSegment::Output(source.output_segment(id.identifier).unwrap())
					}
				};
				session
					.apply_segment(&session.validate_segment(segment).unwrap())
					.unwrap();
			}
		}
		assert!(session.is_complete());
		session.check_update_leaf_set_state().unwrap();
		let old = chain.store.batch_read().unwrap();
		session
			.validate_complete_state(
				Arc::new(NodeSyncStatus::new(false)),
				Arc::new(StopState::new()),
			)
			.unwrap();
		assert!(!session.is_current());
		assert_eq!(old.head().unwrap().height, 0);
		assert!(old.get_bool_flag(store::PIBD_IN_PROGRESS).unwrap());
		let active = chain.store.batch_read().unwrap();
		assert!(!active.get_bool_flag(store::PIBD_IN_PROGRESS).unwrap());
		assert!(!active.block_exists(&hash).unwrap());
		assert_eq!(active.head().unwrap().last_block_h, hash);
		assert!(active.is_kernel_pos_index_complete().unwrap());
		assert!(active.is_output_pos_index_complete().unwrap());
		assert!(active.is_spent_commitment_record_index_complete().unwrap());
		assert!(matches!(
			active.get_block_sums(&hash).unwrap(),
			BlockSums::NonEmpty { .. }
		));
		chain
			.txhashset
			.read()
			.roots()
			.unwrap()
			.validate(&header)
			.unwrap();
		let flags = crate::validation::get(0);
		assert!(
			flags.kernel_history
				&& flags.kernel_pos_index
				&& flags.rangeproofs
				&& flags.kernel_signatures
		);
		global::release_context_data(0);
	}

	#[test]
	fn explicit_validation_does_not_write_block_sums() {
		let dir = mwc_crates::tempfile::tempdir().unwrap();
		let chain = mine_chain(dir.path().to_str().unwrap(), 3);
		let secp = Secp256k1::with_caps(ContextFlag::Commit).unwrap();
		let head_hash = chain.head().unwrap().last_block_h;
		let batch = chain.store.batch_write().unwrap();
		batch.save_block_sums(&head_hash, BlockSums::Empty).unwrap();
		batch.commit().unwrap();

		for fast in [false, true, false] {
			chain.validate(&secp, fast).unwrap();
			assert!(matches!(
				chain.store.get_block_sums(&head_hash).unwrap(),
				BlockSums::Empty
			));
			let flags = crate::validation::get(0);
			assert!(flags.kernel_sums);
			assert!(flags.rangeproofs && flags.kernel_signatures);
		}
	}

	#[test]
	fn rewinds_preserve_validation_flags() {
		let dir = mwc_crates::tempfile::tempdir().unwrap();
		let chain = mine_chain(dir.path().to_str().unwrap(), 4);
		let secp = Secp256k1::with_caps(ContextFlag::Commit).unwrap();
		chain.validate(&secp, false).unwrap();
		let flags = crate::validation::get(0);
		assert!(flags.header_ancestry && flags.kernel_sums && flags.rangeproofs);
		let target = chain.get_header_by_height(2).unwrap();
		chain
			.reset_chain_head(&secp, &target, ChainHeadReset::Body)
			.unwrap();
		assert_eq!(crate::validation::get(0), flags);
		chain
			.rewind_bad_block(&secp, &HashSet::from([target.hash(0).unwrap()]))
			.unwrap();
		assert_eq!(chain.head().unwrap().height, 1);
		assert_eq!(crate::validation::get(0), flags);
		chain.reset_pibd_chain(crate::PibdResetMode::Body).unwrap();
		assert_eq!(
			crate::validation::get(0),
			crate::validation::ValidationFlags {
				output_pos_index: true,
				..Default::default()
			}
		);
	}

	// Rewind headers while retaining the accepted body and stored blocks.
	// Stale selections and targets below the body head must have no effect.
	#[test]
	fn reset_chain_head_headers_preserve_bodies_and_recheck_selection() {
		let dir = mwc_crates::tempfile::tempdir().unwrap();
		let chain = mine_chain(dir.path().to_str().unwrap(), 5);
		let mut secp = Secp256k1::with_caps(ContextFlag::Commit).unwrap();
		let original = chain.header_head().unwrap();
		let original_header = chain.get_block_header(&original.last_block_h).unwrap();
		let first = chain.get_header_by_height(1).unwrap();
		let second = chain.get_header_by_height(2).unwrap();
		let target = chain.get_header_by_height(3).unwrap();
		chain
			.reset_chain_head(&secp, &first, ChainHeadReset::Body)
			.unwrap();
		let body = chain.head().unwrap();
		let tail = chain.tail().unwrap();
		let body_size = chain.txhashset.read().output_mmr_size().unwrap();
		assert!(!chain
			.reset_chain_head(
				&secp,
				&target,
				ChainHeadReset::Headers {
					expected_head: Hash::default()
				}
			)
			.unwrap());
		assert!(!chain
			.reset_chain_head(
				&secp,
				&chain.genesis(),
				ChainHeadReset::Headers {
					expected_head: original.last_block_h
				}
			)
			.unwrap());
		assert!(chain
			.reset_chain_head(
				&secp,
				&target,
				ChainHeadReset::Headers {
					expected_head: original.last_block_h
				}
			)
			.unwrap());
		assert_eq!(chain.head().unwrap(), body);
		assert_eq!(chain.tail().unwrap(), tail);
		assert_eq!(chain.txhashset.read().output_mmr_size().unwrap(), body_size);
		assert_eq!(
			chain.header_head().unwrap(),
			Tip::try_from_header(&target).unwrap()
		);
		assert_eq!(
			chain.header_pmmr.read().head_hash().unwrap(),
			target.hash(0).unwrap()
		);
		assert!(chain.block_exists(&original.last_block_h).unwrap());
		assert_eq!(
			chain.get_block_header(&original.last_block_h).unwrap(),
			original_header
		);
		assert!(chain.get_header_by_height(4).is_err());

		// A returning supplier can reselect retained headers. If the body moves
		// while a reset is being selected, its newer work remains the lower bound.
		chain
			.process_block_header(&original_header, Options::NONE)
			.unwrap();
		assert_eq!(chain.header_head().unwrap(), original);
		let block = chain.get_block_for_header(&second).unwrap();
		chain
			.process_block(&mut secp, block, Options::NONE, HashSet::new())
			.unwrap();
		assert!(!chain
			.reset_chain_head(
				&secp,
				&first,
				ChainHeadReset::Headers {
					expected_head: original.last_block_h
				}
			)
			.unwrap());
		assert_eq!(chain.head().unwrap().last_block_h, second.hash(0).unwrap());
		let mut altered = target;
		altered.height += 1;
		assert!(chain
			.reset_chain_head(
				&secp,
				&altered,
				ChainHeadReset::Headers {
					expected_head: original.last_block_h
				}
			)
			.is_err());
	}

	// Restart with a missing retained block or a body whose header was
	// altered. Startup must report the error and leave both heads unchanged.
	#[test]
	fn pibd_restart_keeps_missing_retained_and_corrupt_body_errors() {
		for corrupt_body in [false, true] {
			let dir = mwc_crates::tempfile::tempdir().unwrap();
			let path = dir.path().to_str().unwrap();
			let chain = mine_chain(path, 3);
			let genesis = chain.genesis.clone();
			let head = chain.head().unwrap();
			let headers = chain.header_head().unwrap();
			let batch = chain.store.batch_write().unwrap();
			if corrupt_body {
				let mut block = batch.get_block(&head.last_block_h).unwrap();
				block.header.timestamp += mwc_crates::chrono::Duration::seconds(1);
				// Bypass the writer's identity guard to model corrupt persisted data.
				batch
					.db
					.set(
						mwc_store::Table::BLOCKS,
						head.last_block_h.as_bytes(),
						&block,
					)
					.unwrap();
				batch.delete_body_tail().unwrap();
			} else {
				// A retained tail means this is a missing ordinary block, not PIBD.
				batch.delete_block(&head.last_block_h).unwrap();
			}
			batch.commit().unwrap();
			drop(chain);
			let secp = Secp256k1::with_caps(ContextFlag::Commit).unwrap();
			let error = match Chain::init(
				&secp,
				0,
				path.to_owned(),
				Arc::new(crate::types::NoopAdapter {}),
				genesis,
				pow::verify_size,
				false,
				HashSet::new(),
				None,
				None,
				false,
			) {
				Ok(_) => panic!("startup accepted a missing or corrupt retained body"),
				Err(error) => error,
			};
			assert!(
				matches!(error,
					Error::StoreErr(_, ref context) | Error::InvalidPersistedChainState(ref context)
					if context.contains("setup_head durable HEAD preflight")
				),
				"{:?}",
				error
			);
			let store = ChainStateStore::new(0, path).unwrap();
			assert_eq!(store.head().unwrap(), head);
			assert_eq!(store.header_head().unwrap(), headers);
		}
	}

	#[test]
	fn post_pibd_normal_block_processing_validates_bound_successor() {
		let context_id = 940_004;
		global::set_local_chain_type(global::ChainTypes::AutomatedTesting);
		global::set_local_nrd_enabled(false);
		global::init_global_chain_type(context_id, global::ChainTypes::AutomatedTesting).unwrap();
		global::init_global_nrd_enabled(context_id, false).unwrap();
		let mut secp = Secp256k1::with_caps(ContextFlag::Commit).unwrap();
		let dir = mwc_crates::tempfile::tempdir().unwrap();
		let adapter = Arc::new(RecordingAdapter::default());
		let chain = Chain::init(
			&secp,
			context_id,
			dir.path().to_str().unwrap().to_owned(),
			adapter.clone(),
			global::get_genesis_block(&secp, context_id).unwrap(),
			pow::verify_size,
			false,
			HashSet::new(),
			None,
			None,
			false,
		)
		.unwrap();
		let keychain = ExtKeychain::from_seed(&secp, &[43; 32], false).unwrap();
		let build_next = |chain: &Chain, secp: &mut Secp256k1| {
			let parent = chain.head_header().unwrap();
			let height = parent.height + 1;
			let key = ExtKeychain::derive_key_id(1, height as u32, 0, 0, 0).unwrap();
			let builder = ProofBuilder::new(secp, &keychain).unwrap();
			let binding = chain
				.coinbase_binding_for_template(secp, &parent, &TransactionBody::empty())
				.unwrap();
			let (output, kernel, opening) = reward_builder::output_s2c(
				context_id,
				&keychain,
				&builder,
				&key,
				0,
				height,
				secp,
				binding.digest().unwrap(),
			)
			.unwrap();
			let reward = (output, kernel);
			let next = consensus::next_difficulty(
				context_id,
				height,
				chain.difficulty_iter().unwrap(),
				&mut consensus::DifficultyCache::new(),
			)
			.unwrap();
			let mut block =
				Block::new(context_id, &parent, &[], next.difficulty, reward, secp).unwrap();
			block.coinbase_opening =
				consensus::is_coinbase_binding_enabled(context_id, height).then_some(opening);
			block.header.timestamp = parent.timestamp + mwc_crates::chrono::Duration::seconds(60);
			block.header.pow.secondary_scaling = next.secondary_scaling;
			chain.set_txhashset_roots(secp, &mut block).unwrap();
			pow::pow_size(
				context_id,
				&mut block.header,
				next.difficulty,
				global::proofsize(context_id),
				global::min_edge_bits(context_id),
			)
			.unwrap();
			block
		};
		for _ in 0..2 {
			let block = build_next(&chain, &mut secp);
			chain
				.process_block(&mut secp, block, Options::NONE, HashSet::new())
				.unwrap();
		}
		let archive = build_next(&chain, &mut secp);
		chain
			.process_block(&mut secp, archive.clone(), Options::NONE, HashSet::new())
			.unwrap();
		let block = build_next(&chain, &mut secp);
		chain
			.process_block_header(&block.header, Options::NONE)
			.unwrap();
		let parent_hash = archive.hash(context_id).unwrap();
		let batch = chain.store.batch_write().unwrap();
		let sums = batch.get_block_sums(&parent_hash).unwrap();
		batch.delete_block(&parent_hash).unwrap();
		batch.save_block_sums(&parent_hash, sums).unwrap();
		batch.delete_body_tail().unwrap();
		batch.commit().unwrap();
		adapter.accepted.write().clear();
		let peers = HashSet::from(["post-pibd-peer".to_owned()]);
		let mut incomplete = block.clone();
		incomplete.coinbase_opening = None;
		incomplete.body.outputs[0].proof.proof[0] ^= 1;
		let error = chain
			.process_block(&mut secp, incomplete, Options::NONE, peers.clone())
			.unwrap_err();
		assert!(matches!(error, Error::BlockMissCoinbaseOpening));
		assert!(error.is_bad_data());
		assert!(!chain
			.block_exists(&block.hash(context_id).unwrap())
			.unwrap());
		adapter.rejected.write().clear();
		let mut invalid = block.clone();
		invalid.body.outputs[0].proof.proof[0] ^= 1;
		let error = chain
			.process_block(&mut secp, invalid, Options::NONE, peers.clone())
			.unwrap_err();
		assert!(error.is_bad_data());
		assert_eq!(chain.head().unwrap().last_block_h, parent_hash);
		assert!(!chain.store.block_exists(&parent_hash).unwrap());
		assert_eq!(adapter.rejected.read().len(), 1);
		assert_eq!(adapter.rejected.read()[0].1, peers);
		let tip = chain
			.process_block(&mut secp, block.clone(), Options::NONE, peers)
			.unwrap()
			.unwrap();
		assert_eq!(tip.last_block_h, block.hash(context_id).unwrap());
		assert_eq!(chain.head().unwrap().height, 4);
		assert_eq!(adapter.accepted.read().len(), 1);
		assert_eq!(adapter.rejected.read().len(), 1);
		let genesis = chain.genesis.clone();
		let headers = chain.header_head().unwrap();
		drop(chain);
		let restarted = Chain::init(
			&secp,
			context_id,
			dir.path().to_str().unwrap().to_owned(),
			adapter,
			genesis,
			pow::verify_size,
			false,
			HashSet::new(),
			None,
			None,
			false,
		)
		.unwrap();
		assert_eq!(restarted.head().unwrap(), tip);
		assert_eq!(restarted.header_head().unwrap(), headers);
		assert_eq!(
			restarted
				.store
				.get_block(&tip.last_block_h)
				.unwrap()
				.coinbase_opening,
			block.coinbase_opening
		);
	}

	#[test]
	fn pibd_reset_both_clears_unselected_headers_and_resumes_processing() {
		let dir = mwc_crates::tempfile::tempdir().unwrap();
		let chain = mine_chain(dir.path().to_str().unwrap(), 4);
		let mut secp = Secp256k1::with_caps(ContextFlag::Commit).unwrap();
		let hashes: Vec<_> = (1..=3)
			.map(|height| chain.get_header_by_height(height).unwrap().hash(0).unwrap())
			.collect();
		let first = chain.store.get_block(&hashes[0]).unwrap();
		let genesis = Tip::try_from_header(&chain.genesis()).unwrap();
		// Retain stored headers and bodies beyond both selected heads. Cleanup
		// must remove those records too, not just walk the selected header chain.
		chain
			.reset_chain_head(&secp, &first.header, ChainHeadReset::Both)
			.unwrap();
		assert!(chain.store.get_block_header(&hashes[2]).is_ok());
		chain.reset_pibd_chain(PibdResetMode::Both).unwrap();
		assert_eq!(chain.head().unwrap(), genesis);
		assert_eq!(chain.tail().unwrap(), genesis);
		assert_eq!(chain.header_head().unwrap(), genesis);
		assert_eq!(chain.header_pmmr.read().size().unwrap(), 1);
		assert_eq!(
			chain.get_block_header(&genesis.last_block_h).unwrap(),
			chain.genesis()
		);
		for hash in hashes {
			assert!(!chain.store.block_exists(&hash).unwrap());
			assert!(chain
				.store
				.get_block_header(&hash)
				.unwrap_err()
				.store_error_is_not_found());
		}

		chain.validate(&secp, false).unwrap();
		chain
			.process_block(&mut secp, first.clone(), Options::NONE, HashSet::new())
			.unwrap();
		assert_eq!(
			chain.head().unwrap(),
			Tip::try_from_header(&first.header).unwrap()
		);
		assert_eq!(chain.header_head().unwrap(), chain.head().unwrap());
	}

	#[test]
	fn full_resets_clear_body_storage_and_resume_processing() {
		for pibd in [false, true] {
			let dir = mwc_crates::tempfile::tempdir().unwrap();
			let path = dir.path().to_str().unwrap();
			let chain = mine_chain(path, 3);
			let genesis = chain.genesis.clone();
			let tip = chain.head().unwrap();
			let headers = chain.header_head().unwrap();
			let second = chain.store.get_block(&tip.last_block_h).unwrap();
			let first = chain.store.get_block(&second.header.prev_hash).unwrap();
			let first_hash = first.hash(0).unwrap();
			let mut secp = Secp256k1::with_caps(ContextFlag::Commit).unwrap();

			// Ordinary rewinds retain bodies above the new head. Full resets must
			// remove these too, not just records on the current body chain.
			chain
				.reset_chain_head(&secp, &first.header, ChainHeadReset::Body)
				.unwrap();
			assert!(chain.store.block_exists(&tip.last_block_h).unwrap());
			assert_eq!(chain.header_head().unwrap(), headers);
			let stale_commitment = first.outputs()[0].commitment();
			let batch = chain.store.batch_write().unwrap();
			batch
				.save_spent_commitments(
					&stale_commitment,
					test_spent_commitment_record(tip.last_block_h, tip.height),
				)
				.unwrap();
			batch.commit().unwrap();

			if pibd {
				chain.reset_pibd_chain(crate::PibdResetMode::Body).unwrap();
			} else {
				chain.reset_chain_head_to_genesis().unwrap();
			}
			assert_eq!(chain.head().unwrap().height, 0);
			assert_eq!(chain.tail().unwrap(), chain.head().unwrap());
			assert_eq!(chain.header_head().unwrap(), headers);
			assert!(!chain.store.block_exists(&first_hash).unwrap());
			assert!(!chain.store.block_exists(&tip.last_block_h).unwrap());
			assert!(chain.store.get_block_sums(&first_hash).is_err());

			{
				let batch = chain.store.batch_read().unwrap();
				assert!(batch.is_spent_commitment_record_index_complete().unwrap());
				assert!(batch.is_output_pos_index_complete().unwrap());
				assert!(batch.is_kernel_pos_index_complete().unwrap());
				assert!(batch
					.get_spent_commitments(&stale_commitment)
					.unwrap()
					.is_none());
			}

			// Blocks must work immediately, without startup repairing any indexes.
			chain
				.process_block(&mut secp, first.clone(), Options::NONE, HashSet::new())
				.unwrap();
			assert_eq!(chain.head().unwrap().last_block_h, first_hash);

			if pibd {
				chain.reset_pibd_chain(PibdResetMode::Body).unwrap();
			} else {
				chain.reset_chain_head_to_genesis().unwrap();
			}
			drop(chain);
			let restarted = init_chain(&secp, path, genesis);
			assert_eq!(restarted.head().unwrap().height, 0);
			assert_eq!(restarted.header_head().unwrap(), headers);

			for block in [first, second] {
				restarted
					.process_block(&mut secp, block, Options::NONE, HashSet::new())
					.unwrap();
			}
			assert_eq!(restarted.head().unwrap(), tip);
			restarted.validate(&secp, false).unwrap();
		}
	}

	#[test]
	fn startup_validates_persisted_pow_unless_explicitly_skipped() {
		let chain_dir = format!("target/startup_pow_validation_{}", std::process::id());
		clean_output_dir(&chain_dir);
		let chain = mine_chain(&chain_dir, 2);
		let genesis = chain.genesis.clone();
		let expected_head = chain.head().unwrap();
		drop(chain);

		let secp = Secp256k1::with_caps(ContextFlag::Commit).unwrap();
		let err = match Chain::init(
			&secp,
			0,
			chain_dir.clone(),
			Arc::new(crate::types::NoopAdapter {}),
			genesis.clone(),
			reject_non_genesis_pow,
			false,
			HashSet::new(),
			None,
			None,
			false,
		) {
			Ok(_) => panic!("startup accepted persisted PoW rejected by its verifier"),
			Err(err) => err,
		};
		assert!(matches!(
			err,
			Error::InvalidPersistedChainState(msg)
				if msg.contains("persisted header at height 1 failed PoW validation")
		));

		let restarted = Chain::init(
			&secp,
			0,
			chain_dir.clone(),
			Arc::new(crate::types::NoopAdapter {}),
			genesis,
			reject_non_genesis_pow,
			false,
			HashSet::new(),
			None,
			None,
			true,
		)
		.unwrap();
		assert_eq!(restarted.head().unwrap(), expected_head);

		drop(restarted);
		clean_output_dir(&chain_dir);
	}

	#[test]
	fn output_read_snapshot_holds_chain_state_and_returns_matching_proof() {
		let chain_dir = format!("target/output_read_snapshot_{}", std::process::id());
		clean_output_dir(&chain_dir);
		let chain = mine_chain(&chain_dir, 1);

		let result: Result<(), Error> = chain.with_output_read_snapshot(|snapshot| {
			assert!(chain.header_pmmr.try_write().is_none());
			assert!(chain.txhashset.try_write().is_none());

			let header = snapshot.get_header_by_height_in_batch(0)?;
			let header_hash = header.hash(snapshot.get_context_id())?;
			assert_eq!(snapshot.get_block_header_in_batch(&header_hash)?, header);
			let block = snapshot.get_block_for_header_in_batch(&header)?;
			let output = block.outputs().first().expect("genesis output");
			let (last_index, highest_index, outputs) =
				snapshot.unspent_outputs_by_pmmr_index_in_batch(1, 10_000, None)?;
			assert_eq!(last_index, header.output_mmr_size);
			assert_eq!(highest_index, header.output_mmr_size);
			assert!(outputs.contains(output));
			let (stored_output, stored_pos) = snapshot
				.get_unspent_output_position_in_batch(output.commitment())?
				.expect("unspent genesis output position");
			assert!(ser::hashes_equal(
				snapshot.get_context_id(),
				&stored_output,
				&output.identifier()
			)?);
			let (legacy_pos0, legacy_proof) =
				snapshot.get_output_pos_and_merkle_proof_in_batch(output.commitment())?;
			assert_eq!(
				legacy_pos0,
				stored_pos.pos.checked_sub(1).expect("one-based position")
			);
			assert_eq!(legacy_proof.mmr_size, header.output_mmr_size);
			let (pos, proof) = snapshot.get_output_status_in_batch(&output.identifier(), true)?;
			let pos0 = pos
				.expect("unspent genesis output")
				.pos
				.checked_sub(1)
				.expect("one-based output position");
			let proof = proof.expect("coinbase merkle proof");
			assert_eq!(proof.mmr_size, header.output_mmr_size);
			proof
				.verify(
					snapshot.get_context_id(),
					header.output_root,
					&output.identifier(),
					pos0,
				)
				.unwrap();
			Ok(())
		});
		result.unwrap();

		drop(chain);
		clean_output_dir(&chain_dir);
	}

	#[test]
	fn output_read_snapshot_uses_held_batch_for_output_position() {
		let chain_dir = format!(
			"target/output_read_snapshot_position_batch_{}",
			std::process::id()
		);
		clean_output_dir(&chain_dir);
		let chain = mine_chain(&chain_dir, 1);
		let commit = chain.genesis.outputs()[0].commitment();
		let expected_pos = chain
			.store
			.get_output_pos_height(&commit)
			.unwrap()
			.expect("genesis output position");

		let writer_store = chain.store.clone();
		let result: Result<(), Error> = chain.with_output_read_snapshot(|snapshot| {
			// Model a cache-only repair committing after this snapshot's MDBX read
			// transaction began. PMMR read locks intentionally do not block it.
			let writer_store = writer_store.clone();
			std::thread::spawn(move || {
				let batch = writer_store.batch_write().unwrap();
				batch
					.save_output_pos_height(
						&commit,
						CommitPos {
							pos: 0,
							height: expected_pos.height,
						},
					)
					.unwrap();
				batch.commit().unwrap();
			})
			.join()
			.unwrap();

			let (_, observed_pos) = snapshot
				.get_unspent_output_position_in_batch(commit)?
				.expect("snapshot retains its original output position");
			assert_eq!(observed_pos, expected_pos);
			let (output, _, proof_pos, proof) = snapshot
				.get_unspent_output_in_batch(commit, true)?
				.expect("snapshot retains the original output");
			assert_eq!(proof_pos, expected_pos);
			proof
				.expect("genesis coinbase proof")
				.verify(
					snapshot.get_context_id(),
					chain.genesis.header.output_root,
					&output.identifier(),
					expected_pos.pos.checked_sub(1).expect("one-based position"),
				)
				.unwrap();
			Ok(())
		});

		// Restore the cache so normal Chain teardown sees a valid index even if
		// the assertion above failed by returning an error.
		let batch = chain.store.batch_write().unwrap();
		batch.save_output_pos_height(&commit, expected_pos).unwrap();
		batch.commit().unwrap();
		result.unwrap();

		drop(chain);
		clean_output_dir(&chain_dir);
	}

	// Redirect the genesis leaf to a different stored header while keeping
	// the original leaf hash. The snapshot must reject the mismatched header.
	#[test]
	fn output_read_snapshot_rejects_header_pmmr_hash_data_split() {
		let chain_dir = format!(
			"target/output_read_snapshot_header_split_{}",
			std::process::id()
		);

		clean_output_dir(&chain_dir);

		let chain = mine_chain(&chain_dir, 1);

		let canonical = chain.genesis.header.clone();
		let redirected = retained_test_block(0, canonical.prev_hash, 1).header;
		let redirected_hash = redirected.hash(0).unwrap();
		assert_ne!(redirected_hash, canonical.hash(0).unwrap());
		{
			let batch = chain.store.batch_write().unwrap();
			batch.save_block_header(&redirected).unwrap();
			batch.commit().unwrap();
		}

		// The data table redirects height zero to `redirected`, while the hash
		// table retains the indexed leaf hash for the canonical header.
		let corrupt_header_pmmr = HeaderPMMR::new(&chain.store);
		{
			let tx = chain.store.batch_write().unwrap();
			let mut corrupt_header_pmmr = HeaderPMMR::from_batch(&tx).unwrap();
			corrupt_header_pmmr
				.backend
				.rewind(0, &Bitmap::new())
				.unwrap();

			let canonical_leaf_hash = canonical.hash_with_index(0, 0).unwrap();
			corrupt_header_pmmr
				.backend
				.append(&redirected, &[canonical_leaf_hash])
				.unwrap();

			tx.commit().unwrap();
		}
		assert_eq!(
			corrupt_header_pmmr.get_header_hash_by_height(0).unwrap(),
			redirected_hash
		);

		let txhashset = chain.txhashset.read();
		let batch = chain.store.batch_read().unwrap();
		let snapshot = OutputReadSnapshot {
			chain: &chain,
			header_pmmr: &corrupt_header_pmmr,
			txhashset: &txhashset,
			batch: &batch,
		};
		let err = snapshot.get_header_by_height_in_batch(0).unwrap_err();
		assert!(matches!(
			err,
			Error::InvalidPersistedChainState(msg)
				if msg.contains("does not authenticate loaded header")
		));

		drop(snapshot);
		drop(batch);
		drop(txhashset);
		drop(corrupt_header_pmmr);
		drop(chain);
		clean_output_dir(&chain_dir);
	}

	#[test]
	fn get_block_for_header_rejects_same_hash_header_mismatch() {
		let chain_dir = format!("target/get_block_for_header_{}", std::process::id());
		clean_output_dir(&chain_dir);
		let chain = mine_chain(&chain_dir, 1);

		let original = chain.get_header_by_height(0).unwrap();
		let mut altered = original.clone();
		altered.prev_root = Hash::from_vec(&[42; Hash::LEN]);
		assert_ne!(altered, original);
		assert_eq!(altered.hash(0).unwrap(), original.hash(0).unwrap());

		let err = chain.get_block_for_header(&altered).unwrap_err();
		assert!(matches!(
			err,
			Error::InvalidPersistedChainState(msg)
				if msg.contains("does not exactly match the requested header")
		));

		drop(chain);
		clean_output_dir(&chain_dir);
	}

	#[test]
	fn get_block_for_header_rejects_block_without_stored_header() {
		let chain_dir = format!(
			"target/get_block_for_header_missing_header_{}",
			std::process::id()
		);
		clean_output_dir(&chain_dir);
		let chain = mine_chain(&chain_dir, 1);

		let header = chain.head_header().unwrap();
		let hash = header.hash(chain.get_context_id()).unwrap();
		assert!(chain.store.get_block(&hash).is_ok());
		{
			let batch = chain.store.batch_write().unwrap();
			batch.delete_block_header(&hash).unwrap();
			batch.commit().unwrap();
		}
		assert!(chain.store.get_block(&hash).is_ok());

		let err = chain.get_block_for_header(&header).unwrap_err();
		assert!(matches!(
			err,
			Error::StoreErr(mwc_store::Error::NotFoundErr(_), context)
				if context.contains("chain get block for header load header")
		));

		drop(chain);
		clean_output_dir(&chain_dir);
	}

	// Commit the series once, then rewind both heads one block at a time.
	// Reopen the database after each rewind to verify every intermediate state.
	#[test]
	fn block_series_rewinds_one_block_at_a_time() {
		let source_dir = mwc_crates::tempfile::tempdir().unwrap();
		let target_dir = mwc_crates::tempfile::tempdir().unwrap();
		let source = mine_chain(source_dir.path().to_str().unwrap(), 9);
		let mut secp = Secp256k1::with_caps(ContextFlag::Commit).unwrap();
		let path = target_dir.path().to_str().unwrap();
		let mut chain = init_chain(&secp, path, source.genesis.clone());
		let tip = source.head().unwrap();
		let blocks: Vec<_> = (1..=tip.height)
			.map(|height| {
				let header = source.get_header_by_height(height).unwrap();
				source.get_block_for_header(&header).unwrap()
			})
			.collect();
		// Height 1 establishes the body tail. The whole batch above it can be undone.
		chain
			.process_block(&mut secp, blocks[0].clone(), Options::NONE, HashSet::new())
			.unwrap();
		chain
			.process_blocks(&mut secp, &blocks[1..], Options::NONE, HashSet::new())
			.unwrap();
		assert_eq!(chain.head().unwrap(), tip);
		chain.validate(&secp, false).unwrap();

		for height in (1..tip.height).rev() {
			let target = source.get_header_by_height(height).unwrap();
			chain
				.reset_chain_head(&secp, &target, ChainHeadReset::Both)
				.unwrap();
			drop(chain);
			chain = init_chain(&secp, path, source.genesis.clone());
			let expected = Tip::try_from_header(&target).unwrap();
			assert_eq!(chain.head().unwrap(), expected);
			assert_eq!(chain.header_head().unwrap(), expected);
			chain.validate(&secp, false).unwrap();
		}
	}

	#[test]
	fn block_series_rolls_back_bad_child_and_retries() {
		let source_dir = mwc_crates::tempfile::tempdir().unwrap();
		let target_dir = mwc_crates::tempfile::tempdir().unwrap();
		let source = mine_chain(source_dir.path().to_str().unwrap(), 3);
		let mut secp = Secp256k1::with_caps(ContextFlag::Commit).unwrap();
		let adapter = Arc::new(RecordingAdapter::default());
		let chain = init_chain_with_recording_adapter(
			target_dir.path().to_str().unwrap(),
			&secp,
			source.genesis.clone(),
			adapter.clone(),
		);
		let blocks: Vec<_> = (1..=2)
			.map(|height| {
				source
					.get_block_for_header(&source.get_header_by_height(height).unwrap())
					.unwrap()
			})
			.collect();
		let mut invalid = blocks.clone();
		invalid[1].body.outputs[0].proof.proof[0] ^= 1;
		assert!(chain
			.process_blocks(&mut secp, &invalid, Options::NONE, HashSet::new())
			.unwrap_err()
			.is_bad_data());
		assert_eq!(chain.head().unwrap().height, 0);
		assert!(adapter.accepted.read().is_empty());
		for block in &blocks {
			assert!(!chain.block_exists(&block.hash(0).unwrap()).unwrap());
		}

		let tip = chain
			.process_blocks(&mut secp, &blocks, Options::NONE, HashSet::new())
			.unwrap()
			.unwrap();
		assert_eq!(tip.height, 2);

		let accepted = adapter.accepted.read();
		assert_eq!(accepted.len(), 2);
		for (entry, block) in accepted.iter().zip(&blocks) {
			assert_eq!(entry.0, block.hash(0).unwrap());
			assert!(entry.1.is_next());
		}
		chain.validate(&secp, false).unwrap();
	}

	#[test]
	fn direct_context_failure_reports_original_block_once() {
		let source_dir = mwc_crates::tempfile::tempdir().unwrap();
		let target_dir = mwc_crates::tempfile::tempdir().unwrap();
		let source = mine_chain(source_dir.path().to_str().unwrap(), 2);
		let mut secp = Secp256k1::with_caps(ContextFlag::Commit).unwrap();
		let adapter = Arc::new(RecordingAdapter::default());
		let chain = init_chain_with_recording_adapter(
			target_dir.path().to_str().unwrap(),
			&secp,
			source.genesis.clone(),
			adapter.clone(),
		);
		let mut block = source
			.get_block_for_header(&source.head_header().unwrap())
			.unwrap();
		block.header.pow.proof.context_id = u32::MAX;
		let source_peers = HashSet::from(["invalid-context-peer".to_owned()]);
		let error = chain
			.process_block(
				&mut secp,
				block.clone(),
				Options::NONE,
				source_peers.clone(),
			)
			.unwrap_err();
		assert!(matches!(error, Error::InvalidHeaderContext { .. }));
		let reported = adapter.reported.read();
		assert_eq!(reported.len(), 1);
		assert_eq!(
			mwc_crates::serde_json::to_value(&reported[0].0).unwrap(),
			mwc_crates::serde_json::to_value(&block).unwrap()
		);
		assert_eq!(reported[0].1, source_peers);
		assert!(reported[0].2);
		assert_eq!(chain.head().unwrap().height, 0);
	}

	// Send an invalid child before its parent from two peers. Missing ancestry
	// must not cache either delivery or report misconduct; a later invalid
	// redelivery must be attributed only to its actual supplier.
	#[test]
	fn discarded_child_does_not_retain_body_or_supplier_attribution() {
		let source_dir = mwc_crates::tempfile::tempdir().unwrap();
		let target_dir = mwc_crates::tempfile::tempdir().unwrap();
		let source = mine_chain(source_dir.path().to_str().unwrap(), 3);
		let mut secp = Secp256k1::with_caps(ContextFlag::Commit).unwrap();
		let adapter = Arc::new(RecordingAdapter::default());
		let chain = init_chain_with_recording_adapter(
			target_dir.path().to_str().unwrap(),
			&secp,
			source.genesis.clone(),
			adapter.clone(),
		);
		let first = source
			.get_block_for_header(&source.get_header_by_height(1).unwrap())
			.unwrap();
		let mut child = source
			.get_block_for_header(&source.get_header_by_height(2).unwrap())
			.unwrap();
		for block in [&first, &child] {
			chain
				.process_block_header(&block.header, Options::SKIP_POW)
				.unwrap();
		}
		child.body.outputs[0].proof.proof[0] ^= 1;
		let child_hash = child.hash(0).unwrap();
		let sources = HashSet::from([
			"first-child-peer".to_owned(),
			"second-child-peer".to_owned(),
		]);
		for peer in &sources {
			let result = chain.process_block(
				&mut secp,
				child.clone(),
				Options::SKIP_POW,
				HashSet::from([peer.clone()]),
			);
			assert!(matches!(result, Err(Error::Orphan(_))));
		}
		assert!(adapter.reported.read().is_empty());
		assert!(!chain.block_exists(&child_hash).unwrap());
		chain
			.process_block(
				&mut secp,
				first,
				Options::SKIP_POW,
				HashSet::from(["honest-parent-peer".to_owned()]),
			)
			.unwrap();
		// The early child was discarded: accepting its parent does not replay it.
		assert_eq!(chain.head().unwrap().height, 1);
		assert!(!chain.block_exists(&child_hash).unwrap());
		assert!(adapter.reported.read().is_empty());
		// A new delivery is checked against the now-available parent state.
		// Only this delivery's supplier is responsible for the invalid body.
		let sources = HashSet::from(["redelivery-peer".to_owned()]);
		let error = chain
			.process_block(&mut secp, child.clone(), Options::SKIP_POW, sources.clone())
			.unwrap_err();
		assert!(error.is_bad_data());
		let reported = adapter.reported.read();
		assert_eq!(reported.len(), 1);
		assert_eq!(
			mwc_crates::serde_json::to_value(&reported[0].0).unwrap(),
			mwc_crates::serde_json::to_value(&child).unwrap()
		);
		assert_eq!(reported[0].1, sources);
		assert!(reported[0].2);
		assert_eq!(adapter.accepted.read().len(), 1);
		assert_eq!(chain.head().unwrap().height, 1);
		assert!(!chain.block_exists(&child_hash).unwrap());
	}

	// Discard conflicting early bodies, accept their parent, then redeliver the
	// correct child. An earlier invalid opening must neither pin the hash nor
	// transfer blame to the honest sender.
	#[test]
	fn discarded_child_cannot_poison_a_later_valid_delivery() {
		let source_dir = mwc_crates::tempfile::tempdir().unwrap();
		let target_dir = mwc_crates::tempfile::tempdir().unwrap();
		let source = mine_chain(source_dir.path().to_str().unwrap(), 6);
		let mut secp = Secp256k1::with_caps(ContextFlag::Commit).unwrap();
		let adapter = Arc::new(RecordingAdapter::default());
		let chain = init_chain_with_recording_adapter(
			target_dir.path().to_str().unwrap(),
			&secp,
			source.genesis.clone(),
			adapter.clone(),
		);
		let blocks: Vec<_> = (1..=5)
			.map(|height| {
				source
					.get_block_for_header(&source.get_header_by_height(height).unwrap())
					.unwrap()
			})
			.collect();
		for block in &blocks[..2] {
			chain
				.process_block(&mut secp, block.clone(), Options::NONE, HashSet::new())
				.unwrap();
		}
		for block in &blocks[2..4] {
			chain
				.process_block_header(&block.header, Options::NONE)
				.unwrap();
		}

		let good = blocks[3].clone();
		let mut poisoned = good.clone();
		// Another block's opening is a valid point, but does not authenticate
		// this block. The header, body, and PoW remain unchanged.
		poisoned.coinbase_opening = blocks[4].coinbase_opening;
		assert!(good.coinbase_opening.is_some());
		assert!(poisoned.coinbase_opening.is_some());
		assert_ne!(poisoned.coinbase_opening, good.coinbase_opening);
		let hash = good.hash(0).unwrap();
		assert_eq!(poisoned.hash(0).unwrap(), hash);
		let bad_sources =
			HashSet::from(["first-attacker".to_owned(), "second-attacker".to_owned()]);
		for peer in &bad_sources {
			let result = chain.process_block(
				&mut secp,
				poisoned.clone(),
				Options::NONE,
				HashSet::from([peer.clone()]),
			);
			assert!(matches!(result, Err(Error::Orphan(_))));
		}

		let honest_sources = HashSet::from(["honest-peer".to_owned()]);
		let error = chain
			.process_block(
				&mut secp,
				good.clone(),
				Options::NONE,
				honest_sources.clone(),
			)
			.unwrap_err();
		assert!(matches!(&error, Error::Orphan(_)));
		assert!(!error.is_bad_data());
		assert!(!chain.block_exists(&hash).unwrap());
		assert!(adapter.rejected.read().is_empty());

		chain
			.process_block(&mut secp, blocks[2].clone(), Options::NONE, HashSet::new())
			.unwrap();
		assert_eq!(chain.head().unwrap().height, 3);
		assert!(!chain.block_exists(&hash).unwrap());
		assert!(adapter.reported.read().is_empty());

		chain
			.process_block(&mut secp, good, Options::NONE, honest_sources)
			.unwrap();
		assert_eq!(chain.head().unwrap().height, 4);
		let rejected = adapter.rejected.read();
		assert!(rejected.is_empty());
	}

	#[test]
	fn old_known_block_does_not_reject_source_peer() {
		let chain_dir = format!(
			"target/old_known_block_no_peer_rejection_{}",
			std::process::id()
		);
		clean_output_dir(&chain_dir);

		// A height-1 block is classified as OldBlock once the head reaches 52.
		let source = mine_chain(&chain_dir, 53);
		let genesis = source.genesis.clone();
		let old_header = source.get_header_by_height(1).unwrap();
		let old_block = source.get_block_for_header(&old_header).unwrap();
		assert_eq!(source.head().unwrap().height, 52);
		drop(source);

		let mut secp = Secp256k1::with_caps(ContextFlag::Commit).unwrap();
		let adapter = Arc::new(RecordingAdapter::default());
		let chain = init_chain_with_recording_adapter(&chain_dir, &secp, genesis, adapter.clone());
		let err = chain
			.process_block(
				&mut secp,
				old_block,
				Options::SKIP_POW,
				std::iter::once("honest-source-peer".to_owned()).collect(),
			)
			.unwrap_err();

		assert!(matches!(err, Error::OldBlock));
		assert!(err.is_bad_data());
		assert!(err.is_known_block());
		assert!(adapter.rejected.read().is_empty());

		drop(chain);
		clean_output_dir(&chain_dir);
	}

	#[test]
	fn known_block_with_valid_alternate_kernel_signature_rejects_source_peer() {
		let chain_dir = format!(
			"target/known_block_alternate_signature_{}",
			std::process::id()
		);
		clean_output_dir(&chain_dir);
		global::set_local_chain_type(global::ChainTypes::AutomatedTesting);
		global::set_local_nrd_enabled(false);

		let mut secp = Secp256k1::with_caps(ContextFlag::Commit).unwrap();
		let keychain =
			ExtKeychain::from_seed(&secp, &SecretKey::new(&secp, &mut SysRng).unwrap().0, false)
				.unwrap();
		let genesis = genesis_block(&mut secp, &keychain);
		let adapter = Arc::new(RecordingAdapter::default());
		let chain = init_chain_with_recording_adapter(&chain_dir, &secp, genesis, adapter.clone());

		let prev = chain.head_header().unwrap();
		let key_id = ExtKeychain::derive_key_id(1, 2, 0, 0, 0).unwrap();
		let binding = chain
			.coinbase_binding_for_template(
				&mut secp,
				&prev,
				&mwc_core::core::TransactionBody::empty(),
			)
			.unwrap();
		let (output, kernel, opening) = reward_builder::output_s2c(
			0,
			&keychain,
			&ProofBuilder::new(&secp, &keychain).unwrap(),
			&key_id,
			0,
			1,
			&mut secp,
			binding.digest().unwrap(),
		)
		.unwrap();
		let reward = (output, kernel);
		let mut stored = Block::new(
			0,
			&prev,
			&[],
			mwc_core::pow::Difficulty::min(),
			reward,
			&secp,
		)
		.unwrap();
		stored.coinbase_opening =
			consensus::is_coinbase_binding_enabled(0, stored.header.height).then_some(opening);
		stored.header.timestamp = prev.timestamp + mwc_crates::chrono::Duration::seconds(60);
		chain.set_txhashset_roots(&secp, &mut stored).unwrap();
		let block_hash = stored.hash(0).unwrap();
		chain
			.process_block(&mut secp, stored.clone(), Options::SKIP_POW, HashSet::new())
			.unwrap();

		// Re-sign the same valid coinbase kernel with a different nonce. Internal
		// block cryptography still validates, but the new signature changes the
		// kernel MMR leaf and therefore cannot match the stored header root.
		let mut candidate = stored.clone();
		let kernel = candidate
			.body
			.kernels
			.first_mut()
			.expect("reward block has one kernel");
		let original_signature = kernel.excess_sig;
		let message = kernel.msg_to_sign(0).unwrap();
		let public_key = kernel.excess.to_pubkey(&secp).unwrap();
		let alternate_nonce = SecretKey::from_slice(&secp, &[2; 32]).unwrap();
		kernel.excess_sig = aggsig::sign_from_key_id(
			&secp,
			&keychain,
			&message,
			consensus::reward(0, 0, 1).unwrap(),
			&key_id,
			Some(&alternate_nonce),
			&public_key,
		)
		.unwrap();
		assert_ne!(kernel.excess_sig, original_signature);
		kernel.verify(0, &secp).unwrap();
		candidate
			.validate(0, &prev.total_kernel_offset, &mut secp)
			.unwrap();
		assert_eq!(candidate.hash(0).unwrap(), block_hash);

		let source_peers: HashSet<_> =
			std::iter::once("alternate-signature-peer".to_owned()).collect();
		let err = chain
			.process_block(
				&mut secp,
				candidate,
				Options::SKIP_POW,
				source_peers.clone(),
			)
			.unwrap_err();
		assert!(
			matches!(&err, Error::InvalidRoot(msg) if msg.contains("header-committed body conflicts")),
			"{:?}",
			err
		);
		assert!(err.is_bad_data());
		assert!(!err.is_known_block());

		let rejected = adapter.rejected.read();
		assert_eq!(rejected.as_slice(), &[(block_hash, source_peers)]);
		drop(rejected);

		drop(chain);
		clean_output_dir(&chain_dir);
	}

	#[test]
	fn missing_parent_blocks_require_redelivery_in_order() {
		let source_dir = mwc_crates::tempfile::tempdir().unwrap();
		let target_dir = mwc_crates::tempfile::tempdir().unwrap();
		let source = mine_chain(source_dir.path().to_str().unwrap(), 4);
		let mut secp = Secp256k1::with_caps(ContextFlag::Commit).unwrap();
		let adapter = Arc::new(RecordingAdapter::default());
		let chain = init_chain_with_recording_adapter(
			target_dir.path().to_str().unwrap(),
			&secp,
			source.genesis.clone(),
			adapter.clone(),
		);
		let blocks: Vec<_> = (1..=3)
			.map(|height| {
				source
					.get_block_for_header(&source.get_header_by_height(height).unwrap())
					.unwrap()
			})
			.collect();
		let peers = HashSet::from(["127.0.0.1:3414".to_owned()]);
		for block in &blocks {
			chain
				.process_block_header(&block.header, Options::NONE)
				.unwrap();
		}
		for block in blocks.iter().skip(1) {
			assert!(matches!(
				chain.process_block(&mut secp, block.clone(), Options::NONE, peers.clone()),
				Err(Error::Orphan(_))
			));
			assert!(!chain.block_exists(&block.hash(0).unwrap()).unwrap());
		}
		assert!(adapter.reported.read().is_empty());
		for block in &blocks {
			let tip = chain
				.process_block(&mut secp, block.clone(), Options::NONE, peers.clone())
				.unwrap()
				.unwrap();
			assert_eq!(tip.height, block.header.height);
			assert_eq!(chain.head().unwrap().height, block.header.height);
		}
		assert_eq!(chain.head().unwrap(), source.head().unwrap());
		assert!(adapter.reported.read().is_empty());
		let accepted = adapter.accepted.read();
		assert_eq!(accepted.len(), blocks.len());
		for ((hash, status), block) in accepted.iter().zip(&blocks) {
			assert_eq!(*hash, block.hash(0).unwrap());
			assert!(status.is_next());
		}
	}

	#[test]
	fn block_comparisons_keep_untrusted_features_but_normalize_known_blocks() {
		global::set_local_chain_type(global::ChainTypes::AutomatedTesting);

		let mut plain = Block::default(0);
		plain.body.inputs = Inputs::FeaturesAndCommit(vec![test_input(OutputFeatures::Plain)]);

		let mut coinbase = plain.clone();
		coinbase.body.inputs =
			Inputs::FeaturesAndCommit(vec![test_input(OutputFeatures::Coinbase)]);

		// Protocol v3+ full-data serialization normalizes both inputs to the
		// same commit-only representation, despite their different features.
		assert_eq!(
			ser::serialize_network_vec(0, &plain, ProtocolVersion::local(), true).unwrap(),
			ser::serialize_network_vec(0, &coinbase, ProtocolVersion::local(), true).unwrap()
		);
		assert!(blocks_equal_as_v3(0, &plain, &coinbase).unwrap());

		let mut commit_only = plain.clone();
		commit_only.body.inputs = Inputs::CommitOnly(vec![CommitWrapper::from(
			test_input(OutputFeatures::Plain).commitment(),
		)]);
		assert_eq!(
			ser::serialize_network_vec(0, &plain, ProtocolVersion::local(), true).unwrap(),
			ser::serialize_network_vec(0, &commit_only, ProtocolVersion::local(), true).unwrap()
		);
		assert!(blocks_equal_as_v3(0, &plain, &commit_only).unwrap());

		let secp = Secp256k1::with_caps(ContextFlag::Commit).unwrap();
		let mut different_commit = commit_only.clone();
		different_commit.body.inputs =
			Inputs::CommitOnly(vec![CommitWrapper::from(secp.commit_value(2).unwrap())]);
		assert!(!blocks_equal_as_v3(0, &commit_only, &different_commit).unwrap());

		let first_proof = RangeProof::from_bytes(&[1]).unwrap();
		let mut second_proof = first_proof;
		second_proof.proof[0] = 2;
		let mut first_output = Block::default(0);
		first_output.body.outputs.push(Output {
			identifier: test_output_identifier(),
			proof: first_proof,
		});
		let mut second_output = first_output.clone();
		second_output.body.outputs[0].proof = second_proof;
		assert!(!blocks_equal_as_v3(0, &first_output, &second_output).unwrap());

		let mut different_header = plain.clone();
		different_header.header.height = different_header.header.height.saturating_add(1);
		assert_eq!(different_header.hash(0).unwrap(), plain.hash(0).unwrap());
		assert!(!blocks_equal_as_v3(0, &plain, &different_header).unwrap());
	}

	#[test]
	fn exact_known_header_readonly_check_is_collision_and_work_safe() {
		global::set_local_chain_type(global::ChainTypes::AutomatedTesting);
		let chain_dir = format!(
			"target/exact_known_header_readonly_check_{}",
			std::process::id()
		);
		let _ = fs::remove_dir_all(&chain_dir);
		let store = ChainStateStore::new(0, &chain_dir).unwrap();

		let mut header = BlockHeader::default(0);
		header.pow.total_difficulty = mwc_core::pow::Difficulty::from_num(10);
		let mut header_head = Tip::try_from_header(&header).unwrap();
		{
			let batch = store.batch_write().unwrap();
			batch.save_block_header(&header).unwrap();
			batch.save_header_head(&header_head).unwrap();
			batch.commit().unwrap();
		}

		{
			let batch = store.batch_read().unwrap();
			assert!(pipe::is_exact_known_header(0, &header, &header_head, &batch).unwrap());

			let mut collision = header.clone();
			collision.height = collision.height.saturating_add(1);
			assert_eq!(collision.hash(0).unwrap(), header.hash(0).unwrap());
			assert!(matches!(
				pipe::is_exact_known_header(0, &collision, &header_head, &batch),
				Err(Error::Block(mwc_core::core::block::Error::Other(ref msg)))
					if msg == "known header hash matches a different header"
			));
		}

		// A stored header above the current header head must go through the
		// locked pipeline so it can be reapplied after a reset.
		header_head.total_difficulty = mwc_core::pow::Difficulty::from_num(9);
		{
			let batch = store.batch_read().unwrap();
			assert!(!pipe::is_exact_known_header(0, &header, &header_head, &batch).unwrap());
		}

		drop(store);
		let _ = fs::remove_dir_all(&chain_dir);
	}

	#[test]
	fn denylisted_known_header_fast_paths_return_invalid_hash() {
		global::set_local_chain_type(global::ChainTypes::AutomatedTesting);
		global::set_local_nrd_enabled(false);
		let secp = Secp256k1::with_caps(ContextFlag::Commit).unwrap();
		let chain_dir = format!(
			"target/denylisted_known_header_fast_paths_{}",
			std::process::id()
		);
		let _ = fs::remove_dir_all(&chain_dir);
		let chain = init_automated_test_chain(&chain_dir, &secp);
		let context_id = chain.get_context_id();

		// Persist a full block under a distinct proof-derived hash without making
		// it current. Both the read-only Chain shortcut and pipe's known-store
		// shortcut would previously accept this exact header without consulting
		// the denylist.
		let genesis_header = chain.genesis();
		let genesis_hash = genesis_header.hash(context_id).unwrap();
		let mut known_block = chain.get_block_for_header(&genesis_header).unwrap();
		let last_nonce = known_block
			.header
			.pow
			.proof
			.nonces
			.last_mut()
			.expect("automated-test genesis proof has at least one nonce");
		*last_nonce = (*last_nonce).wrapping_add(1);
		let known_hash = known_block.hash(context_id).unwrap();
		assert_ne!(known_hash, genesis_hash);
		{
			let batch = chain.store.batch_write().unwrap();
			batch.save_block_header(&known_block.header).unwrap();
			batch.save_block(&known_block).unwrap();
			batch.commit().unwrap();
		}

		let mut denied = HashSet::new();
		denied.insert(known_hash);
		pipe::init_invalid_block_hashes(context_id, denied);

		let chain_err = chain
			.process_block_header(&known_block.header, Options::SKIP_POW)
			.unwrap_err();
		assert!(matches!(chain_err, Error::InvalidHash));
		assert!(chain_err.is_bad_data());

		let pipe_err = {
			let mut header_pmmr = chain.header_pmmr.write();
			let mut txhashset = chain.txhashset.write();
			let batch = chain.store.batch_write().unwrap();
			let mut ctx = chain
				.new_ctx(Options::SKIP_POW, batch, &mut header_pmmr, &mut txhashset)
				.unwrap();
			let err =
				pipe::process_block_header_in_batch(context_id, &known_block.header, &mut ctx)
					.unwrap_err();
			err
		};
		assert!(matches!(pipe_err, Error::InvalidHash));

		pipe::release_context_data(context_id);
		drop(chain);
		let _ = fs::remove_dir_all(&chain_dir);
	}

	#[test]
	fn pibd_archive_distances_cover_the_replay_window() {
		for network in [global::ChainTypes::Mainnet, global::ChainTypes::Floonet] {
			global::set_local_chain_type(network);
			// The target stays fixed for 720 blocks. Even at the boundary the
			// downloaded bodies must cover both ends of the replay window.
			for offset in 0..720 {
				let head = 72_000 + offset;
				let current = PibdArchive::Current.height(0, head);
				assert_eq!(current, 72_000 - 5_760);
				assert!(head - current > u64::from(global::cut_through_horizon(0)) / 2);
				assert_eq!(PibdArchive::Legacy.height(0, head), 72_000 - 2_880);
			}
			assert_eq!(PibdArchive::Current.height(0, 5_759), 0);
			assert_eq!(PibdArchive::Legacy.height(0, 2_879), 0);
		}
	}

	#[test]
	fn segmenter_snapshot_allows_block_commit_across_archive_boundary() {
		let dir = mwc_crates::tempfile::tempdir().unwrap();
		let chain = mine_chain(dir.path().to_str().unwrap(), 31);
		let mut secp = Secp256k1::with_caps(ContextFlag::Commit).unwrap();
		let next = chain
			.get_block_for_header(&chain.head_header().unwrap())
			.unwrap();
		let parent = chain.get_header_by_height(29).unwrap();
		chain
			.reset_chain_head(&secp, &parent, ChainHeadReset::Both)
			.unwrap();
		assert_eq!(
			chain
				.txhashset_archive_header(PibdArchive::Current)
				.unwrap()
				.height,
			0
		);

		std::thread::scope(|scope| {
			let (ready, started) = mpsc::channel();
			let (done, resume) = mpsc::channel();
			let chain = &chain;
			let reader = scope.spawn(move || {
				global::set_local_chain_type(global::ChainTypes::AutomatedTesting);
				global::set_local_nrd_enabled(false);
				SNAPSHOT_PAUSE.set(Some((ready, resume)));
				chain.segmenter(PibdArchive::Current).unwrap()
			});
			started.recv_timeout(Duration::from_secs(5)).unwrap();
			chain
				.process_block(&mut secp, next, Options::SKIP_POW, HashSet::new())
				.unwrap();
			assert_eq!(chain.head().unwrap().height, 30);
			let _ = done.send(());
			let segmenter = reader.join().unwrap();
			assert_eq!(segmenter.header(), &chain.get_header_by_height(10).unwrap());
			assert!(segmenter.is_current());
		});
	}

	#[test]
	fn segmenter_snapshot_can_read_while_database_writer_is_active() {
		let dir = mwc_crates::tempfile::tempdir().unwrap();
		let chain = mine_chain(dir.path().to_str().unwrap(), 4);
		std::thread::scope(|scope| {
			let (done, finished) = mpsc::channel();
			let trees = chain.txhashset.write();
			let batch = chain.store.batch_write().unwrap();
			batch.set_bool_flag(store::PIBD_IN_PROGRESS, true).unwrap();
			let chain = &chain;
			scope.spawn(move || {
				global::set_local_chain_type(global::ChainTypes::AutomatedTesting);
				global::set_local_nrd_enabled(false);
				let segmenter = chain.segmenter(PibdArchive::Legacy).unwrap();
				assert_eq!(segmenter.header(), &chain.genesis());
				let _ = done.send(());
			});
			let result = finished.recv_timeout(Duration::from_secs(5));
			drop(batch);
			drop(trees);
			result.expect("segmenter waited for the database writer");
		});
	}

	#[test]
	fn segmenter_archive_height_uses_header_selected_by_head() {
		global::set_local_chain_type(global::ChainTypes::AutomatedTesting);
		global::set_local_nrd_enabled(false);
		let chain_dir = format!(
			"target/segmenter_canonical_head_height_{}",
			std::process::id()
		);
		let _ = fs::remove_dir_all(&chain_dir);

		// Put the canonical head exactly on an archive-period transition. Moving
		// only the redundant cached height down by one then selects the preceding
		// archive period if a caller trusts Tip.height directly.
		let head_height = u64::from(global::state_sync_threshold(0, PibdArchive::Current))
			+ global::txhashset_archive_interval(0);
		let chain = mine_chain(&chain_dir, head_height + 1);
		let canonical_head = chain.store.head().unwrap();
		assert_eq!(canonical_head.height, head_height);
		let canonical_archive_height = PibdArchive::Current.height(0, canonical_head.height);

		let mut stale_head = canonical_head;
		stale_head.height = stale_head.height.checked_sub(1).unwrap();
		let stale_archive_height = PibdArchive::Current.height(0, stale_head.height);
		assert_ne!(stale_archive_height, canonical_archive_height);
		let stale_archive_header = chain.get_header_by_height(stale_archive_height).unwrap();
		let canonical_archive_header = chain
			.get_header_by_height(canonical_archive_height)
			.unwrap();

		{
			let batch = chain.store.batch_write().unwrap();
			batch.save_body_head(&stale_head).unwrap();
			batch.commit().unwrap();
		}
		assert_eq!(chain.head().unwrap(), stale_head);

		let err = match chain.init_segmenter(PibdArchive::Current, &stale_archive_header) {
			Ok(_) => panic!("stale archive header unexpectedly initialized a segmenter"),
			Err(err) => err,
		};
		assert!(matches!(
			err,
			Error::ChainInSyncing(ref msg)
				if msg.contains(&format!("current archive height {}", canonical_archive_height))
		));

		// The public selector must also use the canonicalized height so callers
		// propose the candidate that init_segmenter will accept.
		assert_eq!(
			chain
				.txhashset_archive_header(PibdArchive::Current)
				.unwrap(),
			canonical_archive_header
		);
		let segmenter = chain.segmenter(PibdArchive::Current).unwrap();
		assert_eq!(segmenter.header(), &canonical_archive_header);
		assert!(segmenter.is_current());

		drop(chain);
		let _ = fs::remove_dir_all(&chain_dir);
	}

	#[test]
	fn pibd_state_generation_exhaustion_fails_closed() {
		global::set_local_chain_type(global::ChainTypes::AutomatedTesting);
		global::set_local_nrd_enabled(false);
		let secp = Secp256k1::with_caps(ContextFlag::Commit).unwrap();
		let chain_dir = format!(
			"target/pibd_state_generation_exhaustion_{}",
			std::process::id()
		);
		let _ = fs::remove_dir_all(&chain_dir);
		let chain = init_automated_test_chain(&chain_dir, &secp);
		let old_segmenter = chain.segmenter(PibdArchive::Current).unwrap();
		assert!(old_segmenter.is_current());

		chain
			.pibd_state_generation
			.store(u64::MAX, Ordering::SeqCst);

		let err = chain.reset_chain_head_to_genesis().unwrap_err();
		assert!(matches!(
			err,
			Error::DataOverflow(ref msg) if msg.contains("PIBD state generation exhausted")
		));
		assert_eq!(chain.pibd_state_generation.load(Ordering::SeqCst), u64::MAX);
		assert!(!old_segmenter.is_current());
		assert!(old_segmenter.bitmap_root().is_err());

		drop(chain);
		let _ = fs::remove_dir_all(&chain_dir);
	}

	#[test]
	fn rewind_bad_block_skips_detached_denied_child_after_parent_cleanup() {
		global::set_local_chain_type(global::ChainTypes::AutomatedTesting);
		global::set_local_nrd_enabled(false);
		let secp = Secp256k1::with_caps(ContextFlag::Commit).unwrap();
		let chain_dir = format!(
			"target/rewind_bad_block_detached_child_{}",
			std::process::id()
		);
		let _ = fs::remove_dir_all(&chain_dir);
		let chain = mine_chain(&chain_dir, 4);

		let denied_parent = chain.get_header_by_height(2).unwrap();
		let denied_parent_hash = denied_parent.hash(0).unwrap();
		let rewind_target = chain.get_header_by_height(1).unwrap();
		let rewind_target_tip = Tip::try_from_header(&rewind_target).unwrap();
		let detached_child = test_header(3, denied_parent_hash, 901);
		let detached_child_hash = detached_child.hash(0).unwrap();
		assert_ne!(
			detached_child_hash,
			chain.head_header().unwrap().hash(0).unwrap()
		);

		// Keep an off-chain child of the denied canonical parent. Rewinding the
		// parent removes its canonical header but intentionally does not scan and
		// delete arbitrary off-chain descendants.
		{
			let batch = chain.store.batch_write().unwrap();
			batch.save_block_header(&detached_child).unwrap();
			batch
				.save_body_tail(&Tip::try_from_header(&chain.genesis()).unwrap())
				.unwrap();
			batch.commit().unwrap();
		}

		chain
			.rewind_bad_block(&secp, &std::iter::once(denied_parent_hash).collect())
			.unwrap();
		assert_eq!(chain.head().unwrap(), rewind_target_tip);
		assert_eq!(chain.header_head().unwrap(), rewind_target_tip);
		assert!(chain.get_block_header(&denied_parent_hash).is_err());
		assert_eq!(
			chain.get_block_header(&detached_child_hash).unwrap(),
			detached_child
		);

		// The retained child now has a missing parent, but it is above and off both
		// active chains. It must be skipped without dereferencing prev_hash.
		chain
			.rewind_bad_block(&secp, &std::iter::once(detached_child_hash).collect())
			.unwrap();
		assert_eq!(chain.head().unwrap(), rewind_target_tip);
		assert_eq!(chain.header_head().unwrap(), rewind_target_tip);

		drop(chain);
		let _ = fs::remove_dir_all(&chain_dir);
	}

	#[test]
	fn rewind_bad_block_keeps_missing_active_ancestry_fatal() {
		global::set_local_chain_type(global::ChainTypes::AutomatedTesting);
		global::set_local_nrd_enabled(false);
		let secp = Secp256k1::with_caps(ContextFlag::Commit).unwrap();
		let chain_dir = format!(
			"target/rewind_bad_block_missing_active_parent_{}",
			std::process::id()
		);
		let _ = fs::remove_dir_all(&chain_dir);
		let chain = mine_chain(&chain_dir, 3);
		let denied_header = chain.head_header().unwrap();
		let denied_hash = denied_header.hash(0).unwrap();
		let parent_hash = denied_header.prev_hash;
		let body_head_before = chain.head().unwrap();
		let header_head_before = chain.header_head().unwrap();

		{
			let batch = chain.store.batch_write().unwrap();
			batch.delete_block_header(&parent_hash).unwrap();
			batch.commit().unwrap();
		}

		let err = chain
			.rewind_bad_block(&secp, &std::iter::once(denied_hash).collect())
			.unwrap_err();
		assert!(matches!(
			err,
			Error::StoreErr(mwc_store::Error::NotFoundErr(_), ref context)
				if context.contains("rewind_bad_block ancestry")
		));
		assert_eq!(chain.head().unwrap(), body_head_before);
		assert_eq!(chain.header_head().unwrap(), header_head_before);

		drop(chain);
		let _ = fs::remove_dir_all(&chain_dir);
	}

	#[test]
	fn rewind_bad_block_rejects_missing_retained_target_before_mutation() {
		global::set_local_chain_type(global::ChainTypes::AutomatedTesting);
		global::set_local_nrd_enabled(false);
		let secp = Secp256k1::with_caps(ContextFlag::Commit).unwrap();
		let chain_dir = format!(
			"target/rewind_bad_block_missing_retained_target_{}",
			std::process::id()
		);
		let _ = fs::remove_dir_all(&chain_dir);
		let chain = mine_chain(&chain_dir, 3);
		let denied_header = chain.head_header().unwrap();
		let denied_hash = denied_header.hash(0).unwrap();
		let target_header = chain
			.get_header_by_height(denied_header.height - 1)
			.unwrap();
		let target_hash = target_header.hash(0).unwrap();
		let body_head_before = chain.head().unwrap();
		let header_head_before = chain.header_head().unwrap();
		let body_tail = Tip::try_from_header(&chain.genesis()).unwrap();

		// Automated-testing compaction keeps BODY_TAIL at HEAD. Retain the
		// target, then model raw loss of its full-block record.
		{
			let batch = chain.store.batch_write().unwrap();
			batch.save_body_tail(&body_tail).unwrap();
			batch
				.db
				.delete(mwc_store::Table::BLOCKS, target_hash.as_bytes())
				.unwrap();
			batch.commit().unwrap();
		}

		let err = chain
			.rewind_bad_block(&secp, &std::iter::once(denied_hash).collect())
			.unwrap_err();
		assert!(matches!(
			err,
			Error::StoreErr(mwc_store::Error::NotFoundErr(_), ref context)
				if context.contains("rewind_bad_block body target preflight load full block")
		));
		assert_eq!(chain.head().unwrap(), body_head_before);
		assert_eq!(chain.header_head().unwrap(), header_head_before);
		assert_eq!(chain.tail().unwrap(), body_tail);
		assert_eq!(chain.get_block_header(&target_hash).unwrap(), target_header);
		assert!(chain.get_block_for_header(&denied_header).is_ok());
		assert!(chain.get_block_header(&denied_hash).is_ok());

		drop(chain);
		let _ = fs::remove_dir_all(&chain_dir);
	}

	#[test]
	fn rewind_bad_block_rejects_mismatched_retained_target_before_mutation() {
		global::set_local_chain_type(global::ChainTypes::AutomatedTesting);
		global::set_local_nrd_enabled(false);
		let secp = Secp256k1::with_caps(ContextFlag::Commit).unwrap();
		let chain_dir = format!(
			"target/rewind_bad_block_mismatched_retained_target_{}",
			std::process::id()
		);
		let _ = fs::remove_dir_all(&chain_dir);
		let chain = mine_chain(&chain_dir, 3);
		let denied_header = chain.head_header().unwrap();
		let denied_hash = denied_header.hash(0).unwrap();
		let target_header = chain
			.get_header_by_height(denied_header.height - 1)
			.unwrap();
		let target_hash = target_header.hash(0).unwrap();
		let mut corrupted_target = chain.get_block_for_header(&target_header).unwrap();
		corrupted_target.header.height = corrupted_target.header.height.saturating_add(1);
		assert_eq!(corrupted_target.hash(0).unwrap(), target_hash);
		assert_ne!(corrupted_target.header, target_header);
		let body_head_before = chain.head().unwrap();
		let header_head_before = chain.header_head().unwrap();
		let body_tail = Tip::try_from_header(&chain.genesis()).unwrap();

		// Bypass normal block-write validation to model a legacy or raw-corruption
		// record stored under the target hash with a different complete header.
		{
			let batch = chain.store.batch_write().unwrap();
			batch.save_body_tail(&body_tail).unwrap();
			batch
				.db
				.set(
					mwc_store::Table::BLOCKS,
					target_hash.as_bytes(),
					&corrupted_target,
				)
				.unwrap();
			batch.commit().unwrap();
		}

		let err = chain
			.rewind_bad_block(&secp, &std::iter::once(denied_hash).collect())
			.unwrap_err();
		assert!(matches!(
			err,
			Error::InvalidPersistedChainState(ref msg)
				if msg.contains("rewind_bad_block body target preflight")
					&& msg.contains("does not exactly match persisted ancestry header")
		));
		assert_eq!(chain.head().unwrap(), body_head_before);
		assert_eq!(chain.header_head().unwrap(), header_head_before);
		assert_eq!(chain.tail().unwrap(), body_tail);
		assert_eq!(chain.get_block_header(&target_hash).unwrap(), target_header);
		assert_eq!(
			chain.store.get_block(&target_hash).unwrap().header,
			corrupted_target.header
		);
		assert!(chain.get_block_for_header(&denied_header).is_ok());
		assert!(chain.get_block_header(&denied_hash).is_ok());

		drop(chain);
		let _ = fs::remove_dir_all(&chain_dir);
	}

	// Deny the tip while a reader holds the original snapshot. That reader
	// must retain the block and both old heads. A new reader must see both
	// heads at the parent and the denied block gone.
	#[test]
	fn rewind_bad_block_preserves_existing_read_snapshot() {
		let dir = mwc_crates::tempfile::tempdir().unwrap();
		let chain = mine_chain(dir.path().to_str().unwrap(), 3);
		let secp = Secp256k1::with_caps(ContextFlag::Commit).unwrap();
		let before = chain.store.batch_read().unwrap();
		let denied = before.head().unwrap();
		let parent = before.get_block_header(&denied.prev_block_h).unwrap();
		let parent_tip = Tip::try_from_header(&parent).unwrap();

		chain
			.apply_invalid_blocks(&secp, HashSet::from([denied.last_block_h]))
			.unwrap();

		assert_eq!(before.head().unwrap(), denied);
		assert_eq!(before.header_head().unwrap(), denied);
		assert!(before.block_exists(&denied.last_block_h).unwrap());
		let after = chain.store.batch_read().unwrap();
		assert_eq!(after.head().unwrap(), parent_tip);
		assert_eq!(after.header_head().unwrap(), parent_tip);
		assert!(!after.block_exists(&denied.last_block_h).unwrap());
		pipe::release_context_data(chain.get_context_id());
	}

	fn assert_successful_reset_invalidates_segmenters<F>(chain: &Chain, reset: F)
	where
		F: FnOnce() -> Result<(), Error>,
	{
		let old_segmenter = chain.segmenter(PibdArchive::Current).unwrap();
		let legacy = chain.segmenter(PibdArchive::Legacy).unwrap();
		assert!(old_segmenter.is_current());
		assert!(old_segmenter.bitmap_root().is_ok());
		assert!(legacy.bitmap_root().is_ok());
		let generation_before = chain.pibd_state_generation.load(Ordering::SeqCst);

		reset().unwrap();

		assert_eq!(
			chain.pibd_state_generation.load(Ordering::SeqCst),
			generation_before + 1
		);
		assert!(!old_segmenter.is_current());
		assert!(old_segmenter.bitmap_root().is_err());
		assert!(legacy.bitmap_root().is_err());
		for slot in [&chain.pibd_segmenter_current, &chain.pibd_segmenter_legacy] {
			assert!(!slot.read().as_ref().unwrap().is_current());
		}

		let fresh_segmenter = chain.segmenter(PibdArchive::Current).unwrap();
		assert!(fresh_segmenter.is_current());
		assert!(fresh_segmenter.bitmap_root().is_ok());
	}

	#[test]
	fn successful_resets_invalidate_cached_and_cloned_segmenters() {
		global::set_local_chain_type(global::ChainTypes::AutomatedTesting);
		global::set_local_nrd_enabled(false);
		let secp = Secp256k1::with_caps(ContextFlag::Commit).unwrap();
		let chain_dir = format!(
			"target/successful_resets_invalidate_segmenters_{}",
			std::process::id()
		);
		let _ = fs::remove_dir_all(&chain_dir);
		let chain = init_automated_test_chain(&chain_dir, &secp);
		let genesis = chain.genesis();

		assert_successful_reset_invalidates_segmenters(&chain, || {
			chain
				.reset_chain_head(&secp, &genesis, ChainHeadReset::Both)
				.map(|_| ())
		});
		assert_successful_reset_invalidates_segmenters(&chain, || {
			chain.reset_pibd_chain(crate::PibdResetMode::Body)
		});
		assert_successful_reset_invalidates_segmenters(&chain, || {
			chain.reset_pibd_chain(PibdResetMode::Both)
		});
		assert_successful_reset_invalidates_segmenters(&chain, || {
			chain.reset_chain_head_to_genesis()
		});

		drop(chain);
		let _ = fs::remove_dir_all(&chain_dir);
	}

	// Install a header that the test PoW verifier rejects. A PIBD body reset
	// must keep it, while an explicit reset must fail without moving the tip.
	#[test]
	fn pibd_reset_skips_but_explicit_reset_validates_retained_headers() {
		global::set_local_chain_type(global::ChainTypes::AutomatedTesting);
		global::set_local_nrd_enabled(false);
		let secp = Secp256k1::with_caps(ContextFlag::Commit).unwrap();
		let chain_dir = format!(
			"target/pibd_reset_skips_retained_header_validation_{}",
			std::process::id()
		);
		let _ = fs::remove_dir_all(&chain_dir);
		let genesis = global::get_genesis_block(&secp, 0).unwrap();
		let chain = Chain::init(
			&secp,
			0,
			chain_dir.clone(),
			Arc::new(crate::types::NoopAdapter {}),
			genesis.clone(),
			reject_non_genesis_pow,
			false,
			HashSet::new(),
			None,
			None,
			false,
		)
		.unwrap();

		let header = test_header(1, genesis.hash(0).unwrap(), 1);
		let header_tip = Tip::try_from_header(&header).unwrap();
		{
			let mut header_pmmr = chain.header_pmmr.write();
			let mut batch = chain.store.batch_write().unwrap();
			txhashset::header_extending(&mut header_pmmr, &mut batch, |ext, batch| {
				ext.apply_header_in_batch(&header)?;
				batch.save_block_header(&header)?;
				batch.save_header_head(&header_tip)?;
				Ok(())
			})
			.unwrap();
			batch.commit().unwrap();
		}

		// PIBD resets keep the selected headers. Explicit resets recheck PoW.
		chain.reset_pibd_chain(crate::PibdResetMode::Body).unwrap();
		assert_eq!(chain.header_head().unwrap(), header_tip);
		let err = chain.reset_chain_head_to_genesis().unwrap_err();
		assert!(
			matches!(
				&err,
				Error::InvalidPersistedChainState(msg)
					if msg.contains("forced non-genesis PoW failure")
			),
			"unexpected explicit reset error: {:?}",
			err
		);
		assert_eq!(chain.header_head().unwrap(), header_tip);

		drop(chain);
		let _ = fs::remove_dir_all(&chain_dir);
	}

	#[test]
	fn process_block_header_rejects_mismatched_context_before_hashing() {
		global::set_local_chain_type(global::ChainTypes::AutomatedTesting);
		global::set_local_nrd_enabled(false);
		let secp = Secp256k1::with_caps(ContextFlag::Commit).unwrap();
		let chain_dir = format!(
			"target/process_block_header_context_mismatch_{}",
			std::process::id()
		);
		let _ = fs::remove_dir_all(&chain_dir);
		let chain = init_automated_test_chain(&chain_dir, &secp);
		let header_head_before = chain.header_head().unwrap();

		let mut header = chain.genesis();
		header.pow.proof.context_id = u32::MAX;
		let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
			chain.process_block_header(&header, Options::SKIP_POW)
		}));
		let err = result
			.expect("context mismatch must return an error instead of panicking")
			.unwrap_err();
		assert!(err.is_bad_data());
		match err {
			Error::InvalidHeaderContext { expected, actual } => {
				assert_eq!(expected, chain.get_context_id());
				assert_eq!(actual, u32::MAX);
			}
			other => panic!("unexpected context mismatch error: {:?}", other),
		}
		assert_eq!(chain.header_head().unwrap(), header_head_before);

		drop(chain);
		let _ = fs::remove_dir_all(&chain_dir);
	}

	#[test]
	fn missing_parent_header_validates_pow_before_returning_orphan() {
		global::set_local_chain_type(global::ChainTypes::AutomatedTesting);
		global::set_local_nrd_enabled(false);
		let secp = Secp256k1::with_caps(ContextFlag::Commit).unwrap();
		let chain_dir = format!(
			"target/missing_parent_header_pow_validation_{}",
			std::process::id()
		);
		let _ = fs::remove_dir_all(&chain_dir);
		let chain = Chain::init(
			&secp,
			0,
			chain_dir.clone(),
			Arc::new(crate::types::NoopAdapter {}),
			global::get_genesis_block(&secp, 0).unwrap(),
			reject_non_genesis_pow,
			false,
			HashSet::new(),
			None,
			None,
			false,
		)
		.unwrap();

		let mut header = BlockHeader::default(0);
		header.height = 1;
		header.prev_hash = Hash::from_vec(&[0xa5; Hash::LEN]);
		*header
			.pow
			.proof
			.nonces
			.last_mut()
			.expect("automated-test proof has at least one nonce") = 1;
		assert_ne!(header.hash(0).unwrap(), chain.head().unwrap().last_block_h);

		let err = chain
			.process_block_header(&header, Options::NONE)
			.unwrap_err();
		assert!(matches!(err, Error::InvalidPow));

		drop(chain);
		let _ = fs::remove_dir_all(&chain_dir);
	}

	#[test]
	fn reset_chain_head_rejects_mismatched_context_before_hashing() {
		global::set_local_chain_type(global::ChainTypes::AutomatedTesting);
		global::set_local_nrd_enabled(false);
		let secp = Secp256k1::with_caps(ContextFlag::Commit).unwrap();
		let chain_dir = format!(
			"target/reset_chain_head_context_mismatch_{}",
			std::process::id()
		);
		let _ = fs::remove_dir_all(&chain_dir);
		let chain = init_automated_test_chain(&chain_dir, &secp);
		let body_head_before = chain.head().unwrap();
		let header_head_before = chain.header_head().unwrap();

		let mut header = chain.genesis();
		header.pow.proof.context_id = u32::MAX;
		let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
			chain.reset_chain_head(&secp, &header, ChainHeadReset::Both)
		}));
		let err = result
			.expect("context mismatch must return an error instead of panicking")
			.unwrap_err();
		assert!(matches!(
			err,
			Error::InvalidHeaderContext { expected, actual }
				if expected == chain.get_context_id() && actual == u32::MAX
		));

		// Keep the state helper safe if a future internal caller bypasses operation
		// preparation and invokes it directly.
		let state_result = {
			let mut header_pmmr = chain.header_pmmr.write();
			let mut txhashset = chain.txhashset.write();
			std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
				reset_chain_head_state(
					&chain.store,
					&mut header_pmmr,
					&mut txhashset,
					&secp,
					&header,
					ChainHeadReset::Both,
				)
			}))
		};
		let err = state_result
			.expect("state context mismatch must return an error instead of panicking")
			.unwrap_err();
		assert!(matches!(
			err,
			Error::InvalidHeaderContext { expected, actual }
				if expected == chain.get_context_id() && actual == u32::MAX
		));

		assert_eq!(chain.head().unwrap(), body_head_before);
		assert_eq!(chain.header_head().unwrap(), header_head_before);

		drop(chain);
		let _ = fs::remove_dir_all(&chain_dir);
	}

	fn retained_test_block(height: u64, prev_hash: Hash, proof_nonce: u64) -> Block {
		let mut block = Block::default(0);
		block.header.height = height;
		block.header.prev_hash = prev_hash;
		if let Some(last_nonce) = block.header.pow.proof.nonces.last_mut() {
			*last_nonce = proof_nonce;
		}
		if consensus::is_coinbase_binding_enabled(0, height) {
			// Storage-only fixture: use a valid point for the required wire field.
			// These deliberately empty bodies are never consensus-validated.
			let secp = Secp256k1::with_caps(ContextFlag::None).unwrap();
			let bytes = mwc_util::from_hex(
				"0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
			)
			.unwrap();
			block.coinbase_opening =
				Some(mwc_crates::secp::s2c::Opening::from_slice(&secp, &bytes).unwrap());
		}
		block
	}

	fn init_automated_test_chain(chain_dir: &str, secp: &Secp256k1) -> Chain {
		Chain::init(
			secp,
			0,
			chain_dir.to_owned(),
			Arc::new(crate::types::NoopAdapter {}),
			global::get_genesis_block(secp, 0).unwrap(),
			pow::verify_size,
			false,
			HashSet::new(),
			None,
			None,
			false,
		)
		.unwrap()
	}

	fn test_header(height: u64, prev_hash: Hash, proof_nonce: u64) -> BlockHeader {
		let mut header = BlockHeader::default(0);
		header.height = height;
		header.prev_hash = prev_hash;
		header.pow.proof.nonces[0] = proof_nonce;
		header
	}

	#[test]
	fn reset_chain_head_requires_target_full_block() {
		global::set_local_chain_type(global::ChainTypes::AutomatedTesting);
		global::set_local_nrd_enabled(false);
		let secp = Secp256k1::with_caps(ContextFlag::Commit).unwrap();
		let chain_dir = format!("target/reset_target_block_{}", std::process::id());
		let _ = fs::remove_dir_all(&chain_dir);
		let chain = init_automated_test_chain(&chain_dir, &secp);
		let genesis = chain.genesis.clone();
		let genesis_hash = genesis.hash(0).unwrap();
		{
			let batch = chain.store.batch_write().unwrap();
			batch
				.db
				.delete(mwc_store::Table::BLOCKS, genesis_hash.as_bytes())
				.unwrap();
			batch.commit().unwrap();
		}

		let mut header_pmmr = chain.header_pmmr.write();
		let mut txhashset = chain.txhashset.write();
		let err = reset_chain_head_state(
			&chain.store,
			&mut header_pmmr,
			&mut txhashset,
			&secp,
			&genesis.header,
			ChainHeadReset::Both,
		)
		.unwrap_err();
		assert!(matches!(
			err,
			Error::StoreErr(_, context)
				if context.contains("reset_chain_head target preflight load full block")
		));

		drop(txhashset);
		drop(header_pmmr);
		drop(chain);
		let _ = fs::remove_dir_all(&chain_dir);
	}

	#[test]
	fn reset_chain_head_preserves_body_tail_ancestry() {
		global::set_local_chain_type(global::ChainTypes::AutomatedTesting);
		global::set_local_nrd_enabled(false);
		let secp = Secp256k1::with_caps(ContextFlag::Commit).unwrap();
		let chain_dir = format!("target/reset_body_tail_{}", std::process::id());
		let _ = fs::remove_dir_all(&chain_dir);
		let chain = init_automated_test_chain(&chain_dir, &secp);
		let genesis = chain.genesis.clone();
		let main_1 = retained_test_block(1, genesis.hash(0).unwrap(), 601);
		let main_2 = retained_test_block(2, main_1.hash(0).unwrap(), 602);
		let fork_1 = retained_test_block(1, genesis.hash(0).unwrap(), 701);
		let fork_2 = retained_test_block(2, fork_1.hash(0).unwrap(), 702);
		let body_head = Tip::try_from_header(&main_2.header).unwrap();
		let body_tail = Tip::try_from_header(&main_1.header).unwrap();
		{
			let batch = chain.store.batch_write().unwrap();
			for block in [&main_1, &main_2, &fork_1, &fork_2] {
				batch.save_block_header(&block.header).unwrap();
				batch.save_block(block).unwrap();
			}
			batch.save_body_head(&body_head).unwrap();
			batch.save_body_tail(&body_tail).unwrap();
			batch.commit().unwrap();
		}

		let mut header_pmmr = chain.header_pmmr.write();
		let mut txhashset = chain.txhashset.write();
		let below_tail = reset_chain_head_state(
			&chain.store,
			&mut header_pmmr,
			&mut txhashset,
			&secp,
			&genesis.header,
			ChainHeadReset::Both,
		)
		.unwrap_err();
		assert!(matches!(below_tail, Error::Other(msg) if msg.contains("below BODY_TAIL")));

		let wrong_fork = reset_chain_head_state(
			&chain.store,
			&mut header_pmmr,
			&mut txhashset,
			&secp,
			&fork_2.header,
			ChainHeadReset::Both,
		)
		.unwrap_err();
		assert!(matches!(
			wrong_fork,
			Error::Other(msg) if msg.contains("does not contain BODY_TAIL")
		));

		drop(txhashset);
		drop(header_pmmr);
		drop(chain);
		let _ = fs::remove_dir_all(&chain_dir);
	}

	#[test]
	fn remove_historical_blocks_aborts_when_tail_moved_backward() {
		global::set_local_chain_type(global::ChainTypes::AutomatedTesting);
		global::set_local_nrd_enabled(false);
		let secp = Secp256k1::with_caps(ContextFlag::Commit).unwrap();
		let chain_dir = format!(
			"target/remove_historical_blocks_stale_tail_{}",
			std::process::id()
		);
		let _ = fs::remove_dir_all(&chain_dir);
		let chain = init_automated_test_chain(&chain_dir, &secp);
		let store = chain.get_store_for_tests();
		let genesis_header = chain.genesis();
		let genesis_hash = genesis_header.hash(0).unwrap();

		// Persist headers and full blocks above genesis as cleanup candidates.
		let mut blocks = Vec::new();
		{
			let batch = store.batch_write().unwrap();
			let mut prev_hash = genesis_hash;
			for n in 1..=5u64 {
				let block = retained_test_block(n, prev_hash, n);
				prev_hash = block.hash(0).unwrap();
				batch.save_block_header(&block.header).unwrap();
				batch.save_block(&block).unwrap();
				blocks.push(block);
			}
			// Tail as captured by a completed compaction at height 3.
			let stale_tail = Tip::try_from_header(&blocks[2].header).unwrap();
			batch.save_body_tail(&stale_tail).unwrap();
			batch.commit().unwrap();
		}
		let stale_tail_header = blocks[2].header.clone();

		// Simulate a concurrent reset_pibd_chain/reset_chain_head_to_genesis
		// landing between compaction and cleanup: BODY_TAIL drops to genesis.
		{
			let batch = store.batch_write().unwrap();
			batch
				.save_body_tail(&Tip::try_from_header(&genesis_header).unwrap())
				.unwrap();
			batch.commit().unwrap();
		}

		let stop_state = StopState::new();
		let err = chain
			.remove_historical_blocks(&stale_tail_header, &stop_state)
			.unwrap_err();
		assert!(matches!(
			err,
			Error::InvalidPersistedChainState(ref msg) if msg.contains("tail moved backward")
		));

		// Nothing may have been deleted: the genesis block and the candidates
		// below the stale cutoff are required chain state again.
		chain.get_block_for_header(&genesis_header).unwrap();
		for block in &blocks {
			chain.get_block_for_header(&block.header).unwrap();
		}

		// The selector is authoritative and the height is only a cache. A
		// reset with a stale high cached height must still be recognized as a
		// backward move and must not authorize deletion below that cache.
		{
			let mut reset_tail = Tip::try_from_header(&genesis_header).unwrap();
			reset_tail.height = stale_tail_header.height;
			let batch = store.batch_write().unwrap();
			batch.save_body_tail(&reset_tail).unwrap();
			batch.commit().unwrap();
		}
		let err = chain
			.remove_historical_blocks(&stale_tail_header, &stop_state)
			.unwrap_err();
		assert!(matches!(
			err,
			Error::InvalidPersistedChainState(ref msg) if msg.contains("tail moved backward")
		));
		chain.get_block_for_header(&genesis_header).unwrap();
		for block in &blocks {
			chain.get_block_for_header(&block.header).unwrap();
		}

		// With the tail restored at the cutoff, cleanup proceeds normally.
		{
			let batch = store.batch_write().unwrap();
			batch
				.save_body_tail(&Tip::try_from_header(&stale_tail_header).unwrap())
				.unwrap();
			batch.commit().unwrap();
		}
		chain
			.remove_historical_blocks(&stale_tail_header, &stop_state)
			.unwrap();
		assert!(chain.get_block_for_header(&genesis_header).is_err());
		for block in &blocks[..2] {
			assert!(chain.get_block_for_header(&block.header).is_err());
		}
		for block in &blocks[2..] {
			chain.get_block_for_header(&block.header).unwrap();
		}

		drop(store);
		let _ = fs::remove_dir_all(&chain_dir);
	}

	#[test]
	fn remove_historical_blocks_rejects_cutoff_off_current_tail_chain() {
		global::set_local_chain_type(global::ChainTypes::AutomatedTesting);
		global::set_local_nrd_enabled(false);
		let secp = Secp256k1::with_caps(ContextFlag::Commit).unwrap();
		let chain_dir = format!(
			"target/remove_historical_blocks_off_chain_tail_{}",
			std::process::id()
		);
		let _ = fs::remove_dir_all(&chain_dir);
		let chain = init_automated_test_chain(&chain_dir, &secp);
		let store = chain.get_store_for_tests();
		let genesis_hash = chain.genesis().hash(0).unwrap();

		let main_1 = retained_test_block(1, genesis_hash, 101);
		let main_2 = retained_test_block(2, main_1.hash(0).unwrap(), 102);
		let main_3 = retained_test_block(3, main_2.hash(0).unwrap(), 103);
		let fork_1 = retained_test_block(1, genesis_hash, 201);
		let fork_2 = retained_test_block(2, fork_1.hash(0).unwrap(), 202);
		let fork_3 = retained_test_block(3, fork_2.hash(0).unwrap(), 203);
		let blocks = [&main_1, &main_2, &main_3, &fork_1, &fork_2, &fork_3];
		{
			let batch = store.batch_write().unwrap();
			for block in blocks {
				batch.save_block_header(&block.header).unwrap();
				batch.save_block(block).unwrap();
			}
			batch
				.save_body_tail(&Tip::try_from_header(&fork_3.header).unwrap())
				.unwrap();
			batch.commit().unwrap();
		}

		let stop_state = StopState::new();
		let err = chain
			.remove_historical_blocks(&main_3.header, &stop_state)
			.unwrap_err();
		assert!(matches!(
			err,
			Error::InvalidPersistedChainState(ref msg) if msg.contains("is not an ancestor")
		));

		chain.get_block_for_header(&chain.genesis()).unwrap();
		for block in blocks {
			chain.get_block_for_header(&block.header).unwrap();
		}

		drop(store);
		let _ = fs::remove_dir_all(&chain_dir);
	}

	#[test]
	fn canonical_tip_header_rejects_misindexed_header() {
		global::set_local_chain_type(global::ChainTypes::AutomatedTesting);
		global::set_local_nrd_enabled(false);
		let chain_dir = format!(
			"target/canonical_tip_header_rejects_misindexed_header_{}",
			std::process::id()
		);
		let _ = fs::remove_dir_all(&chain_dir);
		let store = ChainStateStore::new(0, &chain_dir).unwrap();
		let header = BlockHeader::default(0);
		let actual_hash = header.hash(0).unwrap();
		let selected_hash = Hash::from_vec(&[7; Hash::LEN]);
		assert_ne!(selected_hash, actual_hash);

		let mut persisted = Tip::try_from_header(&header).unwrap();
		persisted.last_block_h = selected_hash;
		{
			let batch = store.batch_write().unwrap();
			batch
				.db
				.set(mwc_store::Table::HEADERS, selected_hash.as_bytes(), &header)
				.unwrap();
			batch.commit().unwrap();
		}

		let batch = store.batch_read().unwrap();
		let err = canonical_tip_header("HEAD", &persisted, &batch).unwrap_err();
		assert!(matches!(
			err,
			Error::InvalidPersistedChainState(msg)
				if msg.contains("HEAD header key/hash mismatch")
					&& msg.contains(&selected_hash.to_string())
					&& msg.contains(&actual_hash.to_string())
		));

		drop(batch);
		drop(store);
		let _ = fs::remove_dir_all(&chain_dir);
	}

	#[test]
	fn body_chain_lookups_reject_misindexed_anchor_without_traversal() {
		global::set_local_chain_type(global::ChainTypes::AutomatedTesting);
		global::set_local_nrd_enabled(false);
		let secp = Secp256k1::with_caps(ContextFlag::Commit).unwrap();
		let chain_dir = format!("target/body_chain_misindexed_anchor_{}", std::process::id());
		let _ = fs::remove_dir_all(&chain_dir);
		let chain = init_automated_test_chain(&chain_dir, &secp);
		let store = chain.get_store_for_tests();

		let header = retained_test_block(5, Hash::from_vec(&[1; Hash::LEN]), 17).header;
		let actual_hash = header.hash(0).unwrap();
		let selected_hash = Hash::from_vec(&[7; Hash::LEN]);
		assert_ne!(selected_hash, actual_hash);
		let mut body_head = Tip::try_from_header(&header).unwrap();
		body_head.last_block_h = selected_hash;

		{
			let batch = store.batch_write().unwrap();
			// Bypass the normal header write invariant to model a misindexed
			// persisted record selected by BODY_HEAD.
			batch
				.db
				.set(mwc_store::Table::HEADERS, selected_hash.as_bytes(), &header)
				.unwrap();
			batch.commit().unwrap();
		}

		let header_pmmr_handle = chain.get_header_pmmr_for_test();
		let header_pmmr = header_pmmr_handle.read();
		let batch = store.batch_read().unwrap();
		let slow_err = chain
			.body_chain_header_at_height(&batch, &body_head, header.height)
			.unwrap_err();
		let fast_err = chain
			.body_chain_header_at_height_maybe_fast(&header_pmmr, &batch, &body_head, header.height)
			.unwrap_err();
		let batched_membership_err = chain
			.check_body_chain_membership(&batch, &header, &body_head)
			.unwrap_err();

		for err in [slow_err, fast_err, batched_membership_err] {
			assert!(matches!(
				err,
				Error::InvalidPersistedChainState(msg)
					if msg.contains("BODY_HEAD header key/hash mismatch")
						&& msg.contains(&selected_hash.to_string())
						&& msg.contains(&actual_hash.to_string())
			));
		}
		drop(batch);
		drop(header_pmmr);
		drop(header_pmmr_handle);

		let membership_err = chain.is_on_body_chain(&header, body_head).unwrap_err();
		assert!(matches!(
		membership_err,
		Error::InvalidPersistedChainState(msg)
			if msg.contains("BODY_HEAD header key/hash mismatch")
		));

		drop(chain);
		drop(store);
		let _ = fs::remove_dir_all(&chain_dir);
	}

	#[test]
	fn body_chain_fast_lookup_rejects_misindexed_header_head_before_zero_step() {
		global::set_local_chain_type(global::ChainTypes::AutomatedTesting);
		global::set_local_nrd_enabled(false);
		let secp = Secp256k1::with_caps(ContextFlag::Commit).unwrap();
		let chain_dir = format!(
			"target/body_chain_misindexed_header_head_{}",
			std::process::id()
		);
		let _ = fs::remove_dir_all(&chain_dir);
		let chain = init_automated_test_chain(&chain_dir, &secp);
		let store = chain.get_store_for_tests();
		let body_head = chain.head().unwrap();
		let header = chain.genesis();
		let actual_hash = header.hash(0).unwrap();
		let selected_hash = Hash::from_vec(&[7; Hash::LEN]);
		assert_ne!(selected_hash, actual_hash);
		let mut header_head = Tip::try_from_header(&header).unwrap();
		header_head.last_block_h = selected_hash;

		{
			let batch = store.batch_write().unwrap();
			// Bypass the normal header write invariant to model a misindexed
			// persisted record selected by HEADER_HEAD.
			batch
				.db
				.set(mwc_store::Table::HEADERS, selected_hash.as_bytes(), &header)
				.unwrap();
			batch.save_header_head(&header_head).unwrap();
			batch.commit().unwrap();
		}

		let header_pmmr_handle = chain.get_header_pmmr_for_test();
		let header_pmmr = header_pmmr_handle.read();
		let batch = store.batch_read().unwrap();
		let err = chain
			.body_chain_header_at_height_maybe_fast(
				&header_pmmr,
				&batch,
				&body_head,
				body_head.height,
			)
			.unwrap_err();
		assert!(matches!(
			err,
			Error::InvalidPersistedChainState(msg)
				if msg.contains("HEADER_HEAD header key/hash mismatch")
					&& msg.contains(&selected_hash.to_string())
					&& msg.contains(&actual_hash.to_string())
		));

		drop(batch);
		drop(header_pmmr);
		drop(header_pmmr_handle);
		drop(chain);
		drop(store);
		let _ = fs::remove_dir_all(&chain_dir);
	}

	#[test]
	fn body_chain_fast_lookup_uses_canonical_header_head_height() {
		global::set_local_chain_type(global::ChainTypes::AutomatedTesting);
		global::set_local_nrd_enabled(false);
		let secp = Secp256k1::with_caps(ContextFlag::Commit).unwrap();
		let chain_dir = format!(
			"target/body_chain_canonical_header_head_height_{}",
			std::process::id()
		);
		let _ = fs::remove_dir_all(&chain_dir);
		let chain = init_automated_test_chain(&chain_dir, &secp);
		let store = chain.get_store_for_tests();
		let genesis = chain.genesis();
		let genesis_hash = genesis.hash(0).unwrap();
		let body_header = retained_test_block(1, genesis_hash, 23).header;
		let body_head = Tip::try_from_header(&body_header).unwrap();
		let mut stale_header_head = Tip::try_from_header(&genesis).unwrap();
		stale_header_head.height = body_header.height;

		{
			let batch = store.batch_write().unwrap();
			batch.save_block_header(&body_header).unwrap();
			batch.save_header_head(&stale_header_head).unwrap();
			batch.commit().unwrap();
		}

		let header_pmmr_handle = chain.get_header_pmmr_for_test();
		let header_pmmr = header_pmmr_handle.read();
		let batch = store.batch_read().unwrap();
		let resolved = chain
			.body_chain_header_at_height_maybe_fast(&header_pmmr, &batch, &body_head, 0)
			.unwrap();
		assert_eq!(resolved, genesis);

		drop(batch);
		drop(header_pmmr);
		drop(header_pmmr_handle);
		drop(chain);
		drop(store);
		let _ = fs::remove_dir_all(&chain_dir);
	}

	#[test]
	fn body_chain_fast_lookup_rejects_target_header_hash_data_split() {
		global::set_local_chain_type(global::ChainTypes::AutomatedTesting);
		global::set_local_nrd_enabled(false);
		let secp = Secp256k1::with_caps(ContextFlag::Commit).unwrap();
		let chain_dir = format!(
			"target/body_chain_fast_target_header_split_{}",
			std::process::id()
		);

		let _ = fs::remove_dir_all(&chain_dir);

		let chain = init_automated_test_chain(&chain_dir, &secp);
		let store = chain.get_store_for_tests();
		let context_id = chain.get_context_id();
		let genesis = chain.genesis();
		let genesis_hash = genesis.hash(context_id).unwrap();
		let canonical_target = test_header(1, genesis_hash, 31);
		let redirected_target = test_header(1, genesis_hash, 32);
		let body_header = test_header(2, canonical_target.hash(context_id).unwrap(), 33);
		assert_ne!(
			canonical_target.hash(context_id).unwrap(),
			redirected_target.hash(context_id).unwrap()
		);

		let body_head = Tip::try_from_header(&body_header).unwrap();
		{
			let batch = store.batch_write().unwrap();
			batch.save_block_header(&canonical_target).unwrap();
			batch.save_block_header(&redirected_target).unwrap();
			batch.save_block_header(&body_header).unwrap();
			batch.save_body_head(&body_head).unwrap();
			batch.save_header_head(&body_head).unwrap();
			batch.commit().unwrap();
		}

		// Keep the canonical leaf hash at height one while redirecting its
		// independently stored HeaderEntry to another same-height header.
		let corrupt_header_pmmr = HeaderPMMR::new(&chain.store);
		{
			let tx = chain.store.batch_write().unwrap();
			let mut corrupt_header_pmmr = HeaderPMMR::from_batch(&tx).unwrap();
			corrupt_header_pmmr
				.backend
				.rewind(0, &Bitmap::new())
				.unwrap();

			let genesis_leaf_hash = genesis.hash_with_index(context_id, 0).unwrap();
			let canonical_target_leaf_hash =
				canonical_target.hash_with_index(context_id, 1).unwrap();
			let parent_hash = (genesis_leaf_hash, canonical_target_leaf_hash)
				.hash_with_index(context_id, 2)
				.unwrap();
			let body_leaf_hash = body_header.hash_with_index(context_id, 3).unwrap();
			corrupt_header_pmmr
				.backend
				.append(&genesis, &[genesis_leaf_hash])
				.unwrap();
			corrupt_header_pmmr
				.backend
				.append(
					&redirected_target,
					&[canonical_target_leaf_hash, parent_hash],
				)
				.unwrap();
			corrupt_header_pmmr
				.backend
				.append(&body_header, &[body_leaf_hash])
				.unwrap();

			tx.commit().unwrap();
		}

		let batch = store.batch_read().unwrap();
		let err = chain
			.body_chain_header_at_height_maybe_fast(
				&corrupt_header_pmmr,
				&batch,
				&body_head,
				canonical_target.height,
			)
			.unwrap_err();
		assert!(matches!(
			err,
			Error::InvalidPersistedChainState(msg)
				if msg.contains("does not authenticate loaded header")
		));

		drop(batch);
		drop(corrupt_header_pmmr);
		drop(chain);
		drop(store);
		let _ = fs::remove_dir_all(&chain_dir);
	}

	#[test]
	fn body_chain_lookups_use_canonical_anchor_height() {
		global::set_local_chain_type(global::ChainTypes::AutomatedTesting);
		global::set_local_nrd_enabled(false);
		let secp = Secp256k1::with_caps(ContextFlag::Commit).unwrap();
		let chain_dir = format!(
			"target/body_chain_canonical_anchor_height_{}",
			std::process::id()
		);
		let _ = fs::remove_dir_all(&chain_dir);
		let chain = init_automated_test_chain(&chain_dir, &secp);
		let store = chain.get_store_for_tests();

		let mut predecessor = retained_test_block(4, Hash::from_vec(&[1; Hash::LEN]), 18).header;
		predecessor.output_mmr_size = 10;
		let predecessor_hash = predecessor.hash(chain.get_context_id()).unwrap();
		let mut header = retained_test_block(5, predecessor_hash, 19).header;
		header.output_mmr_size = 12;
		let canonical_head = Tip::try_from_header(&header).unwrap();
		let mut stale_low = canonical_head;
		stale_low.height = header.height - 1;
		let mut stale_high = canonical_head;
		stale_high.height = header.height + 1;
		{
			let batch = store.batch_write().unwrap();
			batch.save_block_header(&predecessor).unwrap();
			batch.save_block_header(&header).unwrap();
			batch.commit().unwrap();
		}

		assert!(chain.is_on_body_chain(&header, stale_low).unwrap());

		let header_pmmr_handle = chain.get_header_pmmr_for_test();
		let header_pmmr = header_pmmr_handle.read();
		let batch = store.batch_read().unwrap();
		assert_eq!(
			chain
				.body_chain_header_at_height(&batch, &stale_low, header.height)
				.unwrap(),
			header
		);
		assert_eq!(
			chain
				.body_chain_header_at_height_maybe_fast(
					&header_pmmr,
					&batch,
					&stale_low,
					header.height,
				)
				.unwrap(),
			header
		);
		assert!(chain
			.check_body_chain_membership(&batch, &header, &stale_low)
			.unwrap());
		assert_eq!(
			chain
				.body_chain_header_for_output_pos(
					&header_pmmr,
					&batch,
					&stale_low,
					CommitPos {
						pos: 11,
						height: header.height,
					},
				)
				.unwrap(),
			Some(header.clone())
		);
		assert_eq!(
			chain
				.body_chain_header_for_output_pos(
					&header_pmmr,
					&batch,
					&stale_high,
					CommitPos {
						pos: 13,
						height: header.height + 1,
					},
				)
				.unwrap(),
			None
		);

		let slow_err = chain
			.body_chain_header_at_height(&batch, &stale_high, header.height + 1)
			.unwrap_err();
		let fast_err = chain
			.body_chain_header_at_height_maybe_fast(
				&header_pmmr,
				&batch,
				&stale_high,
				header.height + 1,
			)
			.unwrap_err();
		for err in [slow_err, fast_err] {
			assert!(matches!(
				err,
				Error::ChainInSyncing(msg)
					if msg.contains("body chain head is at 5, below requested height 6")
			));
		}

		drop(batch);
		drop(header_pmmr);
		drop(header_pmmr_handle);
		drop(chain);
		drop(store);
		let _ = fs::remove_dir_all(&chain_dir);
	}

	#[test]
	fn missing_head_freshness_rejects_auxiliary_cache_state() {
		global::set_local_chain_type(global::ChainTypes::AutomatedTesting);
		global::set_local_nrd_enabled(false);
		let secp = Secp256k1::with_caps(ContextFlag::Commit).unwrap();
		let chain_dir = format!(
			"target/missing_head_auxiliary_cache_state_{}",
			std::process::id()
		);
		let _ = fs::remove_dir_all(&chain_dir);
		let store = Arc::new(ChainStateStore::new(0, &chain_dir).unwrap());

		let txhashset = TxHashSet::open(store.clone());
		{
			let batch = store.batch_read().unwrap();
			ensure_missing_head_is_fresh(
				&batch,
				&HeaderPMMR::from_batch(&batch).unwrap(),
				&txhashset,
			)
			.unwrap();
		}

		// A derived index record proves prior chain use even if its completeness
		// flag is absent and all authoritative selectors have been lost.
		let stale_commit = secp.commit_value(42).unwrap();
		{
			let batch = store.batch_write().unwrap();
			batch
				.save_output_pos_height(&stale_commit, CommitPos { pos: 1, height: 1 })
				.unwrap();
			batch.commit().unwrap();
		}
		{
			let batch = store.batch_read().unwrap();
			let err = ensure_missing_head_is_fresh(
				&batch,
				&HeaderPMMR::from_batch(&batch).unwrap(),
				&txhashset,
			)
			.unwrap_err();
			assert!(matches!(
				err,
				Error::InvalidPersistedChainState(ref msg)
					if msg.contains("persisted auxiliary chain records or cache flags")
			));
		}

		// The existence of a completeness flag is itself evidence, including a
		// false value that would otherwise decode to the default fresh value.
		{
			let batch = store.batch_write().unwrap();
			batch.delete_output_pos_height(&stale_commit).unwrap();
			batch.set_output_pos_index_complete(false).unwrap();
			batch.commit().unwrap();
		}
		{
			let batch = store.batch_read().unwrap();
			let err = ensure_missing_head_is_fresh(
				&batch,
				&HeaderPMMR::from_batch(&batch).unwrap(),
				&txhashset,
			)
			.unwrap_err();
			assert!(matches!(
				err,
				Error::InvalidPersistedChainState(ref msg)
					if msg.contains("persisted auxiliary chain records or cache flags")
			));
		}

		drop(txhashset);
		drop(store);
		let _ = fs::remove_dir_all(&chain_dir);
	}

	#[test]
	fn setup_head_rejects_missing_head_in_used_store_without_resetting() {
		global::set_local_chain_type(global::ChainTypes::AutomatedTesting);
		global::set_local_nrd_enabled(false);
		let secp = Secp256k1::with_caps(ContextFlag::Commit).unwrap();
		let chain_dir = format!("target/setup_head_missing_used_head_{}", std::process::id());
		let _ = fs::remove_dir_all(&chain_dir);
		let chain = init_automated_test_chain(&chain_dir, &secp);
		let genesis = chain.genesis.clone();
		let genesis_hash = genesis.hash(0).unwrap();
		let original_header_head = chain.header_head().unwrap();
		let header_size_before = chain.header_pmmr.read().size().unwrap();
		let body_sizes_before = {
			let txhashset = chain.txhashset.read();
			(
				txhashset.output_mmr_size().unwrap(),
				txhashset.rangeproof_mmr_size().unwrap(),
				txhashset.kernel_mmr_size().unwrap(),
			)
		};

		// Model loss of the authoritative HEAD selector in an otherwise used
		// store. This must not be mistaken for first-run initialization.
		{
			let batch = chain.store.batch_write().unwrap();
			batch.db.delete(mwc_store::Table::STATE, b"H").unwrap();
			batch.commit().unwrap();
		}
		drop(chain);

		let restart_err = match Chain::init(
			&secp,
			0,
			chain_dir.clone(),
			Arc::new(crate::types::NoopAdapter {}),
			genesis,
			pow::verify_size,
			false,
			HashSet::new(),
			None,
			None,
			false,
		) {
			Ok(_) => panic!("startup treated a used store with missing HEAD as fresh"),
			Err(err) => err,
		};
		assert!(matches!(
			&restart_err,
			Error::InvalidPersistedChainState(msg)
				if msg.contains("HEAD is missing from non-fresh chain state")
					&& msg.contains("Automatic genesis rebuild is disabled")
		));

		let store = Arc::new(ChainStateStore::new(0, &chain_dir).unwrap());
		assert!(matches!(
			store.head(),
			Err(mwc_store::Error::NotFoundErr(_))
		));
		assert_eq!(store.header_head().unwrap(), original_header_head);
		assert!(store.block_exists(&genesis_hash).unwrap());

		let header_pmmr = HeaderPMMR::new(&store);
		let txhashset = TxHashSet::open(store.clone());
		assert_eq!(header_pmmr.size().unwrap(), header_size_before);
		assert_eq!(
			(
				txhashset.output_mmr_size().unwrap(),
				txhashset.rangeproof_mmr_size().unwrap(),
				txhashset.kernel_mmr_size().unwrap(),
			),
			body_sizes_before
		);

		drop(txhashset);
		drop(header_pmmr);
		drop(store);
		let _ = fs::remove_dir_all(&chain_dir);
	}

	#[test]
	fn setup_head_rejects_header_pmmr_hash_data_split() {
		global::set_local_chain_type(global::ChainTypes::AutomatedTesting);
		global::set_local_nrd_enabled(false);
		let secp = Secp256k1::with_caps(ContextFlag::Commit).unwrap();
		let chain_dir = format!(
			"target/setup_head_header_hash_data_split_{}",
			std::process::id()
		);

		let _ = fs::remove_dir_all(&chain_dir);

		let chain = init_automated_test_chain(&chain_dir, &secp);
		let genesis = chain.genesis.clone();

		// Keep the proof-derived HeaderEntry valid while storing a different PMMR
		// leaf hash. The lightweight head checks accept this split representation;
		// persisted-ancestry validation must reject it during ordinary startup.
		let mut corrupt_header_pmmr = HeaderPMMR::new(&chain.store);
		{
			let tx = chain.store.batch_write().unwrap();
			let mut corrupt_header_pmmr = HeaderPMMR::from_batch(&tx).unwrap();
			corrupt_header_pmmr
				.backend
				.rewind(0, &Bitmap::new())
				.unwrap();

			let expected_leaf_hash = genesis.header.hash_with_index(0, 0).unwrap();
			let corrupt_leaf_hash = Hash::from_vec(&[42; Hash::LEN]);
			assert_ne!(corrupt_leaf_hash, expected_leaf_hash);
			corrupt_header_pmmr
				.backend
				.append(&genesis.header, &[corrupt_leaf_hash])
				.unwrap();

			tx.commit().unwrap();
		}

		let err = {
			let mut txhashset = chain.txhashset.write();
			// Model the reset performed by the startup entry point.
			crate::validation::reset(0);
			setup_head(
				&genesis,
				&chain.store,
				&mut corrupt_header_pmmr,
				&mut txhashset,
				&secp,
				pow::verify_size,
				None,
				false,
				None,
			)
			.unwrap_err()
		};
		assert!(
			matches!(
				&err,
				Error::InvalidPersistedChainState(msg)
					if msg.contains("does not authenticate authoritative header")
			),
			"unexpected startup error: {:?}",
			err
		);

		drop(corrupt_header_pmmr);
		drop(chain);
		let _ = fs::remove_dir_all(&chain_dir);
	}

	#[test]
	fn setup_head_persisted_ancestry_validation_honors_stop_state() {
		global::set_local_chain_type(global::ChainTypes::AutomatedTesting);
		global::set_local_nrd_enabled(false);
		let secp = Secp256k1::with_caps(ContextFlag::Commit).unwrap();
		let chain_dir = format!(
			"target/setup_head_stopped_ancestry_validation_{}",
			std::process::id()
		);
		let _ = fs::remove_dir_all(&chain_dir);
		let chain = init_automated_test_chain(&chain_dir, &secp);
		let stop_state = Arc::new(StopState::new());
		stop_state.stop();

		let err = {
			let mut header_pmmr = chain.header_pmmr.write();
			let mut txhashset = chain.txhashset.write();
			setup_head(
				&chain.genesis,
				&chain.store,
				&mut header_pmmr,
				&mut txhashset,
				&secp,
				pow::verify_size,
				Some(stop_state),
				false,
				None,
			)
			.unwrap_err()
		};
		assert!(matches!(err, Error::Stopped));

		drop(chain);
		let _ = fs::remove_dir_all(&chain_dir);
	}

	#[test]
	fn setup_head_requires_durable_head_full_block() {
		global::set_local_chain_type(global::ChainTypes::AutomatedTesting);
		global::set_local_nrd_enabled(false);
		let secp = Secp256k1::with_caps(ContextFlag::Commit).unwrap();
		let chain_dir = format!(
			"target/setup_head_requires_durable_head_block_{}",
			std::process::id()
		);
		let _ = fs::remove_dir_all(&chain_dir);
		let chain = init_automated_test_chain(&chain_dir, &secp);
		let genesis = chain.genesis.clone();
		let genesis_hash = genesis.hash(0).unwrap();
		{
			let batch = chain.store.batch_write().unwrap();
			batch
				.db
				.delete(mwc_store::Table::BLOCKS, genesis_hash.as_bytes())
				.unwrap();
			batch.commit().unwrap();
		}

		let err = {
			let mut header_pmmr = chain.header_pmmr.write();
			let mut txhashset = chain.txhashset.write();
			setup_head(
				&genesis,
				&chain.store,
				&mut header_pmmr,
				&mut txhashset,
				&secp,
				pow::verify_size,
				None,
				false,
				None,
			)
			.unwrap_err()
		};
		assert!(matches!(
			err,
			Error::StoreErr(_, context)
				if context.contains("setup_head durable HEAD preflight load full block")
		));

		drop(chain);
		let _ = fs::remove_dir_all(&chain_dir);
	}

	#[test]
	fn startup_retained_body_check_respects_skip_without_changing_heads() {
		// Complete derived indexes used to hide missing intermediate bodies.
		// Validation must reject gaps at the tail and inside the retained range.
		// Explicitly skipping validation allows these gaps and an absent HEAD body.
		for (missing_height, skip_validation) in
			[(1, false), (2, false), (1, true), (2, true), (3, true)]
		{
			let dir = mwc_crates::tempfile::tempdir().unwrap();
			let path = dir.path().to_str().unwrap();
			let chain = mine_chain(path, 4);
			let genesis = chain.genesis.clone();
			let head = chain.head().unwrap();
			let headers = chain.header_head().unwrap();
			let tail = chain.tail().unwrap();
			let missing_hash = chain
				.get_header_by_height(missing_height)
				.unwrap()
				.hash(0)
				.unwrap();
			{
				let batch = chain.store.batch_write().unwrap();
				assert!(batch.is_spent_commitment_record_index_complete().unwrap());
				// Model a lost body record while preserving its header, PMMR state,
				// head/tail selectors and index completeness flags.
				batch
					.db
					.delete(mwc_store::Table::BLOCKS, missing_hash.as_bytes())
					.unwrap();
				batch.commit().unwrap();
			}
			drop(chain);
			let secp = Secp256k1::with_caps(ContextFlag::Commit).unwrap();
			match Chain::init(
				&secp,
				0,
				path.to_owned(),
				Arc::new(crate::types::NoopAdapter {}),
				genesis,
				pow::verify_size,
				false,
				HashSet::new(),
				None,
				None,
				skip_validation,
			) {
				Ok(_) if skip_validation => (),
				Ok(_) => panic!(
					"startup accepted missing retained block at {}",
					missing_height
				),
				Err(error) => {
					assert!(!skip_validation, "validation was skipped: {}", error);
					assert!(
						matches!(&error, Error::InvalidPersistedChainState(message)
						if message.contains("Missing retained block body")
							&& message.contains(&missing_hash.to_hex())
							&& message.contains(&format!("at height {}", missing_height))),
						"{}",
						error
					);
				}
			}

			// Neither failure nor skipping validation may rewind or reset the heads.
			let store = ChainStateStore::new(0, path).unwrap();
			assert_eq!(store.head().unwrap(), head);
			assert_eq!(store.header_head().unwrap(), headers);
			assert_eq!(store.tail().unwrap(), tail);
			assert!(!store.block_exists(&missing_hash).unwrap());
		}
	}

	#[test]
	fn startup_retained_body_check_allows_absent_bodies_outside_retained_range() {
		let dir = mwc_crates::tempfile::tempdir().unwrap();
		let path = dir.path().to_str().unwrap();
		let chain = mine_chain(path, 5);
		let genesis = chain.genesis.clone();
		let headers = chain.header_head().unwrap();
		let secp = Secp256k1::with_caps(ContextFlag::Commit).unwrap();
		let target = chain.get_header_by_height(3).unwrap();
		chain
			.reset_chain_head(&secp, &target, ChainHeadReset::Body)
			.unwrap();
		let head = chain.head().unwrap();
		let tail = Tip::try_from_header(&chain.get_header_by_height(2).unwrap()).unwrap();
		let old_hash = chain.get_header_by_height(1).unwrap().hash(0).unwrap();
		{
			let batch = chain.store.batch_write().unwrap();
			// Bodies below the retained tail may be absent after pruning or PIBD.
			// Headers above the body head may still await their full-block download.
			batch.save_body_tail(&tail).unwrap();
			batch
				.db
				.delete(mwc_store::Table::BLOCKS, old_hash.as_bytes())
				.unwrap();
			batch
				.db
				.delete(mwc_store::Table::BLOCKS, headers.last_block_h.as_bytes())
				.unwrap();
			batch.commit().unwrap();
		}
		drop(chain);
		for skip_validation in [false, true] {
			let restarted = Chain::init(
				&secp,
				0,
				path.to_owned(),
				Arc::new(crate::types::NoopAdapter {}),
				genesis.clone(),
				pow::verify_size,
				false,
				HashSet::new(),
				None,
				None,
				skip_validation,
			)
			.unwrap();
			assert_eq!(restarted.head().unwrap(), head);
			assert_eq!(restarted.tail().unwrap(), tail);
			assert_eq!(restarted.header_head().unwrap(), headers);
			assert!(!restarted.block_exists(&old_hash).unwrap());
			assert!(!restarted.block_exists(&headers.last_block_h).unwrap());
		}
	}

	#[test]
	fn startup_retained_body_check_rejects_wrong_tail_and_honors_stop() {
		let dir = mwc_crates::tempfile::tempdir().unwrap();
		let chain = mine_chain(dir.path().to_str().unwrap(), 4);
		let head = chain.head_header().unwrap();
		let stop = StopState::new();
		stop.stop();
		let batch = chain.store.batch_read().unwrap();
		assert!(matches!(
			validate_retained_block_bodies(&head, &batch, Some(&stop)),
			Err(Error::Stopped)
		));
		drop(batch);

		// A tail at a matching height on a different branch must not authorize a
		// shorter check. Tail must be reached through the body's exact ancestry.
		let other = retained_test_block(2, chain.genesis.hash(0).unwrap(), 381);
		let batch = chain.store.batch_write().unwrap();
		batch.save_block_header(&other.header).unwrap();
		batch
			.save_body_tail(&Tip::try_from_header(&other.header).unwrap())
			.unwrap();
		batch.commit().unwrap();
		let batch = chain.store.batch_read().unwrap();
		let error = validate_retained_block_bodies(&head, &batch, None).unwrap_err();
		assert!(matches!(error, Error::InvalidPersistedChainState(message)
			if message.contains("not on the body head's ancestry")));
	}

	#[test]
	fn startup_body_validation_rejects_corruption_unless_skipped() {
		let chain_dir = format!(
			"target/setup_head_body_hash_data_split_{}",
			std::process::id()
		);
		clean_output_dir(&chain_dir);
		let chain = mine_chain(&chain_dir, 1);
		let genesis = chain.genesis.clone();
		let head_hash = chain.head().unwrap().last_block_h;
		assert!(chain.store.get_block_sums(&head_hash).is_ok());
		drop(chain);

		let secp = Secp256k1::with_caps(ContextFlag::Commit).unwrap();
		let replacement_commit = secp.commit_value(42).unwrap();
		let replacement_output = OutputIdentifier::new(
			genesis.outputs()[0].identifier().features,
			&replacement_commit,
		);
		{
			let store = ChainStateStore::new(0, &chain_dir).unwrap();
			let tx = store.batch_write().unwrap();
			tx.db
				.set(
					mwc_store::Table::OUTPUT_DATA,
					&0u64.to_be_bytes(),
					&replacement_output,
				)
				.unwrap();
			tx.commit().unwrap();
		}
		let err = match Chain::init(
			&secp,
			0,
			chain_dir.clone(),
			Arc::new(crate::types::NoopAdapter {}),
			genesis.clone(),
			pow::verify_size,
			false,
			HashSet::new(),
			None,
			None,
			false,
		) {
			Ok(_) => panic!("startup accepted split body PMMR data and hashes"),
			Err(err) => err,
		};
		assert!(
			matches!(
				&err,
				Error::PMMRErr(pmmr::Error::DataCorruption(msg))
					if msg.contains("leaf data") && msg.contains("stored hash")
			),
			"unexpected body PMMR validation error: {:?}",
			err
		);

		let restarted = Chain::init(
			&secp,
			0,
			chain_dir.clone(),
			Arc::new(crate::types::NoopAdapter {}),
			genesis,
			pow::verify_size,
			false,
			HashSet::new(),
			None,
			None,
			true,
		)
		.unwrap();
		assert_eq!(restarted.head().unwrap().last_block_h, head_hash);
		drop(restarted);

		let _ = fs::remove_dir_all(&chain_dir);
	}

	#[test]
	fn setup_head_rejects_complete_output_pos_index_missing_utxo() {
		let chain_dir = format!(
			"target/setup_head_missing_complete_output_pos_{}",
			std::process::id()
		);
		clean_output_dir(&chain_dir);
		let chain = mine_chain(&chain_dir, 1);
		let genesis = chain.genesis.clone();
		let secp = Secp256k1::with_caps(ContextFlag::Commit).unwrap();
		let genesis_commit = genesis.outputs()[0].commitment();

		{
			let batch = chain.store.batch_write().unwrap();
			batch.delete_output_pos_height(&genesis_commit).unwrap();
			// Model a corrupted cache whose durable completeness assertion was
			// left intact. Startup must not trust the flag without checking the
			// index bidirectionally against the UTXO leaf set.
			batch.set_output_pos_index_complete(true).unwrap();
			batch.commit().unwrap();
		}

		let err = {
			let mut header_pmmr = chain.header_pmmr.write();
			let mut txhashset = chain.txhashset.write();
			// Model the reset performed by the startup entry point.
			crate::validation::reset(0);
			setup_head(
				&genesis,
				&chain.store,
				&mut header_pmmr,
				&mut txhashset,
				&secp,
				pow::verify_size,
				None,
				false,
				None,
			)
			.unwrap_err()
		};
		assert!(matches!(
			err,
			Error::InvalidPersistedChainState(msg)
				if msg.contains("UTXO leaf") && msg.contains("has no committed output_pos entry")
		));

		drop(chain);
		let _ = fs::remove_dir_all(&chain_dir);
	}

	#[test]
	fn setup_head_rebuilds_existing_block_sums_from_validated_txhashset() {
		let chain_dir = format!(
			"target/setup_head_rebuilds_block_sums_{}",
			std::process::id()
		);
		clean_output_dir(&chain_dir);
		let chain = mine_chain(&chain_dir, 1);
		let genesis = chain.genesis.clone();
		let head_hash = chain.head().unwrap().last_block_h;
		let secp = Secp256k1::with_caps(ContextFlag::Commit).unwrap();
		let expected = genesis_block_sums(&genesis, 0, &secp).unwrap();
		let corrupt = BlockSums::new(
			secp.commit_value(41).unwrap(),
			secp.commit_value(42).unwrap(),
		);
		let expected_bytes = ser::serialize_db(0, &expected).unwrap();
		let corrupt_bytes = ser::serialize_db(0, &corrupt).unwrap();
		assert_ne!(corrupt_bytes, expected_bytes);
		{
			let batch = chain.store.batch_write().unwrap();
			batch.save_block_sums(&head_hash, corrupt).unwrap();
			batch.commit().unwrap();
		}
		drop(chain);

		let restarted = Chain::init(
			&secp,
			0,
			chain_dir.clone(),
			Arc::new(crate::types::NoopAdapter {}),
			genesis,
			pow::verify_size,
			false,
			HashSet::new(),
			None,
			None,
			false,
		)
		.unwrap();
		let rebuilt = restarted.store.get_block_sums(&head_hash).unwrap();
		let rebuilt_bytes = ser::serialize_db(0, &rebuilt).unwrap();
		assert_eq!(rebuilt_bytes, expected_bytes);

		drop(restarted);
		let _ = fs::remove_dir_all(&chain_dir);
	}

	#[test]
	fn setup_head_rejects_same_hash_altered_stored_genesis_header() {
		global::set_local_chain_type(global::ChainTypes::AutomatedTesting);
		global::set_local_nrd_enabled(false);
		let secp = Secp256k1::with_caps(ContextFlag::Commit).unwrap();
		let chain_dir = format!(
			"target/setup_head_rejects_altered_genesis_{}",
			std::process::id()
		);
		let _ = fs::remove_dir_all(&chain_dir);
		let genesis = global::get_genesis_block(&secp, 0).unwrap();
		let genesis_hash = genesis.hash(0).unwrap();
		let chain = init_automated_test_chain(&chain_dir, &secp);
		let store = chain.get_store_for_tests();
		let mut altered = genesis.header.clone();
		altered.height = 1;
		assert_eq!(altered.hash(0).unwrap(), genesis_hash);
		assert_ne!(altered, genesis.header);

		{
			let batch = store.batch_write().unwrap();
			// Bypass the ChainStateStore overwrite guard to model raw persisted-state
			// corruption discovered during initialization.
			batch
				.db
				.set(mwc_store::Table::HEADERS, genesis_hash.as_bytes(), &altered)
				.unwrap();
			batch.commit().unwrap();
		}
		drop(chain);
		drop(store);

		let err = match Chain::init(
			&secp,
			0,
			chain_dir.clone(),
			Arc::new(crate::types::NoopAdapter {}),
			genesis,
			pow::verify_size,
			false,
			HashSet::new(),
			None,
			None,
			false,
		) {
			Ok(_) => panic!("altered stored genesis header was accepted"),
			Err(err) => err,
		};
		// The rejection point depends on init ordering: canonical spent-index
		// traversal can reject the impossible height-one genesis ancestry before
		// setup_head compares the stored header against configured genesis.
		assert!(
			matches!(
				&err,
				Error::InvalidPersistedChainState(msg)
					if msg.contains("does not exactly match configured genesis")
						|| msg.contains("header differs from the separately stored header")
						|| msg.contains("is missing predecessor")
			),
			"unexpected error: {:?}",
			err
		);
		let _ = fs::remove_dir_all(&chain_dir);
	}

	#[test]
	fn setup_head_repairs_header_and_body_tip_caches_from_headers() {
		global::set_local_chain_type(global::ChainTypes::AutomatedTesting);
		global::set_local_nrd_enabled(false);
		let secp = Secp256k1::with_caps(ContextFlag::Commit).unwrap();
		let chain_dir = format!(
			"target/setup_head_repairs_tip_caches_{}",
			std::process::id()
		);
		let _ = fs::remove_dir_all(&chain_dir);
		let chain = init_automated_test_chain(&chain_dir, &secp);
		let expected_header_head = chain.header_head().unwrap();
		let expected_body_head = chain.head().unwrap();
		let store = chain.get_store_for_tests();
		let corrupt_prev = Hash::from_vec(&[7; Hash::LEN]);

		{
			let batch = store.batch_write().unwrap();
			let mut header_head = expected_header_head;
			header_head.prev_block_h = corrupt_prev;
			header_head.total_difficulty = mwc_core::pow::Difficulty::from_num(
				header_head.total_difficulty.to_num().saturating_add(1),
			);
			let mut body_head = expected_body_head;
			body_head.prev_block_h = corrupt_prev;
			body_head.total_difficulty = mwc_core::pow::Difficulty::from_num(
				body_head.total_difficulty.to_num().saturating_add(1),
			);
			batch.save_header_head(&header_head).unwrap();
			batch.save_body_head(&body_head).unwrap();
			batch.commit().unwrap();
		}
		drop(chain);
		drop(store);

		let restarted = init_automated_test_chain(&chain_dir, &secp);
		assert_eq!(restarted.header_head().unwrap(), expected_header_head);
		assert_eq!(restarted.head().unwrap(), expected_body_head);

		drop(restarted);
		let _ = fs::remove_dir_all(&chain_dir);
	}

	fn test_spent_commitment_record(hash: Hash, height: u64) -> SpentCommitmentRecord {
		SpentCommitmentRecord {
			spending_block: HashHeight { hash, height },
			spent_output: CommitPos { pos: 1, height: 0 },
		}
	}

	#[test]
	fn init_spent_commitment_index_rebuilds_from_retained_blocks() {
		global::set_local_chain_type(global::ChainTypes::AutomatedTesting);
		global::set_local_nrd_enabled(false);
		let secp = Secp256k1::with_caps(ContextFlag::Commit).unwrap();
		let chain_dir = format!(
			"target/init_spent_commitment_index_rebuilds_from_retained_blocks_{}",
			std::process::id()
		);
		let _ = fs::remove_dir_all(&chain_dir);
		let store = ChainStateStore::new(0, &chain_dir).unwrap();
		let reused_commitment = secp.commit_value(17).unwrap();

		let genesis = Block::default(0);
		let mut block = retained_test_block(1, genesis.hash(0).unwrap(), 2);
		block.body.inputs =
			Inputs::FeaturesAndCommit(vec![Input::new(OutputFeatures::Plain, reused_commitment)]);
		let block_hash = block.hash(0).unwrap();
		let cached_old_occurrence = CommitPos { pos: 1, height: 0 };

		{
			let batch = store.batch_write().unwrap();
			for canonical_block in [&genesis, &block] {
				batch.save_block_header(&canonical_block.header).unwrap();
				batch.save_block(canonical_block).unwrap();
			}
			batch
				.save_body_head(&Tip::try_from_header(&block.header).unwrap())
				.unwrap();
			batch
				.save_body_tail(&Tip::try_from_header(&block.header).unwrap())
				.unwrap();
			// The per-block spent index is the position source for the rebuild.
			batch
				.save_spent_index(
					&block_hash,
					&[SpentOutput {
						commitment: reused_commitment,
						position: cached_old_occurrence,
					}],
				)
				.unwrap();
			// A stale conflicting record must be cleared before the rebuild
			// rewrites the exact occurrence from the retained block.
			batch
				.save_spent_commitments(
					&reused_commitment,
					SpentCommitmentRecord {
						spending_block: HashHeight {
							hash: block_hash,
							height: block.header.height,
						},
						spent_output: CommitPos { pos: 99, height: 5 },
					},
				)
				.unwrap();
			// The completeness flag is unset, e.g. after a crash or an upgrade
			// from a version without the index.
			batch.commit().unwrap();
		}

		Chain::init_spent_commitment_index(&store, None).unwrap();
		let batch = store.batch_read().unwrap();
		assert!(batch.is_spent_commitment_record_index_complete().unwrap());
		assert_eq!(
			batch.get_spent_commitments(&reused_commitment).unwrap(),
			Some(vec![SpentCommitmentRecord {
				spending_block: HashHeight {
					hash: block_hash,
					height: block.header.height,
				},
				spent_output: cached_old_occurrence,
			}])
		);

		drop(batch);
		drop(store);
		let _ = fs::remove_dir_all(&chain_dir);
	}

	#[test]
	fn init_spent_commitment_index_rebuild_uses_body_chain_only() {
		global::set_local_chain_type(global::ChainTypes::AutomatedTesting);
		global::set_local_nrd_enabled(false);
		let secp = Secp256k1::with_caps(ContextFlag::Commit).unwrap();
		let chain_dir = format!(
			"target/init_spent_commitment_index_rebuild_uses_body_chain_only_{}",
			std::process::id()
		);
		let _ = fs::remove_dir_all(&chain_dir);
		let store = ChainStateStore::new(0, &chain_dir).unwrap();
		let canonical_commitment = secp.commit_value(61).unwrap();
		let fork_commitment = secp.commit_value(62).unwrap();

		let genesis = Block::default(0);
		let genesis_hash = genesis.hash(0).unwrap();
		let mut canonical_1 = retained_test_block(1, genesis_hash, 61);
		canonical_1.body.inputs = Inputs::FeaturesAndCommit(vec![Input::new(
			OutputFeatures::Plain,
			canonical_commitment,
		)]);
		let canonical_1_hash = canonical_1.hash(0).unwrap();
		let canonical_2 = retained_test_block(2, canonical_1_hash, 63);

		let mut header_fork_1 = retained_test_block(1, genesis_hash, 71);
		header_fork_1.body.inputs =
			Inputs::FeaturesAndCommit(vec![Input::new(OutputFeatures::Plain, fork_commitment)]);
		let header_fork_2 = retained_test_block(2, header_fork_1.hash(0).unwrap(), 72);

		{
			let batch = store.batch_write().unwrap();
			for block in [
				&genesis,
				&canonical_1,
				&canonical_2,
				&header_fork_1,
				&header_fork_2,
			] {
				batch.save_block_header(&block.header).unwrap();
				batch.save_block(block).unwrap();
			}
			batch
				.save_body_head(&Tip::try_from_header(&canonical_2.header).unwrap())
				.unwrap();
			// Deliberately select the competing branch as HEADER_HEAD. Rebuild
			// canonicality must still come exclusively from body HEAD ancestry.
			batch
				.save_header_head(&Tip::try_from_header(&header_fork_2.header).unwrap())
				.unwrap();
			batch
				.save_spent_index(
					&canonical_1_hash,
					&[SpentOutput {
						commitment: canonical_commitment,
						position: CommitPos { pos: 1, height: 0 },
					}],
				)
				.unwrap();
			// No spent index is saved for header_fork_1. Scanning all retained
			// bodies would fail here; a body-chain-only rebuild never loads it.
			batch.commit().unwrap();
		}

		Chain::init_spent_commitment_index(&store, None).unwrap();
		let batch = store.batch_read().unwrap();
		assert!(batch.is_spent_commitment_record_index_complete().unwrap());
		assert!(batch
			.get_spent_commitments(&canonical_commitment)
			.unwrap()
			.is_some());
		assert_eq!(batch.get_spent_commitments(&fork_commitment).unwrap(), None);

		drop(batch);
		drop(store);
		let _ = fs::remove_dir_all(&chain_dir);
	}

	#[test]
	fn init_spent_commitment_index_rebuild_uses_canonical_head_height() {
		global::set_local_chain_type(global::ChainTypes::AutomatedTesting);
		global::set_local_nrd_enabled(false);
		let secp = Secp256k1::with_caps(ContextFlag::Commit).unwrap();
		let chain_dir = format!(
			"target/init_spent_commitment_index_rebuild_uses_canonical_head_height_{}",
			std::process::id()
		);
		let _ = fs::remove_dir_all(&chain_dir);
		let store = ChainStateStore::new(0, &chain_dir).unwrap();
		let spent_commitment = secp.commit_value(29).unwrap();
		let genesis = Block::default(0);
		let mut block = retained_test_block(1, genesis.hash(0).unwrap(), 29);
		block.body.inputs =
			Inputs::FeaturesAndCommit(vec![Input::new(OutputFeatures::Plain, spent_commitment)]);
		let block_hash = block.hash(0).unwrap();
		let spent_output = CommitPos { pos: 1, height: 0 };

		{
			let batch = store.batch_write().unwrap();
			for canonical_block in [&genesis, &block] {
				batch.save_block_header(&canonical_block.header).unwrap();
				batch.save_block(canonical_block).unwrap();
			}
			let mut cached_head = Tip::try_from_header(&block.header).unwrap();
			cached_head.height = 0;
			batch.save_body_head(&cached_head).unwrap();
			batch
				.save_spent_index(
					&block_hash,
					&[SpentOutput {
						commitment: spent_commitment,
						position: spent_output,
					}],
				)
				.unwrap();
			// Stale record with a corrupted height; the rebuild clears it and
			// recreates the record from the retained block.
			batch
				.save_spent_commitments(
					&spent_commitment,
					test_spent_commitment_record(block_hash, 0),
				)
				.unwrap();
			batch.commit().unwrap();
		}

		// The persisted Tip height is corrupted to 0. The canonical head is
		// selected by `last_block_h`, so its real height drives a rebuild rather
		// than the genesis empty-index path.
		Chain::init_spent_commitment_index(&store, None).unwrap();
		let batch = store.batch_read().unwrap();
		assert!(batch.is_spent_commitment_record_index_complete().unwrap());
		assert_eq!(
			batch.get_spent_commitments(&spent_commitment).unwrap(),
			Some(vec![SpentCommitmentRecord {
				spending_block: HashHeight {
					hash: block_hash,
					height: block.header.height,
				},
				spent_output,
			}])
		);

		drop(batch);
		drop(store);
		let _ = fs::remove_dir_all(&chain_dir);
	}

	#[test]
	fn init_spent_commitment_index_rebuild_rejects_spent_index_body_mismatch() {
		global::set_local_chain_type(global::ChainTypes::AutomatedTesting);
		global::set_local_nrd_enabled(false);
		let secp = Secp256k1::with_caps(ContextFlag::Commit).unwrap();
		let chain_dir = format!(
			"target/init_spent_commitment_index_rebuild_rejects_spent_index_body_mismatch_{}",
			std::process::id()
		);
		let _ = fs::remove_dir_all(&chain_dir);
		let store = ChainStateStore::new(0, &chain_dir).unwrap();
		let body_commitment = secp.commit_value(31).unwrap();
		let cached_commitment = secp.commit_value(32).unwrap();

		let genesis = Block::default(0);
		let mut block = retained_test_block(1, genesis.hash(0).unwrap(), 31);
		block.body.inputs =
			Inputs::FeaturesAndCommit(vec![Input::new(OutputFeatures::Plain, body_commitment)]);
		let block_hash = block.hash(0).unwrap();

		{
			let batch = store.batch_write().unwrap();
			for canonical_block in [&genesis, &block] {
				batch.save_block_header(&canonical_block.header).unwrap();
				batch.save_block(canonical_block).unwrap();
			}
			batch
				.save_body_head(&Tip::try_from_header(&block.header).unwrap())
				.unwrap();
			// The cached spent index disagrees with the authenticated body.
			// Local corruption must abort the rebuild instead of being promoted
			// into the trusted index.
			batch
				.save_spent_index(
					&block_hash,
					&[SpentOutput {
						commitment: cached_commitment,
						position: CommitPos { pos: 1, height: 0 },
					}],
				)
				.unwrap();
			batch.commit().unwrap();
		}

		let err = Chain::init_spent_commitment_index(&store, None).unwrap_err();
		assert!(matches!(
			err,
			Error::InvalidPersistedChainState(msg)
				if msg.contains("contains commitment") && msg.contains("not a body input")
		));
		let batch = store.batch_read().unwrap();
		assert!(!batch.is_spent_commitment_record_index_complete().unwrap());

		drop(batch);
		drop(store);
		let _ = fs::remove_dir_all(&chain_dir);
	}

	#[test]
	fn init_spent_commitment_index_rebuild_skips_blocks_below_horizon_window() {
		global::set_local_chain_type(global::ChainTypes::AutomatedTesting);
		global::set_local_nrd_enabled(false);
		let secp = Secp256k1::with_caps(ContextFlag::Commit).unwrap();
		let chain_dir = format!(
			"target/init_spent_commitment_index_rebuild_skips_blocks_below_horizon_window_{}",
			std::process::id()
		);
		let _ = fs::remove_dir_all(&chain_dir);
		let store = ChainStateStore::new(0, &chain_dir).unwrap();
		let old_commitment = secp.commit_value(41).unwrap();
		let recent_commitment = secp.commit_value(42).unwrap();

		// The testing horizon is 70 blocks. With the head at height 100 the
		// rebuild window starts at height 30. Retain the complete body history to
		// model an archive node; the rebuild must load only heights 31 through 100.
		let mut canonical_blocks = vec![Block::default(0)];
		let mut prev_hash = canonical_blocks[0].hash(0).unwrap();
		for height in 1..=100 {
			let mut block = retained_test_block(height, prev_hash, 100 + height);
			if height == 2 {
				block.body.inputs = Inputs::FeaturesAndCommit(vec![Input::new(
					OutputFeatures::Plain,
					old_commitment,
				)]);
			} else if height == 50 {
				block.body.inputs = Inputs::FeaturesAndCommit(vec![Input::new(
					OutputFeatures::Plain,
					recent_commitment,
				)]);
			}
			prev_hash = block.hash(0).unwrap();
			canonical_blocks.push(block);
		}
		let old_block = &canonical_blocks[2];
		let old_hash = old_block.hash(0).unwrap();
		let recent_block = &canonical_blocks[50];
		let recent_hash = recent_block.hash(0).unwrap();
		let head_block = &canonical_blocks[100];
		let head_hash = head_block.hash(0).unwrap();

		{
			let batch = store.batch_write().unwrap();
			for block in &canonical_blocks {
				batch.save_block_header(&block.header).unwrap();
				batch.save_block(block).unwrap();
			}
			// Make one archived body below the horizon unreadable. A global
			// scan of the blocks table would deserialize it and fail; a bounded body
			// ancestry rebuild never touches the record.
			batch
				.db
				.put_bytes(mwc_store::Table::BLOCKS, old_hash.as_bytes(), &[1])
				.unwrap();
			batch
				.save_spent_index(
					&old_hash,
					&[SpentOutput {
						commitment: old_commitment,
						position: CommitPos { pos: 1, height: 0 },
					}],
				)
				.unwrap();
			batch
				.save_spent_index(
					&recent_hash,
					&[SpentOutput {
						commitment: recent_commitment,
						position: CommitPos { pos: 2, height: 1 },
					}],
				)
				.unwrap();
			batch.save_spent_index(&head_hash, &[]).unwrap();
			batch
				.save_body_head(&Tip::try_from_header(&head_block.header).unwrap())
				.unwrap();
			batch.commit().unwrap();
		}

		Chain::init_spent_commitment_index(&store, None).unwrap();
		let batch = store.batch_read().unwrap();
		assert!(batch.is_spent_commitment_record_index_complete().unwrap());
		// Below the window: no record is rebuilt even though the block and its
		// spent index are still retained (archive-node behavior).
		assert_eq!(batch.get_spent_commitments(&old_commitment).unwrap(), None);
		// Inside the window: the record is rebuilt from the retained block.
		assert_eq!(
			batch.get_spent_commitments(&recent_commitment).unwrap(),
			Some(vec![SpentCommitmentRecord {
				spending_block: HashHeight {
					hash: recent_hash,
					height: recent_block.header.height,
				},
				spent_output: CommitPos { pos: 2, height: 1 },
			}])
		);

		drop(batch);
		drop(store);
		let _ = fs::remove_dir_all(&chain_dir);
	}

	thread_local! {
		static SNAPSHOT_PAUSE: std::cell::Cell<Option<(mpsc::Sender<()>, mpsc::Receiver<()>)>> =
			const { std::cell::Cell::new(None) };
	}

	pub(super) fn pause_snapshot_if_requested() {
		if let Some((ready, resume)) = SNAPSHOT_PAUSE.take() {
			ready.send(()).unwrap();
			resume
				.recv_timeout(Duration::from_secs(5))
				.expect("block processing waited for the read snapshot");
		}
	}

	#[test]
	fn preflight_reads_committed_state_while_chain_writer_is_active() {
		use mwc_core::core::transaction_preflight::{
			MempoolAcceptRequest, PreflightInput, PreflightKernel, PreflightTransaction,
		};

		let dir = mwc_crates::tempfile::tempdir().unwrap();
		let chain = mine_chain(dir.path().to_str().unwrap(), 10);
		global::set_local_nrd_enabled(true);
		let secp = Secp256k1::with_caps(ContextFlag::Commit).unwrap();
		let genesis = chain.get_header_by_height(0).unwrap();
		let input = chain.get_block_for_header(&genesis).unwrap().outputs()[0];
		let mut request = MempoolAcceptRequest::single(PreflightTransaction {
			is_complete: false,
			inputs: vec![PreflightInput {
				commitment: input.commitment(),
				features: None,
			}],
			outputs: vec![],
			kernels: vec![PreflightKernel {
				features: KernelFeatures::NoRecentDuplicate {
					fee: mwc_core::core::FeeFields::new(10).unwrap(),
					relative_height: mwc_core::core::NRDRelativeHeight::new(2).unwrap(),
				},
				excess: Some(secp.commit_value(42).unwrap()),
				kernel_hash: None,
			}],
			offset: None,
			allow_future_height: false,
		});

		std::thread::scope(|scope| {
			let (ready, started) = mpsc::channel();
			let (done, finished) = mpsc::channel();
			let chain = &chain;
			let writer = scope.spawn(move || {
				let _headers = chain.header_pmmr.write();
				let _trees = chain.txhashset.write();
				let batch = chain.store.batch_write().unwrap();
				batch.set_kernel_pos_index_complete(false).unwrap();
				ready.send(()).unwrap();
				finished.recv_timeout(Duration::from_secs(5))
			});
			started.recv().unwrap();
			let result = chain.test_mempool_accept(&request, &[], &secp);
			let _ = done.send(());
			writer
				.join()
				.unwrap()
				.expect("preflight waited for a writer");
			let result = result.unwrap();
			assert!(result.checks_passed, "{result:?}");
		});
		let mut repeated = request.transactions[0].clone();
		repeated.inputs.clear();
		request.transactions.push(repeated);
		let result = chain.test_mempool_accept(&request, &[], &secp).unwrap();
		assert!(result.transactions[0].checks_passed);
		assert!(result.transactions[1]
			.failures
			.iter()
			.any(|failure| failure.check == "kernels"));
	}

	#[test]
	fn preflight_checks_chain_state_without_mutating_it() {
		global::set_local_accept_fee_base(1).unwrap();
		use mwc_core::core::transaction_preflight::{
			MempoolAcceptRequest, PreflightInput, PreflightKernel, PreflightOutput,
			PreflightTransaction,
		};
		let dir = mwc_crates::tempfile::tempdir().unwrap();
		let chain = mine_chain(dir.path().to_str().unwrap(), 6);
		let secp = Secp256k1::with_caps(ContextFlag::Commit).unwrap();
		let head = chain.head_header().unwrap();
		let head_hash = head.hash(0).unwrap();
		let newest = chain.get_block_for_header(&head).unwrap().outputs()[0];
		let genesis_header = chain.get_header_by_height(0).unwrap();
		let oldest = chain
			.get_block_for_header(&genesis_header)
			.unwrap()
			.outputs()[0];
		let mut request = MempoolAcceptRequest {
			transactions: vec![PreflightTransaction {
				is_complete: false,
				inputs: vec![PreflightInput {
					commitment: newest.commitment(),
					features: None,
				}],
				outputs: vec![],
				kernels: vec![],
				offset: None,
				allow_future_height: false,
			}],
			expected_tip: Some(head_hash),
		};
		let result = chain.test_mempool_accept(&request, &[], &secp).unwrap();
		assert!(!result.checks_passed && !result.transactions[0].balance_checked);
		assert!(result.transactions[0]
			.failures
			.iter()
			.any(|f| f.check == "inputs"));
		request.transactions[0].inputs[0].commitment = oldest.commitment();
		assert!(
			chain
				.test_mempool_accept(&request, &[], &secp)
				.unwrap()
				.checks_passed
		);
		request.transactions[0].inputs[0].features = Some(OutputFeatures::Plain);
		assert!(
			!chain
				.test_mempool_accept(&request, &[], &secp)
				.unwrap()
				.checks_passed
		);
		request.transactions[0].inputs[0].commitment = secp.commit_value(42).unwrap();
		let missing = chain.test_mempool_accept(&request, &[], &secp).unwrap();
		assert!(missing.transactions[0]
			.failures
			.iter()
			.any(|f| f.check == "input_missing"));
		request.transactions[0].inputs.clear();
		request.transactions[0].outputs.push(PreflightOutput {
			commitment: oldest.commitment(),
			features: OutputFeatures::Plain,
		});
		assert!(
			!chain
				.test_mempool_accept(&request, &[], &secp)
				.unwrap()
				.checks_passed
		);
		// Record a recent canonical spend independently of any live UTXO.
		let replay = secp.commit_value(43).unwrap();
		let batch = chain.store.batch_write().unwrap();
		batch
			.save_spent_commitments(
				&replay,
				test_spent_commitment_record(head_hash, head.height),
			)
			.unwrap();
		batch.commit().unwrap();
		request.transactions[0].outputs[0].commitment = replay;
		assert!(chain
			.test_mempool_accept(&request, &[], &secp)
			.unwrap()
			.transactions[0]
			.failures
			.iter()
			.any(|f| f.check == "replay"));
		// A future refund still checks balance despite its missing parent and height.
		let key = |n| {
			let mut b = [0; 32];
			b[31] = n;
			SecretKey::from_slice(&secp, &b).unwrap()
		};
		request.transactions[0].inputs = vec![PreflightInput {
			commitment: secp.commit(100, key(1)).unwrap(),
			features: Some(OutputFeatures::Plain),
		}];
		request.transactions[0].outputs[0].commitment = secp.commit(90, key(3)).unwrap();
		request.transactions[0].kernels = vec![PreflightKernel {
			features: mwc_core::core::KernelFeatures::HeightLocked {
				fee: mwc_core::core::FeeFields::new(10).unwrap(),
				lock_height: head.height + 100,
			},
			excess: Some(secp.commit(0, key(1)).unwrap()),
			kernel_hash: None,
		}];
		request.transactions[0].offset =
			Some(mwc_keychain::BlindingFactor::from_secret_key(key(1)).to_hex());
		request.transactions[0].is_complete = true;
		let result = chain.test_mempool_accept(&request, &[], &secp).unwrap();
		assert!(result.transactions[0].balance_checked);
		assert!(result.transactions[0]
			.failures
			.iter()
			.any(|f| f.check == "height"));
		assert!(result.transactions[0]
			.failures
			.iter()
			.any(|f| f.check == "input_missing"));
		assert!(!result.transactions[0]
			.failures
			.iter()
			.any(|f| f.check == "balance"));
		request.expected_tip = Some(Hash::default());
		assert!(chain
			.test_mempool_accept(&request, &[], &secp)
			.unwrap()
			.transactions[0]
			.failures
			.iter()
			.any(|f| f.check == "tip"));
		assert_eq!(chain.head_header().unwrap(), head);
		assert!(chain.get_unspent(oldest.commitment()).unwrap().is_some());
		assert!(chain.get_unspent(newest.commitment()).unwrap().is_some());
		chain.validate(&secp, false).unwrap();
	}

	#[test]
	fn preflight_validates_dependencies_without_publishing_or_ignoring_failures() {
		use mwc_core::core::transaction_preflight::{
			MempoolAcceptRequest, PreflightInput, PreflightKernel, PreflightOutput,
			PreflightPoolState, PreflightTransaction,
		};
		global::set_local_accept_fee_base(1).unwrap();
		let dir = mwc_crates::tempfile::tempdir().unwrap();
		let chain = mine_chain(dir.path().to_str().unwrap(), 6);
		let secp = Secp256k1::with_caps(ContextFlag::Commit).unwrap();
		let head = chain.head_header().unwrap();
		let funding = chain
			.get_block_for_header(&chain.get_header_by_height(0).unwrap())
			.unwrap()
			.outputs()[0];
		let newest = chain.get_block_for_header(&head).unwrap().outputs()[0];
		let key = |n| {
			let mut bytes = [0; 32];
			bytes[31] = n;
			SecretKey::from_slice(&secp, &bytes).unwrap()
		};
		let lock_output = secp.commit(100, key(1)).unwrap();
		let refund_output = secp.commit(90, key(2)).unwrap();
		let future_height = head.height + 100;
		let describe = |input, output, fee, height| PreflightTransaction {
			is_complete: true,
			inputs: vec![PreflightInput {
				commitment: input,
				features: None,
			}],
			outputs: vec![PreflightOutput {
				commitment: output,
				features: OutputFeatures::Plain,
			}],
			kernels: vec![PreflightKernel {
				features: if height == 0 {
					KernelFeatures::Plain {
						fee: mwc_core::core::FeeFields::new(fee).unwrap(),
					}
				} else {
					KernelFeatures::HeightLocked {
						fee: mwc_core::core::FeeFields::new(fee).unwrap(),
						lock_height: height,
					}
				},
				// Build unsigned balance metadata. No signatures or proofs are supplied.
				excess: Some(
					secp.commit_sum(vec![output, secp.commit_value(fee).unwrap()], vec![input])
						.unwrap(),
				),
				kernel_hash: None,
			}],
			offset: Some(mwc_keychain::BlindingFactor::zero().to_hex()),
			allow_future_height: height != 0,
		};
		let request = MempoolAcceptRequest {
			transactions: vec![
				describe(funding.commitment(), lock_output, 100, 0),
				describe(lock_output, refund_output, 10, future_height),
			],
			expected_tip: Some(head.hash(0).unwrap()),
		};
		let accepted = chain.test_mempool_accept(&request, &[], &secp).unwrap();
		assert!(accepted.checks_passed, "{:?}", accepted);
		assert!(accepted
			.transactions
			.iter()
			.all(|r| r.checks_passed && r.balance_checked && r.failures.is_empty()));
		assert_eq!(accepted.transactions[1].valid_from_height, future_height);
		assert_eq!(accepted.checked_tip, head.hash(0).unwrap());
		// A child checked alone still fails, even when its future height is allowed.
		let alone = chain
			.test_mempool_accept(
				&MempoolAcceptRequest::single(request.transactions[1].clone()),
				&[],
				&secp,
			)
			.unwrap();
		assert!(alone.transactions[0]
			.failures
			.iter()
			.any(|f| f.check == "input_missing"));

		for case in [
			"missing_parent_input",
			"parent_balance",
			"parent_output",
			"partial_parent",
			"parent_pool_conflict",
			"child_fee",
			"double_spend",
			"child_features",
			"timelock",
			"immature_coinbase",
		] {
			let mut invalid = request.clone();
			let mut pool_state = Vec::new();
			let (index, check) = match case {
				"missing_parent_input" => {
					invalid.transactions[0] =
						describe(secp.commit(110, key(3)).unwrap(), lock_output, 100, 0);
					(0, "input_missing")
				}
				"parent_balance" => {
					invalid.transactions[0].offset =
						Some(mwc_keychain::BlindingFactor::from_secret_key(key(1)).to_hex());
					(0, "balance")
				}
				"parent_output" => {
					invalid.transactions[0] =
						describe(funding.commitment(), newest.commitment(), 100, 0);
					invalid.transactions[1] =
						describe(newest.commitment(), refund_output, 10, future_height);
					(0, "outputs")
				}
				"partial_parent" => {
					invalid.transactions[0].is_complete = false;
					(1, "input_missing")
				}
				"parent_pool_conflict" => {
					pool_state = vec![
						PreflightPoolState {
							conflicts: vec!["Input is already spent in the public pool".into()],
							..Default::default()
						},
						PreflightPoolState::default(),
					];
					(0, "pool")
				}
				"child_fee" => {
					invalid.transactions[1] =
						describe(lock_output, refund_output, 1, future_height);
					(1, "fee")
				}
				"double_spend" => {
					invalid.transactions.push(describe(
						lock_output,
						secp.commit(80, key(4)).unwrap(),
						10,
						future_height,
					));
					(2, "inputs")
				}
				"child_features" => {
					invalid.transactions[1].inputs[0].features = Some(OutputFeatures::Coinbase);
					(1, "inputs")
				}
				"timelock" => {
					invalid.transactions[1].allow_future_height = false;
					(1, "height")
				}
				"immature_coinbase" => {
					invalid.transactions[0] =
						describe(newest.commitment(), lock_output, 100, future_height);
					(0, "inputs")
				}
				_ => unreachable!(),
			};
			let rejected = chain
				.test_mempool_accept(&invalid, &pool_state, &secp)
				.unwrap();
			assert!(!rejected.checks_passed, "{}: {:?}", case, rejected);
			assert!(
				rejected.transactions[index]
					.failures
					.iter()
					.any(|f| f.check == check),
				"{}: {:?}",
				case,
				rejected
			);
			if matches!(
				case,
				"missing_parent_input"
					| "parent_balance"
					| "partial_parent"
					| "parent_pool_conflict"
					| "immature_coinbase"
			) {
				assert!(
					rejected.transactions[1]
						.failures
						.iter()
						.any(|f| f.check == "input_missing"),
					"{}: {:?}",
					case,
					rejected
				);
			}
		}
		// A future parent also constrains a child's earliest publication height.
		let mut future_parent = request.clone();
		future_parent.transactions[0] =
			describe(funding.commitment(), lock_output, 100, future_height + 10);
		let accepted = chain
			.test_mempool_accept(&future_parent, &[], &secp)
			.unwrap();
		assert!(accepted.checks_passed);
		assert_eq!(
			accepted.transactions[1].valid_from_height,
			future_height + 10
		);
		assert_eq!(chain.head_header().unwrap(), head);
		assert!(chain.get_unspent(funding.commitment()).unwrap().is_some());
		assert!(chain.get_unspent(lock_output).unwrap().is_none());
		assert!(chain.get_unspent(refund_output).unwrap().is_none());
		chain.validate(&secp, false).unwrap();
	}

	#[test]
	fn preflight_accepts_ancestors_and_rechecks_current_outputs() {
		use mwc_core::core::transaction_preflight::{
			MempoolAcceptRequest, PreflightOutput, PreflightTransaction,
		};
		let source_dir = mwc_crates::tempfile::tempdir().unwrap();
		let source = mine_chain(source_dir.path().to_str().unwrap(), 6);
		let target_dir = mwc_crates::tempfile::tempdir().unwrap();
		let mut secp = Secp256k1::with_caps(ContextFlag::Commit).unwrap();
		let chain = init_chain(
			&secp,
			target_dir.path().to_str().unwrap(),
			source.genesis.clone(),
		);
		let block = |height| {
			source
				.get_block_for_header(&source.get_header_by_height(height).unwrap())
				.unwrap()
		};
		for height in 1..=3 {
			chain
				.process_block(&mut secp, block(height), Options::SKIP_POW, HashSet::new())
				.unwrap();
		}
		let anchor = chain.head().unwrap().last_block_h;
		let mut request = MempoolAcceptRequest {
			transactions: vec![PreflightTransaction {
				is_complete: false,
				inputs: vec![],
				outputs: vec![PreflightOutput {
					commitment: block(5).outputs()[0].commitment(),
					features: OutputFeatures::Plain,
				}],
				kernels: vec![],
				offset: None,
				allow_future_height: false,
			}],
			expected_tip: Some(anchor),
		};
		assert!(
			chain
				.test_mempool_accept(&request, &[], &secp)
				.unwrap()
				.checks_passed
		);

		// Header sync can advance before body processing. Such a header cannot
		// serve as an anchor for the UTXO state being checked.
		let next = block(4);
		chain
			.process_block_header(&next.header, Options::SKIP_POW)
			.unwrap();
		request.expected_tip = Some(next.hash(0).unwrap());
		let ahead = chain.test_mempool_accept(&request, &[], &secp).unwrap();
		assert!(ahead.transactions[0]
			.failures
			.iter()
			.any(|f| f.check == "tip"));
		request.expected_tip = Some(anchor);
		let before = chain.test_mempool_accept(&request, &[], &secp).unwrap();
		assert!(before.checks_passed);
		assert_eq!(before.checked_tip, anchor);
		assert_eq!(before.checked_height, 3);

		chain
			.process_block(&mut secp, next, Options::SKIP_POW, HashSet::new())
			.unwrap();
		let advanced = chain.test_mempool_accept(&request, &[], &secp).unwrap();
		assert!(advanced.checks_passed);
		assert_ne!(advanced.checked_tip, anchor);
		assert_eq!(advanced.checked_tip, chain.head().unwrap().last_block_h);
		assert_eq!(advanced.checked_height, 4);

		// Commit the conflicting output while preflight still sees height 4.
		let next = block(5);
		std::thread::scope(|scope| {
			let (ready, started) = mpsc::channel();
			let (done, resume) = mpsc::channel();
			let chain = &chain;
			let request = &request;
			let reader = scope.spawn(move || {
				global::set_local_chain_type(global::ChainTypes::AutomatedTesting);
				global::set_local_nrd_enabled(false);
				let secp = Secp256k1::with_caps(ContextFlag::Commit).unwrap();
				SNAPSHOT_PAUSE.set(Some((ready, resume)));
				chain.test_mempool_accept(request, &[], &secp).unwrap()
			});
			started.recv_timeout(Duration::from_secs(5)).unwrap();
			chain
				.process_block(&mut secp, next, Options::SKIP_POW, HashSet::new())
				.unwrap();
			assert_eq!(chain.head().unwrap().height, 5);
			let _ = done.send(());
			assert_eq!(reader.join().unwrap(), advanced);
		});
		let conflict = chain.test_mempool_accept(&request, &[], &secp).unwrap();
		assert!(conflict.transactions[0]
			.failures
			.iter()
			.any(|f| f.check == "outputs"));
		assert!(!conflict.transactions[0]
			.failures
			.iter()
			.any(|f| f.check == "tip"));
		assert_eq!(conflict.checked_height, 5);
		chain.validate(&secp, false).unwrap();
	}

	#[test]
	fn preflight_rejects_off_chain_and_rewound_anchors() {
		use mwc_core::core::transaction_preflight::{
			MempoolAcceptRequest, PreflightOutput, PreflightTransaction,
		};
		let dir = mwc_crates::tempfile::tempdir().unwrap();
		let chain = mine_chain(dir.path().to_str().unwrap(), 6);
		let secp = Secp256k1::with_caps(ContextFlag::Commit).unwrap();
		let head = chain.head().unwrap();
		let mut request = MempoolAcceptRequest {
			transactions: vec![PreflightTransaction {
				is_complete: false,
				inputs: vec![],
				outputs: vec![PreflightOutput {
					commitment: secp.commit_value(42).unwrap(),
					features: OutputFeatures::Plain,
				}],
				kernels: vec![],
				offset: None,
				allow_future_height: false,
			}],
			expected_tip: Some(head.last_block_h),
		};
		assert!(
			chain
				.test_mempool_accept(&request, &[], &secp)
				.unwrap()
				.checks_passed
		);

		// A stored header at a canonical height still need not belong to the
		// active branch. Reject it even though the hash is known to the node.
		let fork = test_header(head.height, head.prev_block_h, 999);
		let batch = chain.store.batch_write().unwrap();
		batch.save_block_header(&fork).unwrap();
		batch.commit().unwrap();
		request.expected_tip = Some(fork.hash(0).unwrap());
		let off_chain = chain.test_mempool_accept(&request, &[], &secp).unwrap();
		assert!(off_chain.transactions[0]
			.failures
			.iter()
			.any(|f| f.check == "tip"));

		chain
			.apply_invalid_blocks(&secp, HashSet::from([head.last_block_h]))
			.unwrap();
		assert_eq!(chain.head().unwrap().height, head.height - 1);
		request.expected_tip = Some(head.last_block_h);
		let rewound = chain.test_mempool_accept(&request, &[], &secp).unwrap();
		assert!(rewound.transactions[0]
			.failures
			.iter()
			.any(|f| f.check == "tip"));
	}

	#[test]
	fn replay_attack_check_fails_when_spent_commitment_index_incomplete() {
		global::set_local_chain_type(global::ChainTypes::AutomatedTesting);
		global::set_local_nrd_enabled(false);
		let secp = Secp256k1::with_caps(ContextFlag::Commit).unwrap();
		let chain_dir = format!(
			"target/replay_attack_check_fails_when_spent_commitment_index_incomplete_{}",
			std::process::id()
		);
		let _ = fs::remove_dir_all(&chain_dir);
		let chain = Chain::init(
			&secp,
			0,
			chain_dir.clone(),
			Arc::new(crate::types::NoopAdapter {}),
			global::get_genesis_block(&secp, 0).unwrap(),
			pow::verify_size,
			false,
			HashSet::new(),
			None,
			None,
			false,
		)
		.unwrap();

		{
			let store = chain.get_store_for_tests();
			let batch = store.batch_write().unwrap();
			batch
				.set_spent_commitment_record_index_complete(false)
				.unwrap();
			batch.commit().unwrap();
		}

		let err = chain
			.replay_attack_check(&Transaction::empty())
			.unwrap_err();
		assert!(matches!(err, Error::SpentCommitmentIndexIncomplete));

		drop(chain);
		let _ = fs::remove_dir_all(&chain_dir);
	}

	#[test]
	fn init_empty_spent_commitment_record_index_clears_stale_entries_without_body_tail() {
		global::set_local_chain_type(global::ChainTypes::AutomatedTesting);
		global::set_local_nrd_enabled(false);
		let secp = Secp256k1::with_caps(ContextFlag::Commit).unwrap();
		let chain_dir = format!(
			"target/init_empty_spent_commitment_record_index_clears_stale_entries_without_body_tail_{}",
			std::process::id()
		);
		let _ = fs::remove_dir_all(&chain_dir);
		let store = ChainStateStore::new(0, &chain_dir).unwrap();
		let stale_commit = secp.commit_value(8).unwrap();
		let block = retained_test_block(9, Hash::from_vec(&[1; Hash::LEN]), 1);
		let tip = Tip::try_from_header(&block.header).unwrap();

		{
			let batch = store.batch_write().unwrap();
			batch.save_block_header(&block.header).unwrap();
			batch.save_body_head(&tip).unwrap();
			batch
				.save_spent_commitments(
					&stale_commit,
					test_spent_commitment_record(Hash::from_vec(&[9; Hash::LEN]), 99),
				)
				.unwrap();
			batch
				.set_spent_commitment_record_index_complete(false)
				.unwrap();
			batch.commit().unwrap();
		}

		Chain::init_empty_spent_commitment_record_index(&store).unwrap();

		let batch = store.batch_read().unwrap();
		assert!(batch.tail().is_err());
		assert!(batch.is_spent_commitment_record_index_complete().unwrap());
		assert!(batch
			.get_spent_commitments(&stale_commit)
			.unwrap()
			.is_none());

		drop(batch);
		drop(store);
		let _ = fs::remove_dir_all(&chain_dir);
	}

	#[test]
	fn compact_eligibility_uses_tail_head_threshold() {
		global::set_local_chain_type(global::ChainTypes::AutomatedTesting);

		let context_id = 0;
		let tail_height = 100;
		let horizon = global::cut_through_horizon(context_id) as u64;
		let next_compact = tail_height + horizon + horizon / 10;

		assert_eq!(
			Chain::compact_eligibility_for_heights(context_id, tail_height, next_compact - 1)
				.unwrap(),
			(false, next_compact)
		);
		assert_eq!(
			Chain::compact_eligibility_for_heights(context_id, tail_height, next_compact).unwrap(),
			(true, next_compact)
		);
	}

	#[test]
	fn compact_eligibility_uses_headers_selected_by_head_and_tail() {
		global::set_local_chain_type(global::ChainTypes::AutomatedTesting);
		global::set_local_nrd_enabled(false);
		let chain_dir = format!(
			"target/compact_eligibility_canonical_tips_{}",
			std::process::id()
		);
		let _ = fs::remove_dir_all(&chain_dir);
		// Eligibility is rejected before compaction, so no horizon-length history is needed.
		let chain = mine_chain(&chain_dir, 3);

		let canonical_head = chain.store.head().unwrap();
		let horizon = u64::from(global::cut_through_horizon(0));
		let target_height = canonical_head.height.saturating_sub(horizon);
		let canonical_tail_header = chain.get_header_by_height(target_height + 1).unwrap();
		let canonical_tail = Tip::try_from_header(&canonical_tail_header).unwrap();
		assert!(target_height < canonical_tail.height);

		// Corrupt only the redundant cached heights. The selected headers remain
		// authoritative. The old raw-height calculation deemed this eligible and
		// selected a target below the header selected by BODY_TAIL.
		let mut stale_head = canonical_head;
		stale_head.height = u64::MAX;
		let mut stale_tail = canonical_tail;
		stale_tail.height = 0;
		{
			let batch = chain.store.batch_write().unwrap();
			batch.save_body_head(&stale_head).unwrap();
			batch.save_body_tail(&stale_tail).unwrap();
			batch.commit().unwrap();
		}

		let next_compact = canonical_tail
			.height
			.saturating_add(horizon.saturating_add(horizon / 10));
		assert_eq!(chain.compact_eligibility().unwrap(), (false, next_compact));
		chain.compact(Arc::new(StopState::new())).unwrap();
		assert_eq!(chain.store.head().unwrap(), stale_head);
		assert_eq!(chain.store.tail().unwrap(), stale_tail);

		drop(chain);
		let _ = fs::remove_dir_all(&chain_dir);
	}

	#[test]
	fn compact_rejects_off_chain_tail_when_ineligible() {
		global::set_local_chain_type(global::ChainTypes::AutomatedTesting);
		global::set_local_nrd_enabled(false);
		let chain_dir = format!(
			"target/compact_ineligible_off_chain_tail_{}",
			std::process::id()
		);
		let _ = fs::remove_dir_all(&chain_dir);
		let chain = mine_chain(&chain_dir, 4);
		let context_id = chain.get_context_id();
		let body_head_header = chain.head_header().unwrap();
		let off_chain_tail_header = test_header(
			body_head_header.height,
			chain.genesis().hash(context_id).unwrap(),
			901,
		);
		assert_ne!(
			off_chain_tail_header.hash(context_id).unwrap(),
			body_head_header.hash(context_id).unwrap()
		);
		let off_chain_tail = Tip::try_from_header(&off_chain_tail_header).unwrap();

		// Both selectors are individually canonical and height-ordered, but the
		// tail is not the body-chain header at its selected height. Its height makes
		// compaction ineligible, so the early-return path must still reject it.
		{
			let batch = chain.store.batch_write().unwrap();
			batch.save_block_header(&off_chain_tail_header).unwrap();
			batch.save_body_tail(&off_chain_tail).unwrap();
			batch.commit().unwrap();
		}

		let err = chain.compact(Arc::new(StopState::new())).unwrap_err();
		assert!(matches!(
			err,
			Error::InvalidPersistedChainState(ref msg)
				if msg.contains("compact eligibility BODY_TAIL")
					&& msg.contains("is not on the durable body chain")
		));
		assert_eq!(chain.store.tail().unwrap(), off_chain_tail);

		drop(chain);
		let _ = fs::remove_dir_all(&chain_dir);
	}

	#[test]
	fn compact_rejects_unusable_target_block_before_mutation() {
		global::set_local_chain_type(global::ChainTypes::AutomatedTesting);
		global::set_local_nrd_enabled(false);
		let chain_dir = format!(
			"target/compact_target_block_preflight_{}",
			std::process::id()
		);
		let _ = fs::remove_dir_all(&chain_dir);
		let chain = mine_chain(&chain_dir, 78);
		let context_id = chain.get_context_id();
		// Automated-testing block processing advances BODY_TAIL with each batch.
		// Move it back to genesis so this test exercises an eligible compaction.
		let genesis_tail = Tip::try_from_header(&chain.genesis()).unwrap();
		{
			let batch = chain.store.batch_write().unwrap();
			batch.save_body_tail(&genesis_tail).unwrap();
			batch.commit().unwrap();
		}
		let original_tail = chain.store.tail().unwrap();
		let head = chain.store.head().unwrap();
		let horizon = u64::from(global::cut_through_horizon(context_id));
		let target_height = head.height.saturating_sub(horizon);
		let target_header = chain.get_header_by_height(target_height).unwrap();
		let target_hash = target_header.hash(context_id).unwrap();
		let target_block = chain.get_block_for_header(&target_header).unwrap();

		// Raw loss of the retained full-block record must be detected before compaction.
		{
			let batch = chain.store.batch_write().unwrap();
			batch
				.db
				.delete(mwc_store::Table::BLOCKS, target_hash.as_bytes())
				.unwrap();
			batch.commit().unwrap();
		}
		let err = chain.compact(Arc::new(StopState::new())).unwrap_err();
		assert!(matches!(
			err,
			Error::StoreErr(mwc_store::Error::NotFoundErr(_), ref context)
				if context.contains("compact target BODY_TAIL preflight load full block")
		));
		assert_eq!(chain.store.tail().unwrap(), original_tail);

		// Restore the record, then model a same-key record whose complete header
		// differs from the separately stored canonical ancestry header.
		let mut corrupted_target = target_block.clone();
		corrupted_target.header.height = corrupted_target.header.height.saturating_add(1);
		assert_eq!(corrupted_target.hash(context_id).unwrap(), target_hash);
		assert_ne!(corrupted_target.header, target_header);
		{
			let batch = chain.store.batch_write().unwrap();
			batch
				.db
				.set(
					mwc_store::Table::BLOCKS,
					target_hash.as_bytes(),
					&corrupted_target,
				)
				.unwrap();
			batch.commit().unwrap();
		}
		let err = chain.compact(Arc::new(StopState::new())).unwrap_err();
		assert!(matches!(
			err,
			Error::InvalidPersistedChainState(ref msg)
				if msg.contains("compact target BODY_TAIL preflight")
					&& msg.contains("does not exactly match persisted ancestry header")
		));
		assert_eq!(chain.store.tail().unwrap(), original_tail);

		drop(chain);
		let _ = fs::remove_dir_all(&chain_dir);
	}

	#[test]
	fn combine_positioned_outputs_and_rangeproofs_rejects_position_mismatch() {
		let outputs = (10, vec![(1, test_output_identifier())]);
		let rangeproofs = (10, vec![(2, test_rangeproof())]);

		let err = combine_positioned_outputs_and_rangeproofs(outputs, rangeproofs).unwrap_err();
		match err {
			Error::TxHashSetErr(msg) => {
				assert!(msg.contains("PMMR positions don't match"), "{}", msg);
			}
			other => panic!("expected position mismatch error, got {:?}", other),
		}
	}

	#[test]
	fn validate_tmpfile_name_accepts_single_normal_component() {
		assert!(Chain::validate_tmpfile_name("txhashset.zip").is_ok());
		assert!(Chain::validate_tmpfile_name("snapshot.tmp").is_ok());
	}

	#[test]
	fn validate_tmpfile_name_rejects_paths_and_empty_names() {
		for tmpfile_name in [
			"",
			".",
			"..",
			"txhashset/zip",
			"txhashset/",
			"/txhashset",
			"../txhashset",
			"txhashset/../zip",
			"txhashset\\zip",
			"\\txhashset",
			"C:\\txhashset",
		] {
			assert!(
				Chain::validate_tmpfile_name(tmpfile_name).is_err(),
				"accepted invalid tmpfile name: {}",
				tmpfile_name
			);
		}
	}

	#[test]
	fn exact_hardcoded_genesis_bypasses_runtime_pow_verifier() {
		global::set_local_chain_type(global::ChainTypes::Floonet);

		let secp = Secp256k1::with_caps(ContextFlag::Commit).unwrap();
		let genesis = genesis::genesis_floo(&secp, 0);

		assert!(validate_genesis_for_init(&secp, 0, &genesis, reject_pow).is_ok());
	}

	#[test]
	fn production_genesis_requires_full_canonical_match() {
		global::set_local_chain_type(global::ChainTypes::Floonet);

		let secp = Secp256k1::with_caps(ContextFlag::Commit).unwrap();
		let mut genesis = genesis::genesis_floo(&secp, 0);
		let canonical_hash = genesis.hash(0).unwrap();
		genesis.header.pow.nonce += 1;

		assert_eq!(genesis.hash(0).unwrap(), canonical_hash);
		assert!(matches!(
			validate_genesis_for_init(&secp, 0, &genesis, reject_pow),
			Err(Error::InvalidGenesisHash)
		));
	}

	#[test]
	fn testing_genesis_uses_supplied_pow_verifier() {
		global::set_local_chain_type(global::ChainTypes::AutomatedTesting);

		let secp = Secp256k1::with_caps(ContextFlag::Commit).unwrap();
		let genesis = Block::default(0);

		assert!(matches!(
			validate_genesis_for_init(&secp, 0, &genesis, reject_pow),
			Err(Error::InvalidPow)
		));
	}

	#[test]
	fn genesis_block_sums_allows_empty_genesis_body() {
		global::set_local_chain_type(global::ChainTypes::AutomatedTesting);

		let secp = Secp256k1::with_caps(ContextFlag::Commit).unwrap();
		let genesis = Block::default(0);

		assert!(matches!(
			genesis_block_sums(&genesis, 0, &secp),
			Ok(BlockSums::Empty)
		));
	}

	#[test]
	fn genesis_block_sums_rejects_empty_genesis_with_kernel_offset() {
		global::set_local_chain_type(global::ChainTypes::AutomatedTesting);

		let secp = Secp256k1::with_caps(ContextFlag::Commit).unwrap();
		let mut genesis = Block::default(0);
		genesis.header.total_kernel_offset = mwc_keychain::BlindingFactor::from_hex(
			"0000000000000000000000000000000000000000000000000000000000000001",
		)
		.unwrap();

		let res = genesis_block_sums(&genesis, 0, &secp);
		assert!(matches!(res, Err(Error::Committed(_))), "got {:?}", res);
	}

	#[test]
	fn genesis_block_sums_rejects_output_only_genesis_body() {
		global::set_local_chain_type(global::ChainTypes::AutomatedTesting);

		let secp = Secp256k1::with_caps(ContextFlag::Commit).unwrap();
		let mut genesis = Block::default(0);
		let output_value = consensus::calc_mwc_block_reward(0, 0) + 1;
		let output = Output::new(
			OutputFeatures::Plain,
			secp.commit_value(output_value).unwrap(),
			test_rangeproof(),
		);
		genesis.body.outputs.push(output);

		let res = genesis_block_sums(&genesis, 0, &secp);
		assert!(matches!(res, Err(Error::Committed(_))), "got {:?}", res);
	}
}

impl Chain {
	/// Calculate the exact post-cut-through input and parent UTXO commitment for
	/// a mining template, including before activation so the mining RPC always
	/// checks wallet S2C support. The body excludes its coinbase output/kernel.
	pub fn coinbase_binding_for_template(
		&self,
		secp: &Secp256k1,
		parent: &BlockHeader,
		body: &TransactionBody,
	) -> Result<mwc_core::libtx::coinbase_binding::CoinbaseBindingContext, Error> {
		let mut header_pmmr = self.header_pmmr.write();
		let mut txhashset = self.txhashset.write();
		txhashset::extending_with_rollback(
			self.store.get_context_id(),
			&mut header_pmmr,
			&mut txhashset,
			|ext, batch| {
				self.rewind_and_apply_fork(secp, parent, ext, batch)?;
				ext.extension.validate_roots_in_batch(parent)?;
				ext.extension.validate_sizes_in_batch(parent)?;
				ext.extension.coinbase_binding_for_template(
					parent,
					body,
					ext.header_extension,
					batch,
				)
			},
		)
	}
}
