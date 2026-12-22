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
use super::utils::{get_output, w};
use crate::rest::*;
use crate::types::*;
use mwc_core::core::hash::Hash;
use mwc_core::core::hash::Hashed;
use mwc_core::core::BlockHeader;
use std::sync::Weak;

/// Maximum number of full blocks returned by a single get_blocks request.
/// Kept small because every returned block is fully materialized in memory,
/// performs per-output UTXO/proof lookups, and is hex-expanded when proofs
/// are requested, so the response cost scales with both block count and block
/// contents. Callers can paginate via `last_retrieved_height`.
pub const BLOCK_TRANSFER_LIMIT: u64 = 10;
/// Gets block headers given either a hash or height or an output commit.
///
pub struct HeaderHandler {
	pub chain: Weak<mwc_chain::Chain>,
}

impl HeaderHandler {
	pub fn get_header_v2(&self, h: &Hash) -> Result<BlockHeaderPrintable, Error> {
		let chain = w(&self.chain)?;
		let header = chain.get_block_header(h).map_err(|e| {
			let msg = format!("Block header for hash {}, {}", h, e);
			Error::chain_read_error(e, msg)
		})?;
		let actual_hash = header.hash(chain.get_context_id())?;
		if actual_hash != *h {
			return Err(mwc_chain::Error::InvalidPersistedChainState(format!(
				"block header record key/hash mismatch: requested {}, loaded {}",
				h, actual_hash
			))
			.into());
		}
		Ok(BlockHeaderPrintable::from_header(&header)?)
	}

	// Try to get hash from height, hash or output commit
	pub fn parse_inputs(
		&self,
		height: Option<u64>,
		hash: Option<Hash>,
		commit: Option<String>,
	) -> Result<Hash, Error> {
		if let Some(height) = height {
			match w(&self.chain)?.get_body_header_by_height(height) {
				Ok(header) => return Ok(header.hash(w(&self.chain)?.get_context_id())?),
				Err(e) => {
					let msg = format!("Header for height {}, {}", height, e);
					return Err(Error::chain_read_error(e, msg));
				}
			}
		}
		if let Some(hash) = hash {
			return Ok(hash);
		}
		if let Some(commit) = commit {
			let oid = match get_output(&self.chain, &commit)? {
				Some((_, o)) => o,
				None => return Err(Error::NotFound("Output not found".to_string())),
			};
			match w(&self.chain)?.get_header_for_output(oid.commitment()) {
				Ok(header) => return Ok(header.hash(w(&self.chain)?.get_context_id())?),
				Err(e) => {
					let msg = format!("Header for output {:?}, {}", oid, e);
					return Err(Error::chain_read_error(e, msg));
				}
			}
		}
		Err(Error::Argument(format!(
			"not a valid hash {:?}, height {:?} or output commit {:?}",
			hash, height, commit
		)))
	}
}

/// Get block details. Included proofs describe the node's current output PMMR state. For a
/// historical block response they do not verify against the block header in
/// that response; consumers must use a root matching each proof's `mmr_size`.
pub struct BlockHandler {
	pub chain: Weak<mwc_chain::Chain>,
}

impl BlockHandler {
	fn is_unavailable_block_error(error: &Error) -> bool {
		matches!(
			error,
			Error::NotFound(_) | Error::Chain(mwc_chain::Error::InvalidHeaderHeight(_))
		)
	}

	pub fn get_block(
		&self,
		h: &Hash,
		include_proof: bool,
		include_merkle_proof: bool,
	) -> Result<BlockPrintable, Error> {
		let chain = w(&self.chain)?;
		chain.with_output_read_snapshot(|snapshot| {
			let header = snapshot.get_block_header_in_batch(h).map_err(|e| {
				let msg = format!("Block header for hash {}, {}", h, e);
				Error::chain_read_error(e, msg)
			})?;
			self.get_block_for_header_in_batch(
				snapshot,
				&header,
				include_proof,
				include_merkle_proof,
			)
		})
	}

	fn get_block_for_header_in_batch(
		&self,
		snapshot: &mwc_chain::OutputReadSnapshot<'_>,
		header: &BlockHeader,
		include_proof: bool,
		include_merkle_proof: bool,
	) -> Result<BlockPrintable, Error> {
		let h = header.hash(snapshot.get_context_id())?;
		let block = snapshot
			.get_block_for_header_in_batch(header)
			.map_err(|e| {
				let msg = format!("Block for hash {}, {}", h, e);
				Error::chain_read_error(e, msg)
			})?;
		BlockPrintable::from_block_in_batch(&block, snapshot, include_proof, include_merkle_proof)
			.map_err(|e| {
				Error::Internal(format!("chain error, broken block for hash {}. {}", h, e))
			})
	}

	pub fn get_blocks(
		&self,
		start_height: u64,
		end_height: u64,
		mut max: u64,
		include_proof: Option<bool>,
	) -> Result<BlockListing, Error> {
		if max == 0 {
			return Err(Error::Argument("max must be greater than 0".to_string()));
		}
		// set a limit here
		if max > BLOCK_TRANSFER_LIMIT {
			max = BLOCK_TRANSFER_LIMIT;
		}
		let chain = w(&self.chain)?;
		chain.with_output_read_snapshot(|snapshot| {
			let mut start_height = start_height;
			let tail_height = snapshot
				.get_tail_in_batch()
				.map_err(|e| Error::chain_read_error(e, "Tail not found".to_string()))?
				.height;
			let orig_start_height = start_height;
			if start_height < tail_height {
				start_height = tail_height;
			}

			// In full archive node, tail will be set to 1, so include genesis block as well
			// for consistency
			if start_height == 1 && orig_start_height == 0 {
				start_height = 0;
			}

			let mut result_set = BlockListing {
				last_retrieved_height: 0,
				blocks: vec![],
			};
			let mut block_count = 0;
			for h in start_height..=end_height {
				let header = match snapshot.get_body_header_by_height_in_batch(h).map_err(|e| {
					let msg = format!("Header for height {}, {}", h, e);
					Error::chain_read_error(e, msg)
				}) {
					Err(e) => {
						if Self::is_unavailable_block_error(&e) {
							break;
						} else {
							return Err(e);
						}
					}
					Ok(header) => header,
				};

				let block_res = self.get_block_for_header_in_batch(
					snapshot,
					&header,
					include_proof == Some(true),
					false,
				);

				match block_res {
					Err(e) => {
						if Self::is_unavailable_block_error(&e) {
							break;
						} else {
							return Err(e);
						}
					}
					Ok(b) => {
						block_count += 1;
						result_set.blocks.push(b);
						result_set.last_retrieved_height = h;
					}
				}
				if block_count >= max {
					break;
				}
			}
			Ok(result_set)
		})
	}

	// Try to get hash from height, hash or output commit
	pub fn parse_inputs(
		&self,
		height: Option<u64>,
		hash: Option<Hash>,
		commit: Option<String>,
	) -> Result<Hash, Error> {
		if let Some(height) = height {
			match w(&self.chain)?.get_body_header_by_height(height) {
				Ok(header) => return Ok(header.hash(w(&self.chain)?.get_context_id())?),
				Err(e) => {
					let msg = format!("Header for height {}, {}", height, e);
					return Err(Error::chain_read_error(e, msg));
				}
			}
		}
		if let Some(hash) = hash {
			return Ok(hash);
		}
		if let Some(commit) = commit {
			let oid = match get_output(&self.chain, &commit)? {
				Some((_, o)) => o,
				None => return Err(Error::NotFound("Output not found".to_string())),
			};
			match w(&self.chain)?.get_header_for_output(oid.commitment()) {
				Ok(header) => return Ok(header.hash(w(&self.chain)?.get_context_id())?),
				Err(e) => {
					let msg = format!("Header for output {:?}, {}", oid, e);
					return Err(Error::chain_read_error(e, msg));
				}
			}
		}
		Err(Error::Argument(format!(
			"not a valid hash {:?}, height {:?} or output commit {:?}",
			hash, height, commit
		)))
	}
}

#[cfg(test)]
mod tests {
	use super::*;
	use crate::handlers::utils::unique_test_dir;
	use mwc_crates::secp::{ContextFlag, Secp256k1};
	use mwc_util::ToHex;
	use std::fs;
	use std::sync::Arc;

	#[test]
	fn height_queries_follow_body_head_during_header_sync_and_reorg() {
		use super::super::chain_api::OutputHandler;
		use mwc_chain::Options;
		use mwc_core::core::{transaction, Block};
		use mwc_core::libtx::{reward, ProofBuilder};
		use mwc_core::{consensus, global, pow};
		use mwc_crates::chrono::Duration;
		use mwc_keychain::{ExtKeychain, Keychain};
		use std::collections::HashSet;

		global::set_local_chain_type(global::ChainTypes::AutomatedTesting);
		global::set_local_nrd_enabled(false);
		let mut secp = Secp256k1::with_caps(ContextFlag::Commit).unwrap();
		let chain_dir = unique_test_dir("height_queries_body_head");
		let chain = Arc::new(
			mwc_chain::Chain::init(
				&secp,
				0,
				chain_dir.clone(),
				Arc::new(mwc_chain::types::NoopAdapter {}),
				global::get_genesis_block(&secp, 0).unwrap(),
				pow::verify_size,
				false,
				HashSet::new(),
				None,
				None,
				false,
			)
			.unwrap(),
		);
		let keychain = ExtKeychain::from_seed(&secp, &[42; 32], false).unwrap();
		let make_block = |secp: &mut Secp256k1, prev: &BlockHeader, work: u32| {
			let key = ExtKeychain::derive_key_id(1, work, 0, 0, 0).unwrap();
			let txs = transaction::aggregate(0, &[], secp).unwrap();
			let binding = chain
				.coinbase_binding_for_template(secp, prev, &txs.body)
				.unwrap();
			let (output, kernel, opening) = reward::output_s2c(
				0,
				&keychain,
				&ProofBuilder::new(secp, &keychain).unwrap(),
				&key,
				0,
				prev.height + 1,
				secp,
				binding.digest().unwrap(),
			)
			.unwrap();
			let mut block = Block::new(
				0,
				prev,
				&[],
				pow::Difficulty::from_num(u64::from(work)),
				(output, kernel),
				secp,
			)
			.unwrap();
			block.coinbase_opening =
				consensus::is_coinbase_binding_enabled(0, block.header.height).then_some(opening);
			block.header.timestamp = prev.timestamp + Duration::seconds(60);
			block.header.pow.proof = pow::Proof::random(0, global::proofsize(0)).unwrap();
			chain.set_txhashset_roots(secp, &mut block).unwrap();
			block
		};

		// Apply A -> B, then learn header C without its body. Height-based API
		// queries must still stop at B, while internal header sync can see C.
		let a = make_block(&mut secp, &chain.head_header().unwrap(), 1);
		chain
			.process_block(&mut secp, a.clone(), Options::SKIP_POW, HashSet::new())
			.unwrap();
		let b = make_block(&mut secp, &a.header, 2);
		chain
			.process_block(&mut secp, b.clone(), Options::SKIP_POW, HashSet::new())
			.unwrap();
		let c = make_block(&mut secp, &b.header, 3);
		chain
			.process_block_header(&c.header, Options::SKIP_POW)
			.unwrap();
		let headers = HeaderHandler {
			chain: Arc::downgrade(&chain),
		};
		let blocks = BlockHandler {
			chain: Arc::downgrade(&chain),
		};
		let outputs = OutputHandler {
			chain: Arc::downgrade(&chain),
		};
		assert_eq!(chain.get_header_by_height(3).unwrap(), c.header);
		assert!(matches!(
			headers.parse_inputs(Some(3), None, None),
			Err(Error::NotFound(_))
		));
		assert!(matches!(
			blocks.parse_inputs(Some(3), None, None),
			Err(Error::NotFound(_))
		));
		assert!(matches!(
			outputs.get_outputs_v2(None, Some(3), Some(3), None, None),
			Err(Error::NotFound(_))
		));
		let listing = blocks.get_blocks(1, 10, 10, None).unwrap();
		assert_eq!(listing.last_retrieved_height, 2);
		assert_eq!(listing.blocks.len(), 2);
		assert!(blocks
			.get_blocks(3, 10, 10, None)
			.unwrap()
			.blocks
			.is_empty());

		// A higher-work header B' switches the header PMMR to A -> B'. The body
		// head remains B. RPC height selectors, ranges, and outputs must
		// keep returning B and its unspent outputs, rather than the header-only fork.
		let fork = make_block(&mut secp, &a.header, 10);
		chain
			.process_block_header(&fork.header, Options::SKIP_POW)
			.unwrap();
		let b_hash = b.hash(0).unwrap();
		assert_eq!(chain.head().unwrap().last_block_h, b_hash);
		assert_eq!(
			chain.header_head().unwrap().last_block_h,
			fork.hash(0).unwrap()
		);
		assert_eq!(
			headers
				.get_header_v2(&headers.parse_inputs(Some(2), None, None).unwrap())
				.unwrap()
				.hash,
			b_hash.to_hex()
		);
		assert_eq!(headers.parse_inputs(Some(2), None, None).unwrap(), b_hash);
		assert_eq!(blocks.parse_inputs(Some(2), None, None).unwrap(), b_hash);
		let listing = blocks.get_blocks(1, 10, 10, None).unwrap();
		assert_eq!(listing.last_retrieved_height, 2);
		assert_eq!(listing.blocks.len(), 2);
		assert_eq!(listing.blocks[0].header.hash, a.hash(0).unwrap().to_hex());
		assert_eq!(listing.blocks[1].header.hash, b_hash.to_hex());
		let body_outputs = outputs
			.get_outputs_v2(None, Some(2), Some(2), Some(false), Some(false))
			.unwrap();
		assert_eq!(body_outputs.len(), b.outputs().len());
		assert_eq!(body_outputs[0].commit, b.outputs()[0].commitment());
		assert!(!body_outputs[0].spent);

		// Explicit hash requests still allow inspection of the competing header.
		assert_eq!(
			headers.get_header_v2(&fork.hash(0).unwrap()).unwrap().hash,
			fork.hash(0).unwrap().to_hex()
		);
		drop(chain);
		mwc_chain::pipe::release_context_data(0);
		let _ = fs::remove_dir_all(&chain_dir);
	}

	#[test]
	fn full_blocks_build_output_metadata_from_snapshot() {
		mwc_core::global::set_local_chain_type(mwc_core::global::ChainTypes::Floonet);
		mwc_core::global::set_local_nrd_enabled(false);
		let chain_dir = unique_test_dir("block_response_snapshot");
		let _ = fs::remove_dir_all(&chain_dir);
		let secp = Secp256k1::with_caps(ContextFlag::Commit).unwrap();
		let genesis = mwc_core::genesis::genesis_floo(&secp, 0);
		let output = *genesis.outputs().first().expect("genesis output");
		let block_hash = genesis.hash(0).unwrap();
		let output_root = genesis.header.output_root;
		let output_mmr_size = genesis.header.output_mmr_size;
		let chain = Arc::new(
			mwc_chain::Chain::init(
				&secp,
				0,
				chain_dir.clone(),
				Arc::new(mwc_chain::types::NoopAdapter {}),
				genesis,
				mwc_core::pow::verify_size,
				false,
				std::collections::HashSet::new(),
				None,
				None,
				false,
			)
			.unwrap(),
		);
		let handler = BlockHandler {
			chain: Arc::downgrade(&chain),
		};

		let printable = handler.get_block(&block_hash, true, true).unwrap();
		let printable_output = printable
			.outputs
			.iter()
			.find(|printable| printable.commit == output.commitment())
			.expect("genesis output in printable block");
		let proof = printable_output
			.merkle_proof
			.as_ref()
			.expect("coinbase merkle proof");
		let pos0 = printable_output
			.mmr_index
			.checked_sub(1)
			.expect("one-based output position");
		assert_eq!(proof.mmr_size, output_mmr_size);
		proof
			.verify(0, output_root, &output.identifier(), pos0)
			.unwrap();

		drop(chain);
		let _ = fs::remove_dir_all(&chain_dir);
	}

	#[test]
	fn unavailable_block_errors_include_heights_above_header_pmmr() {
		assert!(BlockHandler::is_unavailable_block_error(&Error::NotFound(
			"missing block".to_owned()
		)));
		assert!(BlockHandler::is_unavailable_block_error(&Error::Chain(
			mwc_chain::Error::InvalidHeaderHeight(42)
		)));
		assert!(!BlockHandler::is_unavailable_block_error(&Error::Argument(
			"bad request".to_owned()
		)));
	}

	#[test]
	fn header_commitment_lookup_propagates_internal_errors() {
		let handler = HeaderHandler { chain: Weak::new() };

		match handler.parse_inputs(None, None, Some("a".repeat(Hash::LEN * 2 + 2))) {
			Err(Error::Internal(msg)) => {
				assert!(msg.contains("failed to upgrade weak reference"));
			}
			Err(e) => panic!("expected internal weak-reference error, got {:?}", e),
			Ok(_) => panic!("expected internal weak-reference error"),
		}
	}

	#[test]
	fn get_header_v2_rejects_misindexed_record() {
		mwc_core::global::set_local_chain_type(mwc_core::global::ChainTypes::Floonet);
		mwc_core::global::set_local_nrd_enabled(false);
		let chain_dir = unique_test_dir("misindexed_header_record");
		let _ = fs::remove_dir_all(&chain_dir);
		let secp = Secp256k1::with_caps(ContextFlag::Commit).unwrap();
		let chain = mwc_chain::Chain::init(
			&secp,
			0,
			chain_dir.clone(),
			Arc::new(mwc_chain::types::NoopAdapter {}),
			mwc_core::genesis::genesis_floo(&secp, 0),
			mwc_core::pow::verify_size,
			false,
			std::collections::HashSet::new(),
			None,
			None,
			false,
		)
		.unwrap();
		let header = chain.genesis();
		let actual_hash = header.hash(chain.get_context_id()).unwrap();

		let mut wrong_hash_bytes = actual_hash.to_vec();
		wrong_hash_bytes[0] ^= 1;
		let wrong_hash = Hash::from_vec(&wrong_hash_bytes);
		drop(chain);
		mwc_chain::pipe::release_context_data(0);

		let store = mwc_chain::ChainStateStore::new(0, &chain_dir).unwrap();
		let batch = store.batch_write().unwrap();
		// Bypass header validation to simulate a record stored under the wrong hash.
		batch
			.db
			.set(
				mwc_chain::store::Table::HEADERS,
				wrong_hash.as_bytes(),
				&header,
			)
			.unwrap();
		batch.commit().unwrap();
		drop(store);

		let chain = Arc::new(
			mwc_chain::Chain::init(
				&secp,
				0,
				chain_dir.clone(),
				Arc::new(mwc_chain::types::NoopAdapter {}),
				mwc_core::genesis::genesis_floo(&secp, 0),
				mwc_core::pow::verify_size,
				false,
				std::collections::HashSet::new(),
				None,
				None,
				false,
			)
			.unwrap(),
		);
		let handler = HeaderHandler {
			chain: Arc::downgrade(&chain),
		};
		let result = handler.get_header_v2(&wrong_hash);

		drop(handler);
		drop(chain);
		mwc_chain::pipe::release_context_data(0);
		let _ = fs::remove_dir_all(&chain_dir);

		match result {
			Err(Error::Chain(mwc_chain::Error::InvalidPersistedChainState(msg))) => {
				assert!(msg.contains("key/hash mismatch"), "{}", msg);
				assert!(msg.contains(&wrong_hash.to_string()), "{}", msg);
				assert!(msg.contains(&actual_hash.to_string()), "{}", msg);
			}
			other => panic!("expected persisted-chain-state error, got {:?}", other),
		}
	}

	#[test]
	fn header_commitment_lookup_returns_not_found_for_missing_output() {
		mwc_core::global::set_local_chain_type(mwc_core::global::ChainTypes::Floonet);
		mwc_core::global::set_local_nrd_enabled(false);
		let chain_dir = unique_test_dir("missing_output_header_probe");
		let _ = fs::remove_dir_all(&chain_dir);
		let secp = Secp256k1::with_caps(ContextFlag::Commit).unwrap();

		let result = {
			let chain = Arc::new(
				mwc_chain::Chain::init(
					&secp,
					0,
					chain_dir.clone(),
					Arc::new(mwc_chain::types::NoopAdapter {}),
					mwc_core::genesis::genesis_floo(&secp, 0),
					mwc_core::pow::verify_size,
					false,
					std::collections::HashSet::new(),
					None,
					None,
					false,
				)
				.unwrap(),
			);
			let handler = HeaderHandler {
				chain: Arc::downgrade(&chain),
			};
			handler.parse_inputs(None, None, Some(secp.commit_value(42).unwrap().to_hex()))
		};

		let _ = fs::remove_dir_all(&chain_dir);

		match result {
			Err(Error::NotFound(_)) => {}
			other => panic!("expected missing output probe, got {:?}", other),
		}
	}

	#[test]
	fn listing_rejects_zero_limit_and_propagates_dropped_chain() {
		let handler = BlockHandler { chain: Weak::new() };
		assert!(matches!(
			handler.get_blocks(0, 0, 0, None),
			Err(Error::Argument(_))
		));
		assert!(matches!(
			handler.get_blocks(0, 0, 1, None),
			Err(Error::Internal(_))
		));
	}

	#[test]
	fn listing_reads_genesis_before_first_full_block() {
		use mwc_core::{global, pow};

		global::set_local_chain_type(global::ChainTypes::AutomatedTesting);
		global::set_local_nrd_enabled(false);
		let dir = mwc_crates::tempfile::tempdir().unwrap();
		let secp = Secp256k1::with_caps(ContextFlag::Commit).unwrap();
		let genesis = global::get_genesis_block(&secp, 0).unwrap();
		let hash = genesis.hash(0).unwrap();
		let chain = Arc::new(
			mwc_chain::Chain::init(
				&secp,
				0,
				dir.path().to_str().unwrap().to_owned(),
				Arc::new(mwc_chain::types::NoopAdapter {}),
				genesis,
				pow::verify_size,
				true,
				Default::default(),
				None,
				None,
				false,
			)
			.unwrap(),
		);
		let handler = BlockHandler {
			chain: Arc::downgrade(&chain),
		};
		assert!(chain.tail().unwrap_err().is_not_found());
		let single = handler.get_block(&hash, false, false).unwrap();
		assert_eq!(single.header.height, 0);
		let page = handler.get_blocks(0, u64::MAX, 2, Some(true)).unwrap();
		assert_eq!(page.blocks.len(), 1);
		assert_eq!(page.blocks[0].header.hash, single.header.hash);
		assert_eq!(page.last_retrieved_height, 0);
		assert!(handler.get_blocks(1, 1, 1, None).unwrap().blocks.is_empty());
		assert!(chain.tail().unwrap_err().is_not_found());
		drop(chain);
		mwc_chain::pipe::release_context_data(0);
	}

	#[test]
	fn listing_propagates_decode_and_sync_errors() {
		use mwc_core::{consensus, global};

		with_listing_chain(true, |handler, _| {
			// Allow the reward-only block at 4 but force a decode failure at 5.
			let limit = consensus::BLOCK_OUTPUT_WEIGHT + consensus::BLOCK_KERNEL_WEIGHT + 1;
			global::set_local_max_block_weight(Some(limit));
			let first = handler.get_blocks(4, 4, 1, None);
			let page = handler.get_blocks(4, 5, 2, None);
			global::set_local_max_block_weight(None);
			assert_eq!(first.unwrap().blocks.len(), 1);
			assert!(matches!(
				page,
				Err(Error::Chain(mwc_chain::Error::StoreErr(..)))
			));
			assert_eq!(handler.get_blocks(4, 5, 2, None).unwrap().blocks.len(), 2);

			let chain = handler.chain.upgrade().unwrap();
			let _import = chain.init_desegmenter(1, Hash::default()).unwrap();
			assert!(matches!(
				handler.get_blocks(0, 1, 2, None),
				Err(Error::Chain(mwc_chain::Error::ChainInSyncing(_)))
			));
		});
	}

	#[test]
	fn listing_preserves_bounds_and_pagination() {
		with_listing_chain(false, |handler, _| {
			let first = handler.get_blocks(0, u64::MAX, u64::MAX, None).unwrap();
			assert_eq!(
				u64::try_from(first.blocks.len()).unwrap(),
				BLOCK_TRANSFER_LIMIT
			);
			assert_eq!(first.blocks[0].header.height, 0);
			assert_eq!(first.last_retrieved_height, BLOCK_TRANSFER_LIMIT - 1);
			let last = handler
				.get_blocks(first.last_retrieved_height + 1, u64::MAX, 10, None)
				.unwrap();
			assert_eq!(last.blocks.len(), 3);
			assert_eq!(last.last_retrieved_height, 12);
			for (lo, hi) in [(8, 7), (13, u64::MAX), (u64::MAX, u64::MAX)] {
				let page = handler.get_blocks(lo, hi, 2, None).unwrap();
				assert!(page.blocks.is_empty());
				assert_eq!(page.last_retrieved_height, 0);
			}
		});
	}

	fn with_listing_chain(
		reuse: bool,
		check: impl FnOnce(&BlockHandler, Option<mwc_core::core::Output>),
	) {
		use mwc_chain::Options;
		use mwc_core::core::{transaction, Block, KernelFeatures, OutputFeatures};
		use mwc_core::libtx::{build, reward, ProofBuilder};
		use mwc_core::{consensus, global, pow};
		use mwc_crates::chrono::Duration;
		use mwc_keychain::{ExtKeychain, Keychain};
		use std::collections::HashSet;

		global::set_local_chain_type(global::ChainTypes::AutomatedTesting);
		global::set_local_nrd_enabled(false);
		let mut secp = Secp256k1::with_caps(ContextFlag::Commit).unwrap();
		let dir = unique_test_dir("historical_output_listing");
		let chain = Arc::new(
			mwc_chain::Chain::init(
				&secp,
				0,
				dir.clone(),
				Arc::new(mwc_chain::types::NoopAdapter {}),
				global::get_genesis_block(&secp, 0).unwrap(),
				pow::verify_size,
				true,
				HashSet::new(),
				None,
				None,
				false,
			)
			.unwrap(),
		);
		let handler = BlockHandler {
			chain: Arc::downgrade(&chain),
		};
		let kc = ExtKeychain::from_seed(&secp, &[42; 32], false).unwrap();
		let pb = ProofBuilder::new(&secp, &kc).unwrap();
		let key = |n| ExtKeychain::derive_key_id(3, 0, 0, n, 0).unwrap();
		let value = consensus::MWC_FIRST_GROUP_REWARD;
		let fee = 20_000u32;
		let features = || KernelFeatures::Plain {
			fee: fee.try_into().unwrap(),
		};
		let mut prev = chain.head_header().unwrap();
		let mut old_output = None;
		let count = if reuse { 8u32 } else { 12 };
		for n in 1..=count {
			let txs = match n {
				5 if reuse => {
					// The plain output at 5 is spent at 6. A later reward at 7 uses the same commitment.
					let commit = kc
						.commit(
							&secp,
							value,
							&key(7),
							mwc_keychain::SwitchCommitmentType::Regular,
						)
						.unwrap();
					let tx = build::transaction(
						0,
						&mut secp,
						features(),
						&[
							build::feature_input(value, OutputFeatures::Coinbase, key(1)),
							build::feature_input(value, OutputFeatures::Coinbase, key(2)),
							build::height_tagged_output(value, key(7), 5),
							build::height_tagged_output(value - u64::from(fee), key(20), 5),
						],
						&kc,
						&pb,
					)
					.unwrap();
					old_output = Some(
						*tx.outputs()
							.iter()
							.find(|out| out.commitment() == commit)
							.unwrap(),
					);
					vec![tx]
				}
				6 if reuse => vec![build::transaction(
					0,
					&mut secp,
					features(),
					&[
						build::feature_input(value, OutputFeatures::Plain, key(7)),
						build::height_tagged_output(value - u64::from(fee), key(21), 6),
					],
					&kc,
					&pb,
				)
				.unwrap()],
				_ => vec![],
			};
			let aggregate = transaction::aggregate(0, &txs, &secp).unwrap();
			let binding = chain
				.coinbase_binding_for_template(&secp, &prev, &aggregate.body)
				.unwrap();
			let fees = txs.iter().map(|tx| tx.fee().unwrap()).sum();
			// At 8, also reuse the spent reward from 1 with identical features.
			let reward_key = if reuse && n == 8 { key(1) } else { key(n) };
			let (output, kernel, opening) = reward::output_s2c(
				0,
				&kc,
				&pb,
				&reward_key,
				fees,
				prev.height + 1,
				&mut secp,
				binding.digest().unwrap(),
			)
			.unwrap();
			if reuse && n == 7 {
				assert_eq!(output.commitment(), old_output.unwrap().commitment());
				assert!(output.is_coinbase() && old_output.unwrap().is_plain());
			}
			let mut block = Block::new(
				0,
				&prev,
				&txs,
				pow::Difficulty::from_num(n.into()),
				(output, kernel),
				&secp,
			)
			.unwrap();
			block.coinbase_opening =
				consensus::is_coinbase_binding_enabled(0, block.header.height).then_some(opening);
			block.header.timestamp = prev.timestamp + Duration::seconds(60);
			block.header.pow.proof = pow::Proof::random(0, global::proofsize(0)).unwrap();
			chain.set_txhashset_roots(&secp, &mut block).unwrap();
			prev = block.header.clone();
			chain
				.process_block(&mut secp, block, Options::SKIP_POW, HashSet::new())
				.unwrap();
			if reuse && n == 6 {
				let page = handler.get_blocks(5, 5, 1, None).unwrap();
				assert!(
					page.blocks[0]
						.outputs
						.iter()
						.find(|o| o.commit == old_output.unwrap().commitment())
						.unwrap()
						.spent
				);
			}
		}
		check(&handler, old_output);
		drop(chain);
		mwc_chain::pipe::release_context_data(0);
		fs::remove_dir_all(&dir).unwrap();
	}

	#[test]
	fn listing_distinguishes_historical_outputs_from_current_rewards() {
		use super::super::chain_api::OutputHandler;

		with_listing_chain(true, |handler, old_output| {
			let old = old_output.unwrap();
			let current = handler.get_blocks(7, 7, 1, None).unwrap();
			let reward = &current.blocks[0].outputs[0];
			assert_eq!(reward.commit, old.commitment());
			assert_eq!(reward.block_height, Some(7));
			assert!(matches!(reward.output_type, OutputType::Coinbase));
			assert!(!reward.spent && reward.mmr_index > 0);
			// A feature mismatch at the same height must still be rejected.
			let chain = handler.chain.upgrade().unwrap();
			let result: Result<(), mwc_chain::Error> =
				chain.with_output_read_snapshot(|snapshot| {
					let header = snapshot.get_body_header_by_height_in_batch(7)?;
					let mut block = snapshot.get_block_for_header_in_batch(&header)?;
					block.body.outputs[0] = old;
					assert!(matches!(
						BlockPrintable::from_block_in_batch(&block, snapshot, false, false),
						Err(mwc_chain::Error::TxHashSetErr(_))
					));
					Ok(())
				});
			result.unwrap();
			for include in [None, Some(false), Some(true)] {
				let page = handler.get_blocks(4, 7, 10, include).unwrap();
				assert_eq!(page.blocks.len(), 4);
				assert_eq!(page.last_retrieved_height, 7);
				let historical = page.blocks[1]
					.outputs
					.iter()
					.find(|o| o.commit == old.commitment())
					.unwrap();
				assert!(matches!(historical.output_type, OutputType::Transaction));
				assert!(historical.spent);
				assert_eq!(historical.block_height, Some(5));
				assert_eq!(historical.mmr_index, 0);
				assert!(historical.merkle_proof.is_none());
				assert_eq!(
					historical.proof,
					(include == Some(true)).then(|| old.proof_bytes().unwrap().to_hex())
				);
				assert_eq!(historical.proof_hash, old.proof.hash(0).unwrap().to_hex());
			}

			let outputs = OutputHandler {
				chain: handler.chain.clone(),
			};
			let history = outputs
				.get_outputs_v2(None, Some(1), Some(8), None, Some(true))
				.unwrap();
			let original = history.iter().find(|o| o.block_height == Some(1)).unwrap();
			let replacement = history.iter().find(|o| o.block_height == Some(8)).unwrap();
			assert_eq!(original.commit, replacement.commit);
			assert!(original.spent && original.mmr_index == 0 && original.merkle_proof.is_none());
			assert!(!replacement.spent && replacement.merkle_proof.is_some());
			assert!(history
				.iter()
				.any(|o| { o.commit == old.commitment() && o.block_height == Some(5) && o.spent }));
			let current = outputs
				.get_outputs_v2(
					Some(vec![old.commitment().to_hex()]),
					None,
					None,
					None,
					Some(true),
				)
				.unwrap();
			assert_eq!(current.len(), 1);
			assert_eq!(current[0].block_height, Some(7));
			assert!(!current[0].spent && current[0].merkle_proof.is_some());
		});
	}
}
