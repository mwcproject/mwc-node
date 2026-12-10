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

use mwc_chain::store::{ChainOperationKind, PendingChainOperation};
use mwc_chain::types::{CommitPos, KernelPos, NoopAdapter, Tip};
use mwc_chain::Chain;
use mwc_chain::{BlockStatus, ChainAdapter, Options};
use mwc_core::core::hash::{Hash, Hashed};
use mwc_core::core::{
	block, pmmr, transaction, Block, BlockHeader, Inputs, KernelFeatures, Output, OutputFeatures,
	Transaction,
};
use mwc_core::global::ChainTypes;
use mwc_core::libtx::proof::{self, ProofBuild};
use mwc_core::libtx::{self, Error, ProofBuilder};
use mwc_core::pow::Difficulty;
use mwc_core::{consensus, genesis, global, pow};
use mwc_crates::chrono::Duration;
use mwc_crates::parking_lot::RecursiveRwLock;
use mwc_crates::rand::rngs::SysRng;
use mwc_crates::secp;
use mwc_crates::secp::{ContextFlag, Secp256k1, SecretKey};
use mwc_keychain::{
	BlindSum, ExtKeychain, ExtKeychainPath, Identifier, Keychain, SwitchCommitmentType,
};
use mwc_util::StopState;
use std::collections::HashSet;
use std::convert::TryInto;
#[cfg(unix)]
use std::fs;
#[cfg(unix)]
use std::path::Path;
use std::sync::Arc;

// Use a fixed proof construction height below so recreated outputs keep the same proof.
use super::chain_test_helper::build::{self, Append};
use super::chain_test_helper::{
	clean_output_dir, genesis_block, init_chain, mine_chain, test_chain_dir,
};

/// Adapter to retrieve last status
pub struct StatusAdapter {
	pub last_status: RecursiveRwLock<Option<BlockStatus>>,
}

impl StatusAdapter {
	pub fn new(last_status: RecursiveRwLock<Option<BlockStatus>>) -> Self {
		StatusAdapter { last_status }
	}
}

impl ChainAdapter for StatusAdapter {
	fn block_accepted(
		&self,
		_secp: &mut Secp256k1,
		_b: &Block,
		status: BlockStatus,
		_body_head: Tip,
	) {
		*self.last_status.write() = Some(status);
	}
}

/// Creates a `Chain` instance with `StatusAdapter` attached to it.
fn setup_with_status_adapter(
	secp: &Secp256k1,
	dir_name: &str,
	genesis: Block,
	adapter: Arc<StatusAdapter>,
) -> Chain {
	mwc_util::init_test_logger().unwrap();
	clean_output_dir(dir_name);
	let chain = Chain::init(
		secp,
		0,
		dir_name.to_string(),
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

	chain
}

fn accept_test_pow(_: u32, _: &BlockHeader) -> Result<(), pow::Error> {
	Ok(())
}

// Some recovery fixtures intentionally persist randomly generated proofs while
// processing blocks with SKIP_POW. Keep their configured recovery verifier
// equally explicit and local to those tests.
fn init_chain_accepting_test_pow(secp: &Secp256k1, dir_name: &str, genesis: Block) -> Chain {
	let context_id = genesis.header.pow.proof.context_id;
	Chain::init(
		secp,
		context_id,
		dir_name.to_string(),
		Arc::new(NoopAdapter {}),
		genesis,
		accept_test_pow,
		false,
		HashSet::new(),
		None,
		None,
		false,
	)
	.unwrap()
}

#[test]
fn mine_empty_chain() {
	let chain_dir = ".mwc.empty";
	clean_output_dir(chain_dir);
	let chain = mine_chain(chain_dir, 1);
	assert_eq!(chain.head().unwrap().height, 0);
	clean_output_dir(chain_dir);
}

#[test]
fn mine_short_chain() {
	let chain_dir = ".mwc.short";
	clean_output_dir(chain_dir);
	let chain = mine_chain(chain_dir, 4);
	assert_eq!(chain.head().unwrap().height, 3);
	clean_output_dir(chain_dir);
}

#[test]
fn known_block_check_normalizes_nonempty_v2_inputs_to_v3() {
	global::set_local_chain_type(ChainTypes::AutomatedTesting);
	global::set_local_nrd_enabled(false);
	mwc_util::init_test_logger().unwrap();
	let chain_dir = test_chain_dir("known_block_check_normalizes_nonempty_v2_inputs_to_v3");
	clean_output_dir(&chain_dir);
	let mut secp = Secp256k1::with_caps(ContextFlag::Commit).unwrap();

	{
		let chain = init_chain(
			&secp,
			&chain_dir,
			global::get_genesis_block(&secp, 0).unwrap(),
		);
		let kc =
			ExtKeychain::from_seed(&secp, &SecretKey::new(&secp, &mut SysRng).unwrap().0, false)
				.unwrap();
		let pb = ProofBuilder::new(&secp, &kc).unwrap();
		let mut head = chain.head_header().unwrap();

		// Mine enough blocks for the height-1 coinbase output to mature.
		for key_idx in 1..=3 {
			let block = prepare_block_key_idx(&mut secp, &kc, &head, &chain, 1, key_idx);
			head = block.header.clone();
			chain
				.process_block(&mut secp, block, Options::SKIP_POW, HashSet::new())
				.unwrap();
		}

		let coinbase_key = ExtKeychainPath::new(1, 1, 0, 0, 0)
			.unwrap()
			.to_identifier()
			.unwrap();
		let output_key = ExtKeychainPath::new(3, 0, 0, 30, 0)
			.unwrap()
			.to_identifier()
			.unwrap();
		let spend = build::transaction(
			0,
			&mut secp,
			KernelFeatures::Plain {
				fee: 20_000u32.try_into().unwrap(),
			},
			&[
				build::feature_input(
					consensus::MWC_FIRST_GROUP_REWARD,
					OutputFeatures::Coinbase,
					coinbase_key,
				),
				build::height_tagged_output(
					consensus::MWC_FIRST_GROUP_REWARD - 20_000,
					output_key,
					1,
				),
			],
			&kc,
			&pb,
		)
		.unwrap();
		let block = prepare_block_tx_key_idx(&mut secp, &kc, &head, &chain, 1, 4, &[spend]);
		let block_header = block.header.clone();
		chain
			.process_block(&mut secp, block, Options::SKIP_POW, HashSet::new())
			.unwrap();

		let stored = chain.get_block_for_header(&block_header).unwrap();
		assert!(matches!(
			stored.inputs(),
			Inputs::CommitOnly(ref inputs) if !inputs.is_empty()
		));
		let legacy = chain.convert_block_v2(&secp, stored).unwrap();
		assert!(matches!(
			legacy.inputs(),
			Inputs::FeaturesAndCommit(ref inputs) if !inputs.is_empty()
		));

		let result =
			chain.process_block(&mut secp, legacy.clone(), Options::SKIP_POW, HashSet::new());
		assert!(matches!(
			result,
			Err(mwc_chain::Error::Unfit(ref msg)) if msg == "already known in head"
		));

		// Known-block comparison intentionally ignores legacy input features. The
		// trusted v3 block remains authoritative and this candidate is discarded.
		let mut wrong_feature = legacy;
		match &mut wrong_feature.body.inputs {
			Inputs::FeaturesAndCommit(inputs) => {
				assert_eq!(inputs.len(), 1);
				assert!(inputs[0].is_coinbase());
				inputs[0].features = OutputFeatures::Plain;
			}
			Inputs::CommitOnly(_) => panic!("expected legacy feature-bearing inputs"),
		}
		let result =
			chain.process_block(&mut secp, wrong_feature, Options::SKIP_POW, HashSet::new());
		assert!(matches!(
			result,
			Err(mwc_chain::Error::Unfit(ref msg)) if msg == "already known in head"
		));
	}

	clean_output_dir(&chain_dir);
}

#[test]
fn block_height_range_to_pmmr_indices_rejects_reversed_range() {
	let chain_dir = ".mwc.pmmr_height_range";
	clean_output_dir(chain_dir);
	let chain = mine_chain(chain_dir, 4);

	let res = chain.block_height_range_to_pmmr_indices(3, Some(1));
	assert!(matches!(
		res,
		Err(mwc_chain::Error::Other(msg))
			if msg.contains("start_block_height=3") && msg.contains("end_block_height=1")
	));

	clean_output_dir(chain_dir);
}

#[test]
fn unspent_outputs_by_pmmr_index_clamps_reported_highest_index() {
	let chain_dir = test_chain_dir("unspent_outputs_by_pmmr_index_clamps_reported_highest_index");
	clean_output_dir(&chain_dir);
	let chain = mine_chain(&chain_dir, 4);
	let output_mmr_size = chain.head_header().unwrap().output_mmr_size;

	let capped = chain
		.unspent_outputs_by_pmmr_index(1, 10_000, Some(output_mmr_size + 100))
		.unwrap();
	let unbounded = chain
		.unspent_outputs_by_pmmr_index(1, 10_000, None)
		.unwrap();

	assert_eq!(capped.0, unbounded.0);
	assert_eq!(capped.1, output_mmr_size);
	assert_eq!(capped.2.len(), unbounded.2.len());

	mwc_chain::pipe::release_context_data(chain.get_context_id());
	clean_output_dir(&chain_dir);
}

#[test]
fn merkle_proof_uses_current_output_pmmr_state() {
	let chain_dir = test_chain_dir("merkle_proof_uses_current_output_pmmr_state");
	clean_output_dir(&chain_dir);
	let chain = mine_chain(&chain_dir, 4);

	let origin_header = chain.get_header_by_height(1).unwrap();
	let origin_block = chain.get_block_for_header(&origin_header).unwrap();
	let output = origin_block.outputs()[0];
	assert!(output.is_coinbase());

	let current_header = chain.head_header().unwrap();
	assert!(current_header.height > origin_header.height);
	let proof = chain.get_merkle_proof(&output).unwrap();
	let pos0 = chain.get_output_pos(&output.commitment()).unwrap();
	assert_eq!(proof.mmr_size, current_header.output_mmr_size);
	proof
		.verify(
			chain.get_context_id(),
			current_header.output_root,
			&output.identifier(),
			pos0,
		)
		.unwrap();

	// The API intentionally does not promise an origin-header proof. Once the
	// PMMR has grown, this current-state proof must not be verified against the
	// root from the block that created the output.
	assert!(proof
		.verify(
			chain.get_context_id(),
			origin_header.output_root,
			&output.identifier(),
			pos0,
		)
		.is_err());

	mwc_chain::pipe::release_context_data(chain.get_context_id());
	drop(chain);
	clean_output_dir(&chain_dir);
}

#[test]
fn locate_headers_returns_header_pmmr_lookup_error() {
	let chain_dir = ".mwc.locate_headers_pmmr_lookup_error";
	clean_output_dir(chain_dir);
	let chain = mine_chain(chain_dir, 4);
	let genesis_hash = chain.genesis().hash(0).unwrap();

	{
		let header_pmmr = chain.get_header_pmmr_for_test();
		header_pmmr.write().size = 1;
	}

	let res = chain.locate_headers(&[genesis_hash], 32);

	assert!(matches!(res, Err(mwc_chain::Error::InvalidHeaderHeight(_))));

	clean_output_dir(chain_dir);
}

#[test]
fn locate_headers_stops_at_body_head() {
	let mut secp = Secp256k1::with_caps(ContextFlag::Commit).unwrap();
	let chain_dir = test_chain_dir("locate_headers_stops_at_body_head");
	clean_output_dir(&chain_dir);
	global::set_local_chain_type(ChainTypes::AutomatedTesting);
	global::set_local_nrd_enabled(false);
	let kc = ExtKeychain::from_seed(&secp, &SecretKey::new(&secp, &mut SysRng).unwrap().0, false)
		.unwrap();
	let genesis = global::get_genesis_block(&secp, 0).unwrap();
	let chain = init_chain(&secp, &chain_dir, genesis);
	let context_id = chain.get_context_id();
	let genesis_hash = chain.genesis().hash(context_id).unwrap();

	// Apply two bodies, then validate only the next header. Serving GetHeaders
	// must stop at the body head even though the header chain is further ahead.
	let a = prepare_block(&mut secp, &kc, &chain.head_header().unwrap(), &chain, 1);
	process_block(&mut secp, &chain, &a);
	let b = prepare_block(&mut secp, &kc, &a.header, &chain, 2);
	process_block(&mut secp, &chain, &b);
	let c = prepare_block(&mut secp, &kc, &b.header, &chain, 3);
	process_header(&chain, &c.header);
	assert_eq!(chain.head().unwrap().height, 2);
	assert_eq!(chain.header_head().unwrap().height, 3);
	assert_eq!(
		chain.locate_headers(&[genesis_hash], 512).unwrap(),
		vec![a.header.clone(), b.header.clone()]
	);

	// Keep the requested limit and ascending order, and return nothing after
	// the body head. A locator above that head must not select header-only data.
	assert_eq!(
		chain.locate_headers(&[genesis_hash], 1).unwrap(),
		vec![a.header]
	);
	assert!(chain.locate_headers(&[genesis_hash], 0).unwrap().is_empty());
	assert!(chain
		.locate_headers(
			&[c.hash(context_id).unwrap(), b.hash(context_id).unwrap()],
			512,
		)
		.unwrap()
		.is_empty());

	mwc_chain::pipe::release_context_data(context_id);
	drop(chain);
	clean_output_dir(&chain_dir);
}

#[test]
fn locate_headers_uses_body_branch_when_header_head_forks() {
	let mut secp = Secp256k1::with_caps(ContextFlag::Commit).unwrap();
	let chain_dir = test_chain_dir("locate_headers_uses_body_branch_when_header_head_forks");
	clean_output_dir(&chain_dir);
	global::set_local_chain_type(ChainTypes::AutomatedTesting);
	global::set_local_nrd_enabled(false);
	let kc = ExtKeychain::from_seed(&secp, &SecretKey::new(&secp, &mut SysRng).unwrap().0, false)
		.unwrap();
	let genesis = global::get_genesis_block(&secp, 0).unwrap();
	let chain = init_chain(&secp, &chain_dir, genesis);
	let context_id = chain.get_context_id();
	let genesis_hash = chain.genesis().hash(context_id).unwrap();
	let a = prepare_block(&mut secp, &kc, &chain.head_header().unwrap(), &chain, 1);
	process_block(&mut secp, &chain, &a);
	let b = prepare_block(&mut secp, &kc, &a.header, &chain, 2);
	process_block(&mut secp, &chain, &b);

	// A competing header with more work switches the header PMMR to another
	// branch, while the applied body chain remains genesis -> A -> B.
	let fork = prepare_block(&mut secp, &kc, &a.header, &chain, 3).header;
	process_header(&chain, &fork);
	let a_hash = a.hash(context_id).unwrap();
	let b_hash = b.hash(context_id).unwrap();
	let fork_hash = fork.hash(context_id).unwrap();
	assert_eq!(chain.head().unwrap().last_block_h, b_hash);
	assert_eq!(chain.header_head().unwrap().last_block_h, fork_hash);
	assert_eq!(
		chain.locate_headers(&[genesis_hash], 512).unwrap(),
		vec![a.header, b.header.clone()]
	);

	// Ignore the competing locator and start after the common body ancestor.
	// A locator containing only the competing header has no body-chain match.
	assert_eq!(
		chain.locate_headers(&[fork_hash, a_hash], 512).unwrap(),
		vec![b.header]
	);
	assert!(chain.locate_headers(&[fork_hash], 512).unwrap().is_empty());
	assert!(chain
		.locate_headers(&[b_hash, genesis_hash], 512)
		.unwrap()
		.is_empty());

	mwc_chain::pipe::release_context_data(context_id);
	drop(chain);
	clean_output_dir(&chain_dir);
}

#[test]
fn fork_point_returns_header_pmmr_lookup_error() {
	let chain_dir = test_chain_dir("fork_point_pmmr_lookup_error");
	clean_output_dir(&chain_dir);
	let chain = mine_chain(&chain_dir, 4);
	let head = chain.head().unwrap();

	{
		let header_pmmr = chain.get_header_pmmr_for_test();
		header_pmmr.write().size = 1;
	}

	let res = chain.fork_point();

	assert!(matches!(
		res,
		Err(mwc_chain::Error::InvalidHeaderHeight(height)) if height == head.height
	));

	mwc_chain::pipe::release_context_data(chain.get_context_id());
	drop(chain);
	clean_output_dir(&chain_dir);
}

#[test]
fn locator_hashes_rejects_height_above_sync_head() {
	let chain_dir = test_chain_dir("locator_hashes_rejects_height_above_sync_head");
	clean_output_dir(&chain_dir);
	let chain = mine_chain(&chain_dir, 4);
	let sync_head = chain.head().unwrap();
	let invalid_height = sync_head.height + 1;

	let res = chain.get_locator_hashes(sync_head, &[invalid_height]);

	assert!(matches!(
		res,
		Err(mwc_chain::Error::InvalidHeaderHeight(height)) if height == invalid_height
	));

	mwc_chain::pipe::release_context_data(chain.get_context_id());
	clean_output_dir(&chain_dir);
}

#[test]
fn locator_hashes_errors_if_rewound_extension_missing_requested_height() {
	let chain_dir =
		test_chain_dir("locator_hashes_errors_if_rewound_extension_missing_requested_height");
	clean_output_dir(&chain_dir);
	let chain = mine_chain(&chain_dir, 4);
	let head = chain.head().unwrap();
	let genesis = chain.genesis();
	let genesis_hash = genesis.hash(chain.get_context_id()).unwrap();
	let inconsistent_sync_head = Tip {
		height: head.height,
		last_block_h: genesis_hash,
		prev_block_h: genesis.prev_hash,
		total_difficulty: head.total_difficulty,
	};

	let res = chain.get_locator_hashes(inconsistent_sync_head, &[head.height]);

	assert!(matches!(
		res,
		Err(mwc_chain::Error::Other(msg))
			if msg.contains("missing header PMMR entry for locator height")
	));

	mwc_chain::pipe::release_context_data(chain.get_context_id());
	clean_output_dir(&chain_dir);
}

#[test]
fn block_height_range_to_pmmr_indices_caps_header_only_end_height() {
	let mut secp = Secp256k1::with_caps(ContextFlag::Commit).unwrap();
	let chain_dir = ".mwc.pmmr_height_range_header_only";
	clean_output_dir(chain_dir);
	global::set_local_chain_type(ChainTypes::AutomatedTesting);
	global::set_local_nrd_enabled(false);
	let kc = ExtKeychain::from_seed(&secp, &SecretKey::new(&secp, &mut SysRng).unwrap().0, false)
		.unwrap();
	let genesis = global::get_genesis_block(&secp, 0).unwrap();
	let chain = init_chain(&secp, chain_dir, genesis);

	let block_a = prepare_block(&mut secp, &kc, &chain.head_header().unwrap(), &chain, 1);
	process_block(&mut secp, &chain, &block_a);
	let block_b = prepare_block(&mut secp, &kc, &block_a.header, &chain, 2);
	process_header(&chain, &block_b.header);

	let body_head_header = chain.head_header().unwrap();
	assert_eq!(body_head_header.height, block_a.header.height);
	assert_eq!(chain.header_head().unwrap().height, block_b.header.height);
	assert_ne!(
		body_head_header.output_mmr_size,
		block_b.header.output_mmr_size
	);

	let capped = chain
		.block_height_range_to_pmmr_indices(0, Some(block_b.header.height))
		.unwrap();
	let unbounded = chain.block_height_range_to_pmmr_indices(0, None).unwrap();

	assert_eq!(capped, unbounded);
	assert_eq!(capped.1, body_head_header.output_mmr_size);

	mwc_chain::pipe::release_context_data(chain.get_context_id());
	clean_output_dir(chain_dir);
}

#[test]
fn block_height_range_to_pmmr_indices_uses_body_chain_on_header_fork() {
	let mut secp = Secp256k1::with_caps(ContextFlag::Commit).unwrap();
	let chain_dir = ".mwc.pmmr_height_range_header_fork";
	clean_output_dir(chain_dir);
	global::set_local_chain_type(ChainTypes::AutomatedTesting);
	global::set_local_nrd_enabled(false);
	let kc = ExtKeychain::from_seed(&secp, &SecretKey::new(&secp, &mut SysRng).unwrap().0, false)
		.unwrap();
	let genesis = global::get_genesis_block(&secp, 0).unwrap();
	let chain = init_chain(&secp, chain_dir, genesis);

	let block_a = prepare_block(&mut secp, &kc, &chain.head_header().unwrap(), &chain, 1);
	process_block(&mut secp, &chain, &block_a);

	let body_block = prepare_block(&mut secp, &kc, &block_a.header, &chain, 2);
	process_block(&mut secp, &chain, &body_block);

	let mut header_fork = prepare_block(&mut secp, &kc, &block_a.header, &chain, 3).header;
	header_fork.output_mmr_size =
		pmmr::insertion_to_pmmr_index(block_a.header.output_mmr_count().unwrap() + 2).unwrap();
	process_header(&chain, &header_fork);

	assert_eq!(
		chain.head().unwrap(),
		Tip::try_from_header(&body_block.header).unwrap()
	);
	assert_eq!(
		chain.header_head().unwrap(),
		Tip::try_from_header(&header_fork).unwrap()
	);
	assert_ne!(
		body_block.header.output_mmr_size,
		header_fork.output_mmr_size
	);

	let indices = chain
		.block_height_range_to_pmmr_indices(0, Some(body_block.header.height))
		.unwrap();

	assert_eq!(indices.1, body_block.header.output_mmr_size);

	mwc_chain::pipe::release_context_data(chain.get_context_id());
	clean_output_dir(chain_dir);
}

#[test]
fn block_height_range_to_pmmr_indices_rejects_body_chain_predecessor_skip() {
	let chain_dir = ".mwc.pmmr_height_range_body_prev_skip";
	clean_output_dir(chain_dir);
	let chain = mine_chain(chain_dir, 5);
	let context_id = chain.get_context_id();
	let store = chain.get_store_for_tests();
	let skipped_to_header = chain.get_header_by_height(1).unwrap();
	let mut corrupt_head = chain.head_header().unwrap();
	corrupt_head.prev_hash = skipped_to_header.hash(context_id).unwrap();
	corrupt_head.pow.proof.nonces[0] += 1;
	let corrupt_tip = Tip::try_from_header(&corrupt_head).unwrap();

	{
		let batch = store.batch_write().unwrap();
		batch.save_block_header(&corrupt_head).unwrap();
		batch.save_body_head(&corrupt_tip).unwrap();
		batch.commit().unwrap();
	}

	let res = chain.block_height_range_to_pmmr_indices(3, Some(corrupt_head.height));
	assert!(matches!(
		res,
		Err(mwc_chain::Error::InvalidPersistedChainState(msg))
			if msg.contains("body_chain_header_at_height_maybe_fast ancestry")
				&& msg.contains("at height 3, found height 1")
	));

	clean_output_dir(chain_dir);
}

#[test]
fn block_height_range_to_pmmr_indices_rejects_non_decreasing_body_predecessor() {
	let chain_dir = ".mwc.pmmr_height_range_body_prev_non_decreasing";
	clean_output_dir(chain_dir);
	let chain = mine_chain(chain_dir, 5);
	let context_id = chain.get_context_id();
	let store = chain.get_store_for_tests();
	let original_head = chain.head_header().unwrap();
	let mut corrupt_head = original_head.clone();
	corrupt_head.prev_hash = original_head.hash(context_id).unwrap();
	corrupt_head.pow.proof.nonces[0] += 1;
	let corrupt_tip = Tip::try_from_header(&corrupt_head).unwrap();

	{
		let batch = store.batch_write().unwrap();
		batch.save_block_header(&corrupt_head).unwrap();
		batch.save_body_head(&corrupt_tip).unwrap();
		batch.commit().unwrap();
	}

	let res = chain.block_height_range_to_pmmr_indices(3, Some(corrupt_head.height));
	assert!(matches!(
		res,
		Err(mwc_chain::Error::InvalidPersistedChainState(msg))
			if msg.contains("body_chain_header_at_height_maybe_fast ancestry")
				&& msg.contains("at height 3, found height 4")
	));

	clean_output_dir(chain_dir);
}

#[test]
fn init_output_pos_index_rebuilds_missing_genesis_output_at_height_zero() {
	let chain_dir = ".mwc.output_pos_genesis";
	clean_output_dir(chain_dir);
	global::set_local_chain_type(ChainTypes::Floonet);
	global::set_local_nrd_enabled(false);
	let secp = Secp256k1::with_caps(ContextFlag::Commit).unwrap();
	let genesis = genesis::genesis_floo(&secp, 0);
	let commit = genesis.outputs()[0].commitment();
	let chain = init_chain(&secp, chain_dir, genesis);
	let store = chain.get_store_for_tests();
	assert!(store
		.batch_read()
		.unwrap()
		.is_output_pos_index_complete()
		.unwrap());

	{
		let batch = store.batch_write().unwrap();
		batch.delete_output_pos_height(&commit).unwrap();
		batch.set_output_pos_index_complete(false).unwrap();
		batch.commit().unwrap();
	}

	{
		let txhashset = chain.get_txhashset_for_test();
		let txhashset = txhashset.read();
		let batch = store.batch_write().unwrap();
		txhashset.init_output_pos_index(&batch, None, None).unwrap();
		batch.commit().unwrap();
	}

	let header = chain.get_header_for_output(commit).unwrap();
	assert_eq!(header.height, 0);
	assert!(store
		.batch_read()
		.unwrap()
		.is_output_pos_index_complete()
		.unwrap());
	clean_output_dir(chain_dir);
}

#[test]
fn pibd_resets_compacted_body_and_selects_headers_by_mode() {
	for mode in [
		None,
		Some(crate::PibdResetMode::Body),
		Some(crate::PibdResetMode::Both),
	] {
		check_compacted_pibd_reset(mode);
	}
}

fn check_compacted_pibd_reset(mode: Option<crate::PibdResetMode>) {
	let chain_dir = test_chain_dir("pibd_restart_genesis_after_compaction");
	clean_output_dir(&chain_dir);
	global::set_local_chain_type(ChainTypes::AutomatedTesting);
	global::set_local_nrd_enabled(false);
	mwc_util::init_test_logger().unwrap();
	let mut secp = Secp256k1::with_caps(ContextFlag::Commit).unwrap();
	let keychain =
		ExtKeychain::from_seed(&secp, &SecretKey::new(&secp, &mut SysRng).unwrap().0, false)
			.unwrap();
	let proof_builder = ProofBuilder::new(&secp, &keychain).unwrap();
	let genesis = genesis_block(&mut secp, &keychain);
	let genesis_commit = genesis.outputs()[0].commitment();

	{
		let chain = init_chain_accepting_test_pow(&secp, &chain_dir, genesis.clone());
		let mut head = chain.head_header().unwrap();

		let b = prepare_block_key_idx(&mut secp, &keychain, &head, &chain, 2, 2);
		assert!(b.outputs()[0].is_coinbase());
		head = b.header.clone();
		chain
			.process_block(
				&mut secp,
				b,
				Options::SKIP_POW,
				std::collections::HashSet::new(),
			)
			.unwrap();

		for n in 3..6 {
			let b = prepare_block(&mut secp, &keychain, &head, &chain, n);
			head = b.header.clone();
			chain
				.process_block(
					&mut secp,
					b,
					Options::SKIP_POW,
					std::collections::HashSet::new(),
				)
				.unwrap();
		}

		let key_id_coinbase = ExtKeychainPath::new(1, 2, 0, 0, 0)
			.unwrap()
			.to_identifier()
			.unwrap();
		let key_id30 = ExtKeychainPath::new(3, 0, 0, 30, 0)
			.unwrap()
			.to_identifier()
			.unwrap();

		let tx1 = build::transaction(
			0,
			&mut secp,
			KernelFeatures::Plain {
				fee: 20000u32.try_into().unwrap(),
			},
			&[
				build::feature_input(
					consensus::MWC_FIRST_GROUP_REWARD,
					OutputFeatures::Coinbase,
					key_id_coinbase,
				),
				build::height_tagged_output(consensus::MWC_FIRST_GROUP_REWARD - 20000, key_id30, 1),
			],
			&keychain,
			&proof_builder,
		)
		.unwrap();

		let b = prepare_block_tx(&mut secp, &keychain, &head, &chain, 6, &[tx1]);
		head = b.header.clone();
		chain
			.process_block(
				&mut secp,
				b,
				Options::SKIP_POW,
				std::collections::HashSet::new(),
			)
			.unwrap();

		// The spend is at height 5; retain one block beyond the compaction point.
		for n in 7..9 {
			let b = prepare_block(&mut secp, &keychain, &head, &chain, n);
			head = b.header.clone();
			chain
				.process_block(
					&mut secp,
					b,
					Options::SKIP_POW,
					std::collections::HashSet::new(),
				)
				.unwrap();
		}

		let store = chain.get_store_for_tests();
		let horizon_header = chain.get_header_by_height(6).unwrap();
		{
			let txhashset = chain.get_txhashset_for_test();
			let mut txhashset = txhashset.write();
			let batch = store.batch_write().unwrap();
			txhashset.compact(&horizon_header, &batch).unwrap();
			batch.commit().unwrap();
		}

		let retained_header_head = chain.header_head().unwrap();
		let genesis_head = Tip::try_from_header(&genesis.header).unwrap();
		assert!(chain.tail().unwrap().height > 0);
		if let Some(mode) = mode {
			chain.reset_pibd_chain(mode).unwrap();
			assert!(!chain
				.block_exists(&retained_header_head.last_block_h)
				.unwrap());
		} else {
			let store = chain.get_store_for_tests();
			let batch = store.batch_write().unwrap();
			batch.save_body_head(&genesis_head).unwrap();
			batch.save_body_tail(&genesis_head).unwrap();
			batch.commit().unwrap();
		}
		drop(chain);

		// None models an interrupted import: restart must discard its body while
		// keeping headers. Explicit resets must retain their chosen header policy
		// across restart, including after physical compaction of spent outputs.
		let chain = init_chain_accepting_test_pow(&secp, &chain_dir, genesis.clone());
		assert_eq!(chain.head().unwrap(), genesis_head);
		let expected_headers = if mode == Some(crate::PibdResetMode::Both) {
			assert!(chain
				.get_block_header(&retained_header_head.last_block_h)
				.unwrap_err()
				.is_not_found());
			genesis_head
		} else {
			retained_header_head
		};
		assert_eq!(chain.header_head().unwrap(), expected_headers);
		assert_eq!(chain.tail().unwrap(), genesis_head);
		assert!(chain
			.get_store_for_tests()
			.pending_chain_operation()
			.unwrap()
			.is_none());

		let txhashset = chain.get_txhashset_for_test();
		let txhashset = txhashset.read();
		let (_, pos) = txhashset
			.get_unspent(genesis_commit)
			.unwrap()
			.expect("genesis output must remain visible after PIBD reset");
		assert_eq!(pos.pos, 1);
		assert_eq!(pos.height, 0);
	}

	clean_output_dir(&chain_dir);
}

#[test]
fn get_unspent_rebuilds_index_with_stale_height() {
	let chain_dir = ".mwc.get_unspent_stale_height";
	clean_output_dir(chain_dir);
	let chain = mine_chain(chain_dir, 4);
	let store = chain.get_store_for_tests();
	let block_header = chain.get_header_by_height(1).unwrap();
	let block = chain.get_block_for_header(&block_header).unwrap();
	let commit = block.outputs()[0].commitment();
	let original_pos = store.get_output_pos_height(&commit).unwrap().unwrap();
	assert_eq!(original_pos.height, 1);

	{
		let batch = store.batch_write().unwrap();
		batch
			.save_output_pos_height(
				&commit,
				CommitPos {
					pos: original_pos.pos,
					height: 2,
				},
			)
			.unwrap();
		batch.commit().unwrap();
	}

	let (_, pos) = chain.get_unspent(commit).unwrap().unwrap();
	assert_eq!(pos, original_pos);
	assert_eq!(
		store.get_output_pos_height(&commit).unwrap(),
		Some(original_pos)
	);
	clean_output_dir(chain_dir);
}

#[test]
fn get_unspent_rebuild_repairs_all_stale_heights() {
	let chain_dir = ".mwc.get_unspent_all_stale_heights";
	clean_output_dir(chain_dir);
	let chain = mine_chain(chain_dir, 4);
	let store = chain.get_store_for_tests();

	let block_a_header = chain.get_header_by_height(1).unwrap();
	let block_a = chain.get_block_for_header(&block_a_header).unwrap();
	let commit_a = block_a.outputs()[0].commitment();
	let original_a = store.get_output_pos_height(&commit_a).unwrap().unwrap();
	assert_eq!(original_a.height, 1);

	let block_b_header = chain.get_header_by_height(2).unwrap();
	let block_b = chain.get_block_for_header(&block_b_header).unwrap();
	let commit_b = block_b.outputs()[0].commitment();
	let original_b = store.get_output_pos_height(&commit_b).unwrap().unwrap();
	assert_eq!(original_b.height, 2);

	{
		let batch = store.batch_write().unwrap();
		batch
			.save_output_pos_height(
				&commit_a,
				CommitPos {
					pos: original_a.pos,
					height: original_a.height + 1,
				},
			)
			.unwrap();
		batch
			.save_output_pos_height(
				&commit_b,
				CommitPos {
					pos: original_b.pos,
					height: original_b.height + 1,
				},
			)
			.unwrap();
		batch.commit().unwrap();
	}

	let (_, pos_a) = chain.get_unspent(commit_a).unwrap().unwrap();
	assert_eq!(pos_a, original_a);
	assert_eq!(
		store.get_output_pos_height(&commit_a).unwrap(),
		Some(original_a)
	);
	assert_eq!(
		store.get_output_pos_height(&commit_b).unwrap(),
		Some(original_b)
	);

	clean_output_dir(chain_dir);
}

#[test]
fn get_unspent_does_not_rebuild_index_with_missing_entry() {
	let chain_dir = ".mwc.get_unspent_missing_index";
	clean_output_dir(chain_dir);
	let chain = mine_chain(chain_dir, 4);
	let store = chain.get_store_for_tests();
	let block_header = chain.get_header_by_height(1).unwrap();
	let block = chain.get_block_for_header(&block_header).unwrap();
	let commit = block.outputs()[0].commitment();
	let original_pos = store.get_output_pos_height(&commit).unwrap().unwrap();
	assert_eq!(original_pos.height, 1);

	{
		let batch = store.batch_write().unwrap();
		batch.delete_output_pos_height(&commit).unwrap();
		batch.commit().unwrap();
	}

	assert_eq!(store.get_output_pos_height(&commit).unwrap(), None);
	assert!(chain.get_unspent(commit).unwrap().is_none());
	assert_eq!(store.get_output_pos_height(&commit).unwrap(), None);
	clean_output_dir(chain_dir);
}

#[test]
fn get_header_for_output_rebuilds_index_with_stale_height() {
	let chain_dir = ".mwc.output_pos_stale_height";
	clean_output_dir(chain_dir);
	let chain = mine_chain(chain_dir, 4);
	let store = chain.get_store_for_tests();
	let block_header = chain.get_header_by_height(1).unwrap();
	let block = chain.get_block_for_header(&block_header).unwrap();
	let commit = block.outputs()[0].commitment();
	let original_pos = store.get_output_pos_height(&commit).unwrap().unwrap();
	assert_eq!(original_pos.height, 1);

	{
		let batch = store.batch_write().unwrap();
		batch
			.save_output_pos_height(
				&commit,
				CommitPos {
					pos: original_pos.pos,
					height: 2,
				},
			)
			.unwrap();
		batch.commit().unwrap();
	}

	let header = chain.get_header_for_output(commit).unwrap();
	assert_eq!(header.height, 1);
	assert_eq!(
		store.get_output_pos_height(&commit).unwrap(),
		Some(original_pos)
	);
	clean_output_dir(chain_dir);
}

#[test]
fn get_header_for_output_uses_body_chain_when_header_pmmr_is_on_fork() {
	let mut secp = Secp256k1::with_caps(ContextFlag::Commit).unwrap();
	let chain_dir = test_chain_dir("output_pos_body_chain_header_fork");
	clean_output_dir(&chain_dir);
	global::set_local_chain_type(ChainTypes::AutomatedTesting);
	global::set_local_nrd_enabled(false);
	let kc = ExtKeychain::from_seed(&secp, &SecretKey::new(&secp, &mut SysRng).unwrap().0, false)
		.unwrap();
	let genesis = global::get_genesis_block(&secp, 0).unwrap();
	let chain = init_chain(&secp, &chain_dir, genesis);
	let context_id = chain.get_context_id();

	let block_a = prepare_block(&mut secp, &kc, &chain.head_header().unwrap(), &chain, 1);
	process_block(&mut secp, &chain, &block_a);

	let body_block = prepare_block(&mut secp, &kc, &block_a.header, &chain, 2);
	process_block(&mut secp, &chain, &body_block);

	let commit = body_block.outputs()[0].commitment();
	let original_pos = chain
		.get_store_for_tests()
		.get_output_pos_height(&commit)
		.unwrap()
		.unwrap();
	assert_eq!(original_pos.height, body_block.header.height);

	let mut header_fork = prepare_block(&mut secp, &kc, &block_a.header, &chain, 3).header;
	header_fork.output_mmr_size = body_block.header.output_mmr_size;
	process_header(&chain, &header_fork);

	assert_eq!(
		chain.head().unwrap(),
		Tip::try_from_header(&body_block.header).unwrap()
	);
	assert_eq!(
		chain.header_head().unwrap(),
		Tip::try_from_header(&header_fork).unwrap()
	);
	assert_ne!(
		body_block.header.hash(context_id).unwrap(),
		header_fork.hash(context_id).unwrap()
	);

	let header = chain.get_header_for_output(commit).unwrap();
	assert_eq!(
		header.hash(context_id).unwrap(),
		body_block.header.hash(context_id).unwrap()
	);
	assert_ne!(
		header.hash(context_id).unwrap(),
		header_fork.hash(context_id).unwrap()
	);
	let (_, pos) = chain.get_unspent(commit).unwrap().unwrap();
	assert_eq!(pos, original_pos);

	mwc_chain::pipe::release_context_data(chain.get_context_id());
	clean_output_dir(&chain_dir);
}

#[test]
fn get_kernel_height_rejects_stale_kernel_pos_height() {
	let mut secp = Secp256k1::with_caps(ContextFlag::Commit).unwrap();
	let chain_dir = test_chain_dir("kernel_pos_stale_height");
	clean_output_dir(&chain_dir);
	global::set_local_chain_type(ChainTypes::AutomatedTesting);
	global::set_local_nrd_enabled(false);
	let kc = ExtKeychain::from_seed(&secp, &SecretKey::new(&secp, &mut SysRng).unwrap().0, false)
		.unwrap();
	let genesis = global::get_genesis_block(&secp, 0).unwrap();
	let chain = init_chain(&secp, &chain_dir, genesis);

	let block_a = prepare_block(&mut secp, &kc, &chain.head_header().unwrap(), &chain, 1);
	process_block(&mut secp, &chain, &block_a);

	let body_block = prepare_block(&mut secp, &kc, &block_a.header, &chain, 2);
	process_block(&mut secp, &chain, &body_block);

	let excess = body_block.kernels()[0].excess;
	let (_, height, kernel_mmr_index) = chain
		.get_kernel_height(&excess, None, None)
		.unwrap()
		.unwrap();
	assert_eq!(height, body_block.header.height);

	let stale_height = height - 1;
	let store = chain.get_store_for_tests();
	{
		let batch = store.batch_write().unwrap();
		batch
			.save_kernel_pos(
				&excess,
				KernelPos {
					pos: kernel_mmr_index,
					height: stale_height,
				},
			)
			.unwrap();
		batch.commit().unwrap();
	}

	let err = chain
		.get_kernel_height(&excess, None, Some(stale_height))
		.unwrap_err();
	match err {
		mwc_chain::Error::TxHashSetErr(msg) => {
			assert!(msg.contains("kernel_pos index height mismatch"), "{}", msg);
		}
		other => panic!("expected kernel_pos height mismatch error, got {:?}", other),
	}

	mwc_chain::pipe::release_context_data(chain.get_context_id());
	clean_output_dir(&chain_dir);
}

#[test]
fn get_header_for_kernel_index_uses_body_chain_when_header_pmmr_is_on_fork() {
	let mut secp = Secp256k1::with_caps(ContextFlag::Commit).unwrap();
	let chain_dir = test_chain_dir("kernel_index_body_chain_header_fork");
	clean_output_dir(&chain_dir);
	global::set_local_chain_type(ChainTypes::AutomatedTesting);
	global::set_local_nrd_enabled(false);
	let kc = ExtKeychain::from_seed(&secp, &SecretKey::new(&secp, &mut SysRng).unwrap().0, false)
		.unwrap();
	let genesis = global::get_genesis_block(&secp, 0).unwrap();
	let chain = init_chain(&secp, &chain_dir, genesis);
	let context_id = chain.get_context_id();

	let block_a = prepare_block(&mut secp, &kc, &chain.head_header().unwrap(), &chain, 1);
	process_block(&mut secp, &chain, &block_a);

	let body_block = prepare_block(&mut secp, &kc, &block_a.header, &chain, 2);
	process_block(&mut secp, &chain, &body_block);

	let (_, _, kernel_mmr_index) = chain
		.get_kernel_height(&body_block.kernels()[0].excess, None, None)
		.unwrap()
		.unwrap();

	let mut header_fork = prepare_block(&mut secp, &kc, &block_a.header, &chain, 3).header;
	header_fork.kernel_mmr_size = body_block.header.kernel_mmr_size;
	process_header(&chain, &header_fork);

	assert_eq!(
		chain.head().unwrap(),
		Tip::try_from_header(&body_block.header).unwrap()
	);
	assert_eq!(
		chain.header_head().unwrap(),
		Tip::try_from_header(&header_fork).unwrap()
	);
	assert_ne!(
		body_block.header.hash(context_id).unwrap(),
		header_fork.hash(context_id).unwrap()
	);

	let header = chain
		.get_header_for_kernel_index(kernel_mmr_index, None, None)
		.unwrap();
	assert_eq!(
		header.hash(context_id).unwrap(),
		body_block.header.hash(context_id).unwrap()
	);
	assert_ne!(
		header.hash(context_id).unwrap(),
		header_fork.hash(context_id).unwrap()
	);

	mwc_chain::pipe::release_context_data(chain.get_context_id());
	clean_output_dir(&chain_dir);
}

#[test]
fn fork_point_descends_when_header_head_is_below_body_head() {
	let mut secp = Secp256k1::with_caps(ContextFlag::Commit).unwrap();
	let chain_dir = test_chain_dir("fork_point_shorter_header_head");
	clean_output_dir(&chain_dir);
	global::set_local_chain_type(ChainTypes::AutomatedTesting);
	global::set_local_nrd_enabled(false);
	let kc = ExtKeychain::from_seed(&secp, &SecretKey::new(&secp, &mut SysRng).unwrap().0, false)
		.unwrap();
	let genesis = global::get_genesis_block(&secp, 0).unwrap();
	let chain = init_chain(&secp, &chain_dir, genesis);
	let context_id = chain.get_context_id();

	let block_a = prepare_block(&mut secp, &kc, &chain.head_header().unwrap(), &chain, 1);
	process_block(&mut secp, &chain, &block_a);
	let body_block = prepare_block(&mut secp, &kc, &block_a.header, &chain, 2);
	process_block(&mut secp, &chain, &body_block);

	let mut header_fork = prepare_block(&mut secp, &kc, &chain.genesis(), &chain, 10).header;
	header_fork.output_mmr_size = body_block.header.output_mmr_size;
	process_header(&chain, &header_fork);

	assert_eq!(
		chain.head().unwrap(),
		Tip::try_from_header(&body_block.header).unwrap()
	);
	assert_eq!(
		chain.header_head().unwrap(),
		Tip::try_from_header(&header_fork).unwrap()
	);
	assert!(header_fork.height < body_block.header.height);

	let fork_point = chain.fork_point().unwrap();
	assert_eq!(
		fork_point.hash(context_id).unwrap(),
		chain.genesis().hash(context_id).unwrap()
	);

	mwc_chain::pipe::release_context_data(chain.get_context_id());
	clean_output_dir(&chain_dir);
}

#[test]
fn init_output_pos_index_maps_missing_outputs_from_body_chain() {
	let mut secp = Secp256k1::with_caps(ContextFlag::Commit).unwrap();
	let chain_dir = test_chain_dir("output_pos_repair_body_chain");
	clean_output_dir(&chain_dir);
	global::set_local_chain_type(ChainTypes::AutomatedTesting);
	global::set_local_nrd_enabled(false);
	let kc = ExtKeychain::from_seed(&secp, &SecretKey::new(&secp, &mut SysRng).unwrap().0, false)
		.unwrap();
	let genesis = global::get_genesis_block(&secp, 0).unwrap();
	let chain = init_chain(&secp, &chain_dir, genesis);

	let block_a = prepare_block(&mut secp, &kc, &chain.head_header().unwrap(), &chain, 1);
	process_block(&mut secp, &chain, &block_a);
	let body_block = prepare_block(&mut secp, &kc, &block_a.header, &chain, 2);
	process_block(&mut secp, &chain, &body_block);

	let commit = body_block.outputs()[0].commitment();
	let store = chain.get_store_for_tests();
	let original_pos = store.get_output_pos_height(&commit).unwrap().unwrap();
	assert_eq!(original_pos.height, body_block.header.height);

	let mut header_fork = prepare_block(&mut secp, &kc, &chain.genesis(), &chain, 10).header;
	header_fork.output_mmr_size = body_block.header.output_mmr_size;
	process_header(&chain, &header_fork);

	assert_eq!(
		chain.head().unwrap(),
		Tip::try_from_header(&body_block.header).unwrap()
	);
	assert_eq!(
		chain.header_head().unwrap(),
		Tip::try_from_header(&header_fork).unwrap()
	);
	assert!(header_fork.height < body_block.header.height);
	assert!(header_fork.output_mmr_size >= original_pos.pos);

	{
		let batch = store.batch_write().unwrap();
		batch.delete_output_pos_height(&commit).unwrap();
		batch.commit().unwrap();
	}

	{
		let txhashset = chain.get_txhashset_for_test();
		let txhashset = txhashset.read();
		let batch = store.batch_write().unwrap();
		txhashset.init_output_pos_index(&batch, None, None).unwrap();
		batch.commit().unwrap();
	}

	assert_eq!(
		store.get_output_pos_height(&commit).unwrap(),
		Some(original_pos)
	);

	mwc_chain::pipe::release_context_data(chain.get_context_id());
	clean_output_dir(&chain_dir);
}

#[test]
fn init_output_pos_index_errors_on_unmapped_missing_output() {
	let chain_dir = ".mwc.output_pos_unmapped";
	clean_output_dir(chain_dir);
	let chain = mine_chain(chain_dir, 2);
	let block_header = chain.get_header_by_height(1).unwrap();
	let block = chain.get_block_for_header(&block_header).unwrap();
	let commit = block.outputs()[0].commitment();
	let genesis_tip = Tip::try_from_header(&chain.genesis()).unwrap();
	let store = chain.get_store_for_tests();

	{
		let batch = store.batch_write().unwrap();
		batch.delete_output_pos_height(&commit).unwrap();
		batch.save_body_head(&genesis_tip).unwrap();
		batch.commit().unwrap();
	}

	{
		let txhashset = chain.get_txhashset_for_test();
		let txhashset = txhashset.read();
		let batch = store.batch_write().unwrap();
		let res = txhashset.init_output_pos_index(&batch, None, None);
		assert!(matches!(
			res,
			Err(mwc_chain::Error::Other(msg))
				if msg.contains("failed to map") && msg.contains("utxos to block heights")
		));
	}

	clean_output_dir(chain_dir);
}

// Convenience wrapper for processing a full block on the test chain.
fn process_header(chain: &Chain, header: &BlockHeader) {
	chain
		.process_block_header(header, Options::SKIP_POW)
		.unwrap();
}

// Convenience wrapper for processing a block header on the test chain.
fn process_block(secp: &mut Secp256k1, chain: &Chain, block: &Block) {
	chain
		.process_block(
			secp,
			block.clone(),
			Options::SKIP_POW,
			std::collections::HashSet::new(),
		)
		.unwrap();
}

#[test]
fn rewind_bad_block_removes_header_only_chain_state() {
	let mut secp = Secp256k1::with_caps(ContextFlag::Commit).unwrap();
	let chain_dir = ".mwc.rewind_bad_header_only";
	clean_output_dir(chain_dir);
	global::set_local_chain_type(ChainTypes::AutomatedTesting);
	global::set_local_nrd_enabled(false);
	let kc = ExtKeychain::from_seed(&secp, &SecretKey::new(&secp, &mut SysRng).unwrap().0, false)
		.unwrap();
	let genesis = global::get_genesis_block(&secp, 0).unwrap();
	let chain = init_chain(&secp, chain_dir, genesis);

	let block_a = prepare_block(&mut secp, &kc, &chain.head_header().unwrap(), &chain, 1);
	process_block(&mut secp, &chain, &block_a);

	let block_b = prepare_block(&mut secp, &kc, &block_a.header, &chain, 2);
	process_header(&chain, &block_b.header);

	assert_eq!(
		chain.head().unwrap(),
		Tip::try_from_header(&block_a.header).unwrap()
	);
	assert_eq!(
		chain.header_head().unwrap(),
		Tip::try_from_header(&block_b.header).unwrap()
	);

	let bad_hash = block_b.hash(0).unwrap();
	let mut invalid_blocks = HashSet::new();
	invalid_blocks.insert(bad_hash);
	chain.apply_invalid_blocks(&secp, invalid_blocks).unwrap();

	assert_eq!(
		chain.head().unwrap(),
		Tip::try_from_header(&block_a.header).unwrap()
	);
	assert_eq!(
		chain.header_head().unwrap(),
		Tip::try_from_header(&block_a.header).unwrap()
	);
	assert!(chain.get_block_header(&bad_hash).is_err());

	mwc_chain::pipe::release_context_data(chain.get_context_id());
	clean_output_dir(chain_dir);
}

#[test]
fn rewind_bad_block_uses_canonical_header_head_and_invalidates_pibd_state() {
	let mut secp = Secp256k1::with_caps(ContextFlag::Commit).unwrap();
	let chain_dir = ".mwc.rewind_bad_stale_header_head";
	clean_output_dir(chain_dir);
	global::set_local_chain_type(ChainTypes::AutomatedTesting);
	global::set_local_nrd_enabled(false);
	let kc = ExtKeychain::from_seed(&secp, &SecretKey::new(&secp, &mut SysRng).unwrap().0, false)
		.unwrap();
	let genesis = global::get_genesis_block(&secp, 0).unwrap();
	let chain = init_chain(&secp, chain_dir, genesis);

	let block_a = prepare_block(&mut secp, &kc, &chain.head_header().unwrap(), &chain, 1);
	process_block(&mut secp, &chain, &block_a);
	let block_b = prepare_block(&mut secp, &kc, &block_a.header, &chain, 2);
	process_header(&chain, &block_b.header);

	let old_segmenter = chain.segmenter().unwrap();
	let old_desegmenter = chain.init_desegmenter(0, Hash::default()).unwrap();
	assert!(old_segmenter.is_current());
	assert!(old_desegmenter.is_current());

	// Preserve the authoritative selected hash while making the redundant cached
	// height lower than the denied header. A raw Tip height check would incorrectly
	// classify block_b as being above the current header chain.
	let store = chain.get_store_for_tests();
	let mut stale_header_head = Tip::try_from_header(&block_b.header).unwrap();
	stale_header_head.height = 0;
	{
		let batch = store.batch_write().unwrap();
		batch.save_header_head(&stale_header_head).unwrap();
		batch.commit().unwrap();
	}
	assert_eq!(chain.header_head().unwrap(), stale_header_head);

	let bad_hash = block_b.hash(0).unwrap();
	chain
		.apply_invalid_blocks(&secp, std::iter::once(bad_hash).collect())
		.unwrap();

	assert_eq!(
		chain.head().unwrap(),
		Tip::try_from_header(&block_a.header).unwrap()
	);
	assert_eq!(
		chain.header_head().unwrap(),
		Tip::try_from_header(&block_a.header).unwrap()
	);
	assert!(chain.get_block_header(&bad_hash).is_err());
	assert!(store.pending_chain_operation().unwrap().is_none());
	assert!(!old_segmenter.is_current());
	assert!(!old_desegmenter.is_current());

	drop(store);
	mwc_chain::pipe::release_context_data(chain.get_context_id());
	clean_output_dir(chain_dir);
}

#[test]
fn rewind_bad_block_on_header_fork_preserves_body_head() {
	let mut secp = Secp256k1::with_caps(ContextFlag::Commit).unwrap();
	let chain_dir = ".mwc.rewind_bad_header_fork";
	clean_output_dir(chain_dir);
	global::set_local_chain_type(ChainTypes::AutomatedTesting);
	global::set_local_nrd_enabled(false);
	let kc = ExtKeychain::from_seed(&secp, &SecretKey::new(&secp, &mut SysRng).unwrap().0, false)
		.unwrap();
	let genesis = global::get_genesis_block(&secp, 0).unwrap();
	let chain = init_chain(&secp, chain_dir, genesis);

	let block_a = prepare_block(&mut secp, &kc, &chain.head_header().unwrap(), &chain, 1);
	process_block(&mut secp, &chain, &block_a);

	let block_b = prepare_block(&mut secp, &kc, &block_a.header, &chain, 2);
	let block_b_fork = prepare_block(&mut secp, &kc, &block_a.header, &chain, 2);

	process_header(&chain, &block_b.header);
	process_header(&chain, &block_b_fork.header);
	process_block(&mut secp, &chain, &block_b_fork);
	process_block(&mut secp, &chain, &block_b);

	assert_eq!(
		chain.header_head().unwrap(),
		Tip::try_from_header(&block_b.header).unwrap()
	);
	assert_eq!(
		chain.head().unwrap(),
		Tip::try_from_header(&block_b_fork.header).unwrap()
	);

	let bad_hash = block_b.hash(0).unwrap();
	let body_hash = block_b_fork.hash(0).unwrap();
	assert!(chain.get_block_for_header(&block_b.header).is_ok());
	let mut invalid_blocks = HashSet::new();
	invalid_blocks.insert(bad_hash);
	chain.apply_invalid_blocks(&secp, invalid_blocks).unwrap();

	assert_eq!(
		chain.head().unwrap(),
		Tip::try_from_header(&block_b_fork.header).unwrap()
	);
	assert_eq!(
		chain.header_head().unwrap(),
		Tip::try_from_header(&block_a.header).unwrap()
	);
	assert!(chain.get_block_header(&bad_hash).is_err());
	assert!(chain.get_block_for_header(&block_b.header).is_err());
	assert!(chain.get_block_for_header(&block_b_fork.header).is_ok());

	// The retained body fork is already known as a full block, but it still has
	// more work than the rewound header head. Reprocessing its header must repair
	// HEADER_HEAD and the header PMMR instead of returning through the BODY_HEAD
	// known-block shortcut.
	process_header(&chain, &block_b_fork.header);
	assert_eq!(
		chain.header_head().unwrap(),
		Tip::try_from_header(&block_b_fork.header).unwrap()
	);
	{
		let header_pmmr = chain.get_header_pmmr_for_test();
		assert_eq!(header_pmmr.read().head_hash().unwrap(), body_hash);
	}
	chain.validate(&secp, false).unwrap();

	mwc_chain::pipe::release_context_data(chain.get_context_id());
	clean_output_dir(chain_dir);
}

#[test]
fn marked_body_recovery_ignores_denylist_on_durable_competing_fork() {
	// Most chain tests use context 0 and release its process-global denylist on
	// teardown. Use a dedicated context so parallel tests cannot clear this
	// test's denylist between recovery and the admission assertion below.
	let context_id = 0x5049_4244;
	let mut secp = Secp256k1::with_caps(ContextFlag::Commit).unwrap();
	let chain_dir = ".mwc.recovery_denylisted_body_fork";
	clean_output_dir(chain_dir);
	global::set_local_chain_type(ChainTypes::AutomatedTesting);
	global::set_local_nrd_enabled(false);
	let kc = ExtKeychain::from_seed(&secp, &SecretKey::new(&secp, &mut SysRng).unwrap().0, false)
		.unwrap();
	let genesis = global::get_genesis_block(&secp, context_id).unwrap();
	let chain = init_chain_accepting_test_pow(&secp, chain_dir, genesis);

	let block_a = prepare_block(&mut secp, &kc, &chain.head_header().unwrap(), &chain, 1);
	process_block(&mut secp, &chain, &block_a);

	let header_branch = prepare_block(&mut secp, &kc, &block_a.header, &chain, 2);
	let body_branch = prepare_block(&mut secp, &kc, &block_a.header, &chain, 2);
	process_header(&chain, &header_branch.header);
	process_header(&chain, &body_branch.header);
	process_block(&mut secp, &chain, &body_branch);
	process_block(&mut secp, &chain, &header_branch);

	let durable_body_head = Tip::try_from_header(&body_branch.header).unwrap();
	let durable_header_head = Tip::try_from_header(&header_branch.header).unwrap();
	assert_eq!(chain.head().unwrap(), durable_body_head);
	assert_eq!(chain.header_head().unwrap(), durable_header_head);

	let denied_body_hash = body_branch.hash(context_id).unwrap();
	mwc_chain::pipe::init_invalid_block_hashes(
		chain.get_context_id(),
		std::iter::once(denied_body_hash).collect(),
	);
	let store = chain.get_store_for_tests();
	let marker = PendingChainOperation::ReconcileHeads {
		kind: ChainOperationKind::RewindBadBlock,
		original_body_head: durable_body_head.clone(),
		original_header_head: durable_header_head.clone(),
	};
	store.set_pending_chain_operation(&marker).unwrap();

	// Encountering the existing marker latches in-process recovery without
	// changing either durable head.
	let trigger_err = chain
		.reset_pibd_chain(crate::PibdResetMode::Body)
		.unwrap_err();
	assert!(matches!(
		trigger_err,
		mwc_chain::Error::Other(msg)
			if msg.contains("pending chain operation requires chain init recovery")
	));
	assert_eq!(store.pending_chain_operation().unwrap(), Some(marker));

	// Recovery must replay the durable body branch as persisted state, even
	// though new admission of that same header is denied.
	assert_eq!(chain.head().unwrap(), durable_body_head);
	assert_eq!(chain.header_head().unwrap(), durable_header_head);
	assert!(store.pending_chain_operation().unwrap().is_none());
	let admission_err = chain
		.process_block_header(&body_branch.header, Options::SKIP_POW)
		.unwrap_err();
	assert!(matches!(admission_err, mwc_chain::Error::InvalidHash));

	drop(store);
	mwc_chain::pipe::release_context_data(chain.get_context_id());
	clean_output_dir(chain_dir);
}

#[test]
fn rewind_bad_block_on_body_fork_preserves_header_head() {
	let mut secp = Secp256k1::with_caps(ContextFlag::Commit).unwrap();
	let chain_dir = ".mwc.rewind_bad_body_fork";
	clean_output_dir(chain_dir);
	global::set_local_chain_type(ChainTypes::AutomatedTesting);
	global::set_local_nrd_enabled(false);
	let kc = ExtKeychain::from_seed(&secp, &SecretKey::new(&secp, &mut SysRng).unwrap().0, false)
		.unwrap();
	let genesis = global::get_genesis_block(&secp, 0).unwrap();
	let chain = init_chain(&secp, chain_dir, genesis);

	let block_a = prepare_block(&mut secp, &kc, &chain.head_header().unwrap(), &chain, 1);
	process_block(&mut secp, &chain, &block_a);

	let block_b = prepare_block(&mut secp, &kc, &block_a.header, &chain, 2);
	let block_b_fork = prepare_block(&mut secp, &kc, &block_a.header, &chain, 2);

	process_header(&chain, &block_b.header);
	process_header(&chain, &block_b_fork.header);
	process_block(&mut secp, &chain, &block_b_fork);
	process_block(&mut secp, &chain, &block_b);

	assert_eq!(
		chain.header_head().unwrap(),
		Tip::try_from_header(&block_b.header).unwrap()
	);
	assert_eq!(
		chain.head().unwrap(),
		Tip::try_from_header(&block_b_fork.header).unwrap()
	);

	let bad_body_hash = block_b_fork.hash(0).unwrap();
	let mut invalid_blocks = HashSet::new();
	invalid_blocks.insert(bad_body_hash);
	chain.apply_invalid_blocks(&secp, invalid_blocks).unwrap();

	assert_eq!(
		chain.head().unwrap(),
		Tip::try_from_header(&block_a.header).unwrap()
	);
	assert_eq!(
		chain.header_head().unwrap(),
		Tip::try_from_header(&block_b.header).unwrap()
	);
	assert!(chain.get_block_for_header(&block_b_fork.header).is_err());
	assert!(chain.get_block_header(&bad_body_hash).is_ok());
	assert!(chain.get_block_for_header(&block_b.header).is_ok());
	chain.validate(&secp, false).unwrap();

	mwc_chain::pipe::release_context_data(chain.get_context_id());
	clean_output_dir(chain_dir);
}

#[test]
fn rewind_bad_block_rejects_denylist_key_header_hash_mismatch() {
	let secp = Secp256k1::with_caps(ContextFlag::Commit).unwrap();
	let chain_dir = ".mwc.rewind_bad_key_mismatch";
	clean_output_dir(chain_dir);
	global::set_local_chain_type(ChainTypes::AutomatedTesting);
	global::set_local_nrd_enabled(false);
	let genesis = global::get_genesis_block(&secp, 0).unwrap();
	let chain = init_chain(&secp, chain_dir, genesis);
	let old_body_head = chain.head().unwrap();
	let old_header_head = chain.header_head().unwrap();

	let denied_key = Hash::from_vec(&[7; Hash::LEN]);
	let stored_header = chain.genesis();
	assert_ne!(denied_key, stored_header.hash(0).unwrap());
	let store = chain.get_store_for_tests();
	{
		let batch = store.batch_write().unwrap();
		batch
			.db
			.put_ser(&mwc_store::to_key(b'h', denied_key), &stored_header)
			.unwrap();
		batch.commit().unwrap();
	}

	let invalid_blocks = std::iter::once(denied_key).collect();
	let res = chain.rewind_bad_block(&secp, &invalid_blocks);
	// `get_block_header` rejects a record that does not hash back to its key
	// before `rewind_bad_block` applies its own denylist handling.
	assert!(matches!(
		res,
		Err(mwc_chain::Error::InvalidPersistedChainState(msg))
			if msg.contains("key/hash mismatch") && msg.contains(&denied_key.to_string())
	));
	assert_eq!(chain.head().unwrap(), old_body_head);
	assert_eq!(chain.header_head().unwrap(), old_header_head);
	assert!(store.pending_chain_operation().unwrap().is_none());

	drop(store);
	mwc_chain::pipe::release_context_data(chain.get_context_id());
	clean_output_dir(chain_dir);
}

#[test]
fn rewind_bad_block_rejects_body_rewind_below_body_tail() {
	let secp = Secp256k1::with_caps(ContextFlag::Commit).unwrap();
	let chain_dir = ".mwc.rewind_bad_below_tail";
	clean_output_dir(chain_dir);
	let chain = mine_chain(chain_dir, 2);
	let old_body_head = chain.head().unwrap();
	let old_header_head = chain.header_head().unwrap();
	let old_body_tail = chain.tail().unwrap();
	assert_eq!(old_body_tail, old_body_head);

	let bad_hash = old_body_head.last_block_h;
	let invalid_blocks = std::iter::once(bad_hash).collect();
	let res = chain.rewind_bad_block(&secp, &invalid_blocks);
	assert!(matches!(
		res,
		Err(mwc_chain::Error::Other(msg))
			if msg.contains("below BODY_TAIL") && msg.contains("full chain-state reset")
	));
	assert_eq!(chain.head().unwrap(), old_body_head);
	assert_eq!(chain.header_head().unwrap(), old_header_head);
	assert_eq!(chain.tail().unwrap(), old_body_tail);
	let bad_header = chain.get_block_header(&bad_hash).unwrap();
	assert!(chain.get_block_for_header(&bad_header).is_ok());
	assert!(chain
		.get_store_for_tests()
		.pending_chain_operation()
		.unwrap()
		.is_none());
	chain.validate(&secp, false).unwrap();

	mwc_chain::pipe::release_context_data(chain.get_context_id());
	clean_output_dir(chain_dir);
}

#[test]
fn known_header_fast_path_rejects_different_header() {
	let mut secp = Secp256k1::with_caps(ContextFlag::Commit).unwrap();
	let chain_dir = ".mwc.known_header_mismatch";
	clean_output_dir(chain_dir);
	global::set_local_chain_type(ChainTypes::AutomatedTesting);
	global::set_local_nrd_enabled(false);
	let kc = ExtKeychain::from_seed(&secp, &SecretKey::new(&secp, &mut SysRng).unwrap().0, false)
		.unwrap();
	let genesis = global::get_genesis_block(&secp, 0).unwrap();
	let chain = init_chain(&secp, chain_dir, genesis);

	let block_a = prepare_block(&mut secp, &kc, &chain.head_header().unwrap(), &chain, 1);
	process_block(&mut secp, &chain, &block_a);
	let block_b = prepare_block(&mut secp, &kc, &block_a.header, &chain, 2);
	process_header(&chain, &block_b.header);

	assert_eq!(
		chain.head().unwrap(),
		Tip::try_from_header(&block_a.header).unwrap()
	);
	assert_eq!(
		chain.header_head().unwrap(),
		Tip::try_from_header(&block_b.header).unwrap()
	);

	let mut mutated_block_b = block_b.clone();
	mutated_block_b.header.timestamp = mutated_block_b.header.timestamp + Duration::seconds(1);
	assert_eq!(block_b.hash(0).unwrap(), mutated_block_b.hash(0).unwrap());
	assert_ne!(block_b.header, mutated_block_b.header);

	let res = chain.process_block_header(&mutated_block_b.header, Options::SKIP_POW);
	assert!(res.is_err());
	assert!(chain
		.get_store_for_tests()
		.pending_chain_operation()
		.unwrap()
		.is_none());

	mwc_chain::pipe::release_context_data(chain.get_context_id());
	clean_output_dir(chain_dir);
}

#[test]
fn header_only_validation_rejects_incomplete_body_mmr_sizes() {
	let mut secp = Secp256k1::with_caps(ContextFlag::Commit).unwrap();
	let chain_dir = ".mwc.invalid_header_mmr_size";
	clean_output_dir(chain_dir);
	global::set_local_chain_type(ChainTypes::AutomatedTesting);
	global::set_local_nrd_enabled(false);
	let kc = ExtKeychain::from_seed(&secp, &SecretKey::new(&secp, &mut SysRng).unwrap().0, false)
		.unwrap();
	let genesis = global::get_genesis_block(&secp, 0).unwrap();
	let chain = init_chain(&secp, chain_dir, genesis);

	let block_a = prepare_block(&mut secp, &kc, &chain.head_header().unwrap(), &chain, 1);
	process_block(&mut secp, &chain, &block_a);
	let block_b = prepare_block(&mut secp, &kc, &block_a.header, &chain, 2);

	assert_eq!(block_a.header.output_mmr_size, 1);
	assert_eq!(block_a.header.kernel_mmr_size, 1);
	assert_eq!(block_b.header.output_mmr_size, 3);
	assert_eq!(block_b.header.kernel_mmr_size, 3);

	let mut invalid_output = block_b.header.clone();
	invalid_output.output_mmr_size = 2;
	let res = chain.process_block_header(&invalid_output, Options::SKIP_POW);
	assert!(matches!(res, Err(mwc_chain::Error::InvalidMMRSize)));

	let mut invalid_kernel = block_b.header.clone();
	invalid_kernel.kernel_mmr_size = 2;
	let res = chain.process_block_header(&invalid_kernel, Options::SKIP_POW);
	assert!(matches!(res, Err(mwc_chain::Error::InvalidMMRSize)));

	assert_eq!(
		chain.header_head().unwrap(),
		Tip::try_from_header(&block_a.header).unwrap()
	);

	mwc_chain::pipe::release_context_data(chain.get_context_id());
	clean_output_dir(chain_dir);
}

#[test]
fn invalid_header_prev_root_clears_pending_operation_marker() {
	let mut secp = Secp256k1::with_caps(ContextFlag::Commit).unwrap();
	let chain_dir = ".mwc.invalid_header_prev_root_marker";
	clean_output_dir(chain_dir);
	global::set_local_chain_type(ChainTypes::AutomatedTesting);
	global::set_local_nrd_enabled(false);
	let kc = ExtKeychain::from_seed(&secp, &SecretKey::new(&secp, &mut SysRng).unwrap().0, false)
		.unwrap();
	let genesis = global::get_genesis_block(&secp, 0).unwrap();
	let chain = init_chain(&secp, chain_dir, genesis);

	let block_a = prepare_block(&mut secp, &kc, &chain.head_header().unwrap(), &chain, 1);
	process_block(&mut secp, &chain, &block_a);
	let block_b = prepare_block(&mut secp, &kc, &block_a.header, &chain, 2);
	let old_header_head = Tip::try_from_header(&block_a.header).unwrap();

	let mut invalid = block_b.header.clone();
	invalid.prev_root = Hash::from_vec(&[42; Hash::LEN]);
	assert_ne!(invalid.prev_root, block_b.header.prev_root);

	let err = chain
		.process_block_header(&invalid, Options::SKIP_POW)
		.unwrap_err();
	assert!(matches!(err, mwc_chain::Error::InvalidRoot(_)));

	// header_extending successfully discarded the provisional rewind, so this
	// ordinary validation failure must not retain a recovery marker.
	assert!(chain
		.get_store_for_tests()
		.pending_chain_operation()
		.unwrap()
		.is_none());
	assert_eq!(chain.header_head().unwrap(), old_header_head);
	{
		let header_pmmr = chain.get_header_pmmr_for_test();
		assert_eq!(
			header_pmmr.read().head_hash().unwrap(),
			block_a.hash(0).unwrap()
		);
	}

	// The valid header can be applied immediately without a reconcile pass.
	process_header(&chain, &block_b.header);
	assert_eq!(
		chain.header_head().unwrap(),
		Tip::try_from_header(&block_b.header).unwrap()
	);

	mwc_chain::pipe::release_context_data(chain.get_context_id());
	clean_output_dir(chain_dir);
}

#[cfg(unix)]
#[test]
fn partial_header_pmmr_sync_retains_pending_operation_marker() {
	let mut secp = Secp256k1::with_caps(ContextFlag::Commit).unwrap();
	let chain_dir = test_chain_dir("partial_header_pmmr_sync_marker");
	clean_output_dir(&chain_dir);
	global::set_local_chain_type(ChainTypes::AutomatedTesting);
	global::set_local_nrd_enabled(false);
	let kc = ExtKeychain::from_seed(&secp, &SecretKey::new(&secp, &mut SysRng).unwrap().0, false)
		.unwrap();
	let genesis = global::get_genesis_block(&secp, 0).unwrap();
	let chain = init_chain(&secp, &chain_dir, genesis);

	let block_a = prepare_block(&mut secp, &kc, &chain.head_header().unwrap(), &chain, 1);
	process_block(&mut secp, &chain, &block_a);
	let block_b = prepare_block(&mut secp, &kc, &block_a.header, &chain, 2);
	let old_header_head = Tip::try_from_header(&block_a.header).unwrap();
	let store = chain.get_store_for_tests();

	let header_dir = Path::new(&chain_dir).join("header").join("header_head");
	let hash_path = header_dir.join("pmmr_hash.bin");
	let data_path = header_dir.join("pmmr_data.bin");
	let data_backup_path = header_dir.join("pmmr_data.bin.before_sync_failure");
	let hash_len_before = fs::metadata(&hash_path).unwrap().len();

	// AppendOnlyFile::flush reopens its path. Replacing only the data-file path
	// with a directory lets the preceding hash-file flush complete, then forces
	// the data-file flush to fail. Unix permits renaming the currently mapped
	// data file while the live PMMR handle continues reading the old inode.
	fs::rename(&data_path, &data_backup_path).unwrap();
	fs::create_dir(&data_path).unwrap();
	let res = chain.process_block_header(&block_b.header, Options::SKIP_POW);
	let hash_len_after = fs::metadata(&hash_path).unwrap().len();

	// Restore the path before asserting so a failed assertion cannot leave the
	// live backend pointed at a deliberately invalid file type.
	fs::remove_dir(&data_path).unwrap();
	fs::rename(&data_backup_path, &data_path).unwrap();

	assert!(matches!(
		res,
		Err(mwc_chain::Error::PmmrSyncStateUncertain { context, .. })
			if context == "header_extending sync"
	));
	assert!(hash_len_after > hash_len_before);
	assert_eq!(store.header_head().unwrap(), old_header_head);
	assert!(matches!(
		store.pending_chain_operation().unwrap(),
		Some(PendingChainOperation::ReconcileHeads {
			kind: ChainOperationKind::ProcessHeader,
			..
		})
	));

	mwc_chain::pipe::release_context_data(chain.get_context_id());
	drop(store);
	drop(chain);
	clean_output_dir(&chain_dir);
}

#[test]
fn header_only_validation_rejects_wrong_height_as_bad_data() {
	let mut secp = Secp256k1::with_caps(ContextFlag::Commit).unwrap();
	let chain_dir = ".mwc.invalid_header_height";
	clean_output_dir(chain_dir);
	global::set_local_chain_type(ChainTypes::AutomatedTesting);
	global::set_local_nrd_enabled(false);
	let kc = ExtKeychain::from_seed(&secp, &SecretKey::new(&secp, &mut SysRng).unwrap().0, false)
		.unwrap();
	let genesis = global::get_genesis_block(&secp, 0).unwrap();
	let chain = init_chain(&secp, chain_dir, genesis);

	let block_a = prepare_block(&mut secp, &kc, &chain.head_header().unwrap(), &chain, 1);
	process_block(&mut secp, &chain, &block_a);
	let block_b = prepare_block(&mut secp, &kc, &block_a.header, &chain, 2);

	let mut invalid = block_b.header.clone();
	invalid.height = invalid.height.saturating_add(1);
	let res = chain.process_block_header(&invalid, Options::SKIP_POW);
	let err = res.unwrap_err();
	assert!(matches!(err, mwc_chain::Error::InvalidBlockHeight));
	assert!(err.is_bad_data());

	assert_eq!(
		chain.header_head().unwrap(),
		Tip::try_from_header(&block_a.header).unwrap()
	);

	mwc_chain::pipe::release_context_data(chain.get_context_id());
	clean_output_dir(chain_dir);
}

#[test]
fn known_full_block_fast_path_rejects_different_header() {
	let mut secp = Secp256k1::with_caps(ContextFlag::Commit).unwrap();
	let chain_dir = ".mwc.known_full_block_mismatch";
	clean_output_dir(chain_dir);
	global::set_local_chain_type(ChainTypes::AutomatedTesting);
	global::set_local_nrd_enabled(false);
	let kc = ExtKeychain::from_seed(&secp, &SecretKey::new(&secp, &mut SysRng).unwrap().0, false)
		.unwrap();
	let genesis = global::get_genesis_block(&secp, 0).unwrap();
	let chain = init_chain(&secp, chain_dir, genesis);

	let block_a = prepare_block(&mut secp, &kc, &chain.head_header().unwrap(), &chain, 1);
	process_block(&mut secp, &chain, &block_a);
	let block_b = prepare_block(&mut secp, &kc, &block_a.header, &chain, 2);
	process_block(&mut secp, &chain, &block_b);
	let block_c = prepare_block(&mut secp, &kc, &block_b.header, &chain, 3);
	process_block(&mut secp, &chain, &block_c);

	let mut mutated_head = block_c.clone();
	mutated_head.header.timestamp = mutated_head.header.timestamp + Duration::seconds(1);
	assert_eq!(block_c.hash(0).unwrap(), mutated_head.hash(0).unwrap());
	assert_ne!(block_c.header, mutated_head.header);
	assert!(chain
		.process_block_header(&mutated_head.header, Options::SKIP_POW)
		.is_err());

	let mut mutated_store = block_a.clone();
	mutated_store.header.timestamp = mutated_store.header.timestamp + Duration::seconds(1);
	assert_eq!(block_a.hash(0).unwrap(), mutated_store.hash(0).unwrap());
	assert_ne!(block_a.header, mutated_store.header);
	assert!(chain
		.process_block_header(&mutated_store.header, Options::SKIP_POW)
		.is_err());

	mwc_chain::pipe::release_context_data(chain.get_context_id());
	clean_output_dir(chain_dir);
}

//
// a - b - c
//  \
//   - b'
//
// Process in the following order -
// 1. block_a
// 2. block_b
// 3. block_b'
// 4. header_c
// 5. block_c
//
#[test]
fn test_block_a_block_b_block_b_fork_header_c_fork_block_c() {
	let mut secp = Secp256k1::with_caps(ContextFlag::Commit).unwrap();
	let chain_dir = ".mwc.block_a_block_b_block_b_fork_header_c_fork_block_c";
	clean_output_dir(chain_dir);
	global::set_local_chain_type(ChainTypes::AutomatedTesting);
	global::set_local_nrd_enabled(false);
	let kc = ExtKeychain::from_seed(&secp, &SecretKey::new(&secp, &mut SysRng).unwrap().0, false)
		.unwrap();
	let genesis = global::get_genesis_block(&secp, 0).unwrap();
	let last_status = RecursiveRwLock::new(None);
	let adapter = Arc::new(StatusAdapter::new(last_status));
	let chain = setup_with_status_adapter(&secp, chain_dir, genesis.clone(), adapter.clone());

	let block_a = prepare_block(&mut secp, &kc, &chain.head_header().unwrap(), &chain, 1);
	process_block(&mut secp, &chain, &block_a);

	let block_b = prepare_block(&mut secp, &kc, &block_a.header, &chain, 2);
	let block_b_fork = prepare_block(&mut secp, &kc, &block_a.header, &chain, 2);

	process_block(&mut secp, &chain, &block_b);
	process_block(&mut secp, &chain, &block_b_fork);

	let block_c = prepare_block(&mut secp, &kc, &block_b.header, &chain, 3);
	process_header(&chain, &block_c.header);

	assert_eq!(
		chain.head().unwrap(),
		Tip::try_from_header(&block_b.header).unwrap()
	);
	assert_eq!(
		chain.header_head().unwrap(),
		Tip::try_from_header(&block_c.header).unwrap()
	);

	process_block(&mut secp, &chain, &block_c);

	assert_eq!(
		chain.head().unwrap(),
		Tip::try_from_header(&block_c.header).unwrap()
	);
	assert_eq!(
		chain.header_head().unwrap(),
		Tip::try_from_header(&block_c.header).unwrap()
	);

	clean_output_dir(chain_dir);
}

//
// a - b
//  \
//   - b' - c'
//
// Process in the following order -
// 1. block_a
// 2. block_b
// 3. block_b'
// 4. header_c'
// 5. block_c'
//
#[test]
fn test_block_a_block_b_block_b_fork_header_c_fork_block_c_fork() {
	let mut secp = Secp256k1::with_caps(ContextFlag::Commit).unwrap();
	let chain_dir = ".mwc.block_a_block_b_block_b_fork_header_c_fork_block_c_fork";
	clean_output_dir(chain_dir);
	global::set_local_chain_type(ChainTypes::AutomatedTesting);
	global::set_local_nrd_enabled(false);
	let kc = ExtKeychain::from_seed(&secp, &SecretKey::new(&secp, &mut SysRng).unwrap().0, false)
		.unwrap();
	let genesis = global::get_genesis_block(&secp, 0).unwrap();
	let last_status = RecursiveRwLock::new(None);
	let adapter = Arc::new(StatusAdapter::new(last_status));
	let chain = setup_with_status_adapter(&secp, chain_dir, genesis.clone(), adapter.clone());

	let block_a = prepare_block(&mut secp, &kc, &chain.head_header().unwrap(), &chain, 1);
	process_block(&mut secp, &chain, &block_a);

	let block_b = prepare_block(&mut secp, &kc, &block_a.header, &chain, 2);
	let block_b_fork = prepare_block(&mut secp, &kc, &block_a.header, &chain, 2);

	process_block(&mut secp, &chain, &block_b);
	process_block(&mut secp, &chain, &block_b_fork);

	let block_c_fork = prepare_block(&mut secp, &kc, &block_b_fork.header, &chain, 3);
	process_header(&chain, &block_c_fork.header);

	assert_eq!(
		chain.head().unwrap(),
		Tip::try_from_header(&block_b.header).unwrap()
	);
	assert_eq!(
		chain.header_head().unwrap(),
		Tip::try_from_header(&block_c_fork.header).unwrap()
	);

	process_block(&mut secp, &chain, &block_c_fork);

	assert_eq!(
		chain.head().unwrap(),
		Tip::try_from_header(&block_c_fork.header).unwrap()
	);
	assert_eq!(
		chain.header_head().unwrap(),
		Tip::try_from_header(&block_c_fork.header).unwrap()
	);

	clean_output_dir(chain_dir);
}

//
// a - b - c
//  \
//   - b'
//
// Process in the following order -
// 1. block_a
// 2. header_b
// 3. header_b_fork
// 4. block_b_fork
// 5. block_b
// 6. block_c
//
#[test]
fn test_block_a_header_b_header_b_fork_block_b_fork_block_b_block_c() {
	let mut secp = Secp256k1::with_caps(ContextFlag::Commit).unwrap();
	let chain_dir = ".mwc.test_block_a_header_b_header_b_fork_block_b_fork_block_b_block_c";
	clean_output_dir(chain_dir);
	global::set_local_chain_type(ChainTypes::AutomatedTesting);
	global::set_local_nrd_enabled(false);
	let kc = ExtKeychain::from_seed(&secp, &SecretKey::new(&secp, &mut SysRng).unwrap().0, false)
		.unwrap();
	let genesis = global::get_genesis_block(&secp, 0).unwrap();
	let last_status = RecursiveRwLock::new(None);
	let adapter = Arc::new(StatusAdapter::new(last_status));
	let chain = setup_with_status_adapter(&secp, chain_dir, genesis.clone(), adapter.clone());

	let block_a = prepare_block(&mut secp, &kc, &chain.head_header().unwrap(), &chain, 1);
	process_block(&mut secp, &chain, &block_a);

	let block_b = prepare_block(&mut secp, &kc, &block_a.header, &chain, 2);
	let block_b_fork = prepare_block(&mut secp, &kc, &block_a.header, &chain, 2);

	process_header(&chain, &block_b.header);
	process_header(&chain, &block_b_fork.header);
	process_block(&mut secp, &chain, &block_b_fork);
	process_block(&mut secp, &chain, &block_b);

	assert_eq!(
		chain.header_head().unwrap(),
		Tip::try_from_header(&block_b.header).unwrap()
	);
	assert_eq!(
		chain.head().unwrap(),
		Tip::try_from_header(&block_b_fork.header).unwrap()
	);

	let block_c = prepare_block(&mut secp, &kc, &block_b.header, &chain, 3);
	process_block(&mut secp, &chain, &block_c);

	assert_eq!(
		chain.head().unwrap(),
		Tip::try_from_header(&block_c.header).unwrap()
	);
	assert_eq!(
		chain.header_head().unwrap(),
		Tip::try_from_header(&block_c.header).unwrap()
	);

	clean_output_dir(chain_dir);
}

//
// a - b
//  \
//   - b' - c'
//
// Process in the following order -
// 1. block_a
// 2. header_b
// 3. header_b_fork
// 4. block_b_fork
// 5. block_b
// 6. block_c_fork
//
#[test]
fn test_block_a_header_b_header_b_fork_block_b_fork_block_b_block_c_fork() {
	let mut secp = Secp256k1::with_caps(ContextFlag::Commit).unwrap();
	let chain_dir = ".mwc.test_block_a_header_b_header_b_fork_block_b_fork_block_b_block_c_fork";
	clean_output_dir(chain_dir);
	global::set_local_chain_type(ChainTypes::AutomatedTesting);
	global::set_local_nrd_enabled(false);
	let kc = ExtKeychain::from_seed(&secp, &SecretKey::new(&secp, &mut SysRng).unwrap().0, false)
		.unwrap();
	let genesis = global::get_genesis_block(&secp, 0).unwrap();
	let last_status = RecursiveRwLock::new(None);
	let adapter = Arc::new(StatusAdapter::new(last_status));
	let chain = setup_with_status_adapter(&secp, chain_dir, genesis.clone(), adapter.clone());

	let block_a = prepare_block(&mut secp, &kc, &chain.head_header().unwrap(), &chain, 1);
	process_block(&mut secp, &chain, &block_a);

	let block_b = prepare_block(&mut secp, &kc, &block_a.header, &chain, 2);
	let block_b_fork = prepare_block(&mut secp, &kc, &block_a.header, &chain, 2);

	process_header(&chain, &block_b.header);
	process_header(&chain, &block_b_fork.header);
	process_block(&mut secp, &chain, &block_b_fork);
	process_block(&mut secp, &chain, &block_b);

	assert_eq!(
		chain.header_head().unwrap(),
		Tip::try_from_header(&block_b.header).unwrap()
	);
	assert_eq!(
		chain.head().unwrap(),
		Tip::try_from_header(&block_b_fork.header).unwrap()
	);

	let block_c_fork = prepare_block(&mut secp, &kc, &block_b_fork.header, &chain, 3);
	process_block(&mut secp, &chain, &block_c_fork);

	assert_eq!(
		chain.head().unwrap(),
		Tip::try_from_header(&block_c_fork.header).unwrap()
	);
	assert_eq!(
		chain.header_head().unwrap(),
		Tip::try_from_header(&block_c_fork.header).unwrap()
	);

	clean_output_dir(chain_dir);
}

// This test creates a reorg at REORG_DEPTH by mining a block with difficulty that
// exceeds original chain total difficulty.
//
// Illustration of reorg with NUM_BLOCKS_MAIN = 6 and REORG_DEPTH = 5:
//
// difficulty:    1        2        3        4        5        6
//
//                       / [ 2  ] - [ 3  ] - [ 4  ] - [ 5  ] - [ 6  ] <- original chain
// [ Genesis ] -[ 1 ]- *
//                     ^ \ [ 2' ] - ................................  <- reorg chain with depth 5
//                     |
// difficulty:    1    |   24
//                     |
//                     \----< Fork point and chain reorg
#[test]
fn mine_reorg() {
	// Test configuration
	const NUM_BLOCKS_MAIN: u64 = 6; // Number of blocks to mine in main chain
	const REORG_DEPTH: u64 = 5; // Number of blocks to be discarded from main chain after reorg

	let chain_dir = test_chain_dir("mine_reorg");
	clean_output_dir(&chain_dir);
	let mut secp = Secp256k1::with_caps(ContextFlag::Commit).unwrap();

	global::set_local_chain_type(ChainTypes::AutomatedTesting);
	global::set_local_nrd_enabled(false);
	let kc = ExtKeychain::from_seed(&secp, &SecretKey::new(&secp, &mut SysRng).unwrap().0, false)
		.unwrap();

	let genesis = global::get_genesis_block(&secp, 0).unwrap();
	{
		// Create chain that reports last block status
		let last_status = RecursiveRwLock::new(None);
		let adapter = Arc::new(StatusAdapter::new(last_status));
		let chain = setup_with_status_adapter(&secp, &chain_dir, genesis.clone(), adapter.clone());

		// Add blocks to main chain with gradually increasing difficulty
		let mut prev = chain.head_header().unwrap();
		for n in 1..=NUM_BLOCKS_MAIN {
			let b = prepare_block(&mut secp, &kc, &prev, &chain, n);
			prev = b.header.clone();
			chain
				.process_block(
					&mut secp,
					b,
					Options::SKIP_POW,
					std::collections::HashSet::new(),
				)
				.unwrap();
		}

		let head = chain.head().unwrap();
		assert_eq!(head.height, NUM_BLOCKS_MAIN);
		assert_eq!(head.hash(0).unwrap(), prev.hash(0).unwrap());
		let old_segmenter = chain.segmenter().unwrap();
		assert!(old_segmenter.is_current());
		assert!(old_segmenter.bitmap_root().is_ok());

		// Reorg chain should exceed main chain's total difficulty to be considered
		let reorg_difficulty = head.total_difficulty.to_num();

		// Create one block for reorg chain forking off NUM_BLOCKS_MAIN - REORG_DEPTH height
		let fork_head = chain
			.get_header_by_height(NUM_BLOCKS_MAIN - REORG_DEPTH)
			.unwrap();
		let b = prepare_block(&mut secp, &kc, &fork_head, &chain, reorg_difficulty);
		let reorg_head = b.header.clone();
		chain
			.process_block(
				&mut secp,
				b,
				Options::SKIP_POW,
				std::collections::HashSet::new(),
			)
			.unwrap();

		// Check that reorg is correctly reported in block status
		let fork_point = chain.get_header_by_height(1).unwrap();
		assert_eq!(
			*adapter.last_status.read(),
			Some(BlockStatus::Reorg {
				prev: Tip::try_from_header(&fork_head).unwrap(),
				prev_head: head,
				fork_point: Tip::try_from_header(&fork_point).unwrap()
			})
		);

		// Chain should be switched to the reorganized chain
		let head = chain.head().unwrap();
		assert_eq!(head.height, NUM_BLOCKS_MAIN - REORG_DEPTH + 1);
		assert_eq!(head.hash(0).unwrap(), reorg_head.hash(0).unwrap());

		// Ordinary reorgs do not invalidate the PIBD generation. The archive delay
		// is the normal reorg safety margin; an exceptional reorg crossing that
		// point is handled by the receiver's segment/root validation and a retry.
		assert!(old_segmenter.is_current());
		assert!(old_segmenter.bitmap_root().is_ok());
	}

	// Cleanup chain directory
	clean_output_dir(&chain_dir);
}

#[test]
fn mine_forks() {
	clean_output_dir(".mwc2");
	global::set_local_chain_type(ChainTypes::AutomatedTesting);
	global::set_local_nrd_enabled(false);
	let mut secp = Secp256k1::with_caps(ContextFlag::Commit).unwrap();
	{
		let chain = init_chain(&secp, ".mwc2", global::get_genesis_block(&secp, 0).unwrap());
		let kc =
			ExtKeychain::from_seed(&secp, &SecretKey::new(&secp, &mut SysRng).unwrap().0, false)
				.unwrap();

		// add a first block to not fork genesis
		let prev = chain.head_header().unwrap();
		let b = prepare_block(&mut secp, &kc, &prev, &chain, 2);
		chain
			.process_block(
				&mut secp,
				b,
				Options::SKIP_POW,
				std::collections::HashSet::new(),
			)
			.unwrap();

		// mine and add a few blocks

		for n in 1..4 {
			// first block for one branch
			let prev = chain.head_header().unwrap();
			let b1 = prepare_block(&mut secp, &kc, &prev, &chain, 3 * n);

			// process the first block to extend the chain
			let bhash = b1.hash(0).unwrap();
			chain
				.process_block(
					&mut secp,
					b1,
					Options::SKIP_POW,
					std::collections::HashSet::new(),
				)
				.unwrap();

			// checking our new head
			let head = chain.head().unwrap();
			assert_eq!(head.height, (n + 1) as u64);
			assert_eq!(head.last_block_h, bhash);
			assert_eq!(head.prev_block_h, prev.hash(0).unwrap());

			// 2nd block with higher difficulty for other branch
			let b2 = prepare_block(&mut secp, &kc, &prev, &chain, 3 * n + 1);

			// process the 2nd block to build a fork with more work
			let bhash = b2.hash(0).unwrap();
			chain
				.process_block(
					&mut secp,
					b2,
					Options::SKIP_POW,
					std::collections::HashSet::new(),
				)
				.unwrap();

			// checking head switch
			let head = chain.head().unwrap();
			assert_eq!(head.height, (n + 1) as u64);
			assert_eq!(head.last_block_h, bhash);
			assert_eq!(head.prev_block_h, prev.hash(0).unwrap());
		}
	}
	// Cleanup chain directory
	clean_output_dir(".mwc2");
}

#[test]
fn mine_losing_fork() {
	let chain_dir = test_chain_dir("mine_losing_fork");
	clean_output_dir(&chain_dir);
	global::set_local_chain_type(ChainTypes::AutomatedTesting);
	global::set_local_nrd_enabled(false);
	let mut secp = Secp256k1::with_caps(ContextFlag::Commit).unwrap();
	let kc = ExtKeychain::from_seed(&secp, &SecretKey::new(&secp, &mut SysRng).unwrap().0, false)
		.unwrap();
	{
		let chain = init_chain(
			&secp,
			&chain_dir,
			global::get_genesis_block(&secp, 0).unwrap(),
		);

		// add a first block we'll be forking from
		let prev = chain.head_header().unwrap();
		let b1 = prepare_block(&mut secp, &kc, &prev, &chain, 2);
		let b1head = b1.header.clone();
		chain
			.process_block(
				&mut secp,
				b1,
				Options::SKIP_POW,
				std::collections::HashSet::new(),
			)
			.unwrap();

		// prepare the 2 successor, sibling blocks, one with lower diff
		let b2 = prepare_block(&mut secp, &kc, &b1head, &chain, 4);
		let b2head = b2.header.clone();
		let bfork = prepare_block(&mut secp, &kc, &b1head, &chain, 3);

		// add higher difficulty first, prepare its successor, then fork
		// with lower diff
		chain
			.process_block(
				&mut secp,
				b2,
				Options::SKIP_POW,
				std::collections::HashSet::new(),
			)
			.unwrap();
		assert_eq!(
			chain.head_header().unwrap().hash(0).unwrap(),
			b2head.hash(0).unwrap()
		);
		let b3 = prepare_block(&mut secp, &kc, &b2head, &chain, 5);
		chain
			.process_block(
				&mut secp,
				bfork,
				Options::SKIP_POW,
				std::collections::HashSet::new(),
			)
			.unwrap();

		// adding the successor
		let b3head = b3.header.clone();
		chain
			.process_block(
				&mut secp,
				b3,
				Options::SKIP_POW,
				std::collections::HashSet::new(),
			)
			.unwrap();
		assert_eq!(
			chain.head_header().unwrap().hash(0).unwrap(),
			b3head.hash(0).unwrap()
		);
	}
	// Cleanup chain directory
	clean_output_dir(&chain_dir);
}

#[test]
fn longer_fork() {
	clean_output_dir(".mwc4");
	global::set_local_chain_type(ChainTypes::AutomatedTesting);
	global::set_local_nrd_enabled(false);
	let mut secp = Secp256k1::with_caps(ContextFlag::Commit).unwrap();
	let kc = ExtKeychain::from_seed(&secp, &SecretKey::new(&secp, &mut SysRng).unwrap().0, false)
		.unwrap();
	// to make it easier to compute the txhashset roots in the test, we
	// prepare 2 chains, the 2nd will be have the forked blocks we can
	// then send back on the 1st
	let genesis = global::get_genesis_block(&secp, 0).unwrap();
	{
		let chain = init_chain(&secp, ".mwc4", genesis.clone());

		// add blocks to both chains, 20 on the main one, only the first 5
		// for the forked chain
		let mut prev = chain.head_header().unwrap();
		for n in 0..10 {
			let b = prepare_block(&mut secp, &kc, &prev, &chain, 2 * n + 2);
			prev = b.header.clone();
			chain
				.process_block(
					&mut secp,
					b,
					Options::SKIP_POW,
					std::collections::HashSet::new(),
				)
				.unwrap();
		}

		let forked_block = chain.get_header_by_height(5).unwrap();

		let head = chain.head_header().unwrap();
		assert_eq!(head.height, 10);
		assert_eq!(head.hash(0).unwrap(), prev.hash(0).unwrap());

		let mut prev = forked_block;
		for n in 0..7 {
			let b = prepare_block(&mut secp, &kc, &prev, &chain, 2 * n + 11);
			prev = b.header.clone();
			chain
				.process_block(
					&mut secp,
					b,
					Options::SKIP_POW,
					std::collections::HashSet::new(),
				)
				.unwrap();
		}

		let new_head = prev;

		// After all this the chain should have switched to the fork.
		let head = chain.head_header().unwrap();
		assert_eq!(head.height, 12);
		assert_eq!(head.hash(0).unwrap(), new_head.hash(0).unwrap());
	}
	// Cleanup chain directory
	clean_output_dir(".mwc4");
}

// Build blocks individually on the source, then commit heights 2–6 together
// on the target. Block 5 spends the coinbase created inside the batch at 2.
// Undoing 5 must restore the coinbase, and undoing 2 must remove it again.
#[test]
fn block_series_rewinds_an_in_batch_spend() {
	global::set_local_chain_type(ChainTypes::AutomatedTesting);
	global::set_local_nrd_enabled(false);
	let mut secp = Secp256k1::with_caps(ContextFlag::Commit).unwrap();
	let kc = ExtKeychain::from_seed(&secp, &[42; 32], false).unwrap();
	let pb = ProofBuilder::new(&secp, &kc).unwrap();
	let source_dir = mwc_crates::tempfile::tempdir().unwrap();
	let target_dir = mwc_crates::tempfile::tempdir().unwrap();
	let genesis = global::get_genesis_block(&secp, 0).unwrap();
	let source = init_chain(&secp, source_dir.path().to_str().unwrap(), genesis.clone());
	let target = init_chain(&secp, target_dir.path().to_str().unwrap(), genesis);
	let reward = consensus::MWC_FIRST_GROUP_REWARD;
	let spend = build::transaction(
		0,
		&mut secp,
		KernelFeatures::Plain {
			fee: 20_000u32.try_into().unwrap(),
		},
		&[
			build::feature_input(
				reward,
				OutputFeatures::Coinbase,
				ExtKeychain::derive_key_id(1, 2, 0, 0, 0).unwrap(),
			),
			build::height_tagged_output(
				reward - 20_000,
				ExtKeychain::derive_key_id(3, 0, 0, 30, 0).unwrap(),
				1,
			),
		],
		&kc,
		&pb,
	)
	.unwrap();
	let mut blocks = Vec::new();
	for height in 1..=6 {
		let prev = source.head_header().unwrap();
		let txs = if height == 5 {
			std::slice::from_ref(&spend)
		} else {
			&[]
		};
		let block = prepare_block_tx(&mut secp, &kc, &prev, &source, height, txs);
		process_block(&mut secp, &source, &block);
		blocks.push(block);
	}
	process_block(&mut secp, &target, &blocks[0]);
	// As in peer sync, all headers are known before the bodies arrive.
	let headers: Vec<_> = blocks[1..].iter().map(|b| b.header.clone()).collect();
	assert!(target
		.sync_block_headers(&headers, Options::SKIP_POW)
		.unwrap());
	// A rewind keeps the stored headers. Replaying them must restore the
	// selected head even though the batch adds no new headers.
	assert!(target
		.reset_chain_head(
			&secp,
			&blocks[0].header,
			mwc_chain::ChainHeadReset::Headers {
				expected_head: source.head().unwrap().last_block_h,
			},
		)
		.unwrap());
	assert!(!target
		.sync_block_headers(&headers, Options::SKIP_POW)
		.unwrap());
	assert_eq!(target.header_head().unwrap(), source.head().unwrap());
	target
		.process_blocks(&mut secp, &blocks[1..], Options::SKIP_POW, HashSet::new())
		.unwrap();
	assert_eq!(target.head().unwrap(), source.head().unwrap());
	let coinbase = blocks[1].outputs()[0].commitment();
	assert!(target.get_unspent(coinbase).unwrap().is_none());
	for block in blocks.iter().rev().skip(1) {
		target
			.reset_chain_head(&secp, &block.header, mwc_chain::ChainHeadReset::Body)
			.unwrap();
		assert_eq!(target.head_header().unwrap(), block.header);
		assert_eq!(target.header_head().unwrap(), source.head().unwrap());
		assert_eq!(
			target.get_unspent(coinbase).unwrap().is_some(),
			(2..5).contains(&block.header.height)
		);
		target.validate(&secp, false).unwrap();
	}
}

#[test]
fn spend_rewind_spend() {
	global::set_local_chain_type(ChainTypes::AutomatedTesting);
	global::set_local_nrd_enabled(false);
	mwc_util::init_test_logger().unwrap();
	let chain_dir = ".mwc_spend_rewind_spend";
	clean_output_dir(chain_dir);
	let mut secp = Secp256k1::with_caps(ContextFlag::Commit).unwrap();

	{
		let chain = init_chain(
			&secp,
			chain_dir,
			global::get_genesis_block(&secp, 0).unwrap(),
		);
		let prev = chain.head_header().unwrap();
		let kc =
			ExtKeychain::from_seed(&secp, &SecretKey::new(&secp, &mut SysRng).unwrap().0, false)
				.unwrap();
		let pb = ProofBuilder::new(&secp, &kc).unwrap();

		let mut head = prev;

		// mine the first block and keep track of the block_hash
		// so we can spend the coinbase later
		let b = prepare_block_key_idx(&mut secp, &kc, &head, &chain, 2, 1);
		assert!(b.outputs()[0].is_coinbase());
		head = b.header.clone();
		chain
			.process_block(
				&mut secp,
				b.clone(),
				Options::SKIP_POW,
				std::collections::HashSet::new(),
			)
			.unwrap();

		// Mine two further blocks. This leaves the replay block at height 5,
		// where AutomatedTesting still uses header version 2. Replay protection
		// is activated by node policy, not by the block version.
		for n in 3..5 {
			let b = prepare_block(&mut secp, &kc, &head, &chain, n);
			head = b.header.clone();
			chain
				.process_block(
					&mut secp,
					b,
					Options::SKIP_POW,
					std::collections::HashSet::new(),
				)
				.unwrap();
		}

		// Make a note of this header as we will rewind back to here later.
		let rewind_to = head.clone();

		let key_id_coinbase = ExtKeychainPath::new(1, 1, 0, 0, 0)
			.unwrap()
			.to_identifier()
			.unwrap();
		let key_id30 = ExtKeychainPath::new(3, 0, 0, 30, 0)
			.unwrap()
			.to_identifier()
			.unwrap();

		let tx1 = build::transaction(
			0,
			&mut secp,
			KernelFeatures::Plain {
				fee: 20000u32.try_into().unwrap(),
			},
			&[
				build::feature_input(
					consensus::MWC_FIRST_GROUP_REWARD,
					OutputFeatures::Coinbase,
					key_id_coinbase.clone(),
				),
				build::height_tagged_output(
					consensus::MWC_FIRST_GROUP_REWARD - 20000,
					key_id30.clone(),
					1,
				),
			],
			&kc,
			&pb,
		)
		.unwrap();

		let b = prepare_block_tx(&mut secp, &kc, &head, &chain, 6, &[tx1.clone()]);
		assert_eq!(b.header.version, block::HeaderVersion(2));
		chain
			.process_block(
				&mut secp,
				b.clone(),
				Options::SKIP_POW,
				std::collections::HashSet::new(),
			)
			.unwrap();
		chain.validate(&secp, false).unwrap();

		// Now mine a competing block also spending the same coinbase output from earlier.
		// Rewind back prior to the tx that spends it to "unspend" it.
		{
			let b = prepare_block_tx(&mut secp, &kc, &rewind_to, &chain, 6, &[tx1]);
			chain
				.process_block(
					&mut secp,
					b.clone(),
					Options::SKIP_POW,
					std::collections::HashSet::new(),
				)
				.unwrap();
			chain.validate(&secp, false).unwrap();
		}
	}

	clean_output_dir(chain_dir);
}

#[test]
fn migrate_spent_index_converts_legacy_entries() {
	global::set_local_chain_type(ChainTypes::AutomatedTesting);
	global::set_local_nrd_enabled(false);
	mwc_util::init_test_logger().unwrap();
	let chain_dir = test_chain_dir("migrate_spent_index_converts_legacy_entries");
	clean_output_dir(&chain_dir);
	let mut secp = Secp256k1::with_caps(ContextFlag::Commit).unwrap();

	{
		let chain = init_chain(
			&secp,
			&chain_dir,
			global::get_genesis_block(&secp, 0).unwrap(),
		);
		let kc =
			ExtKeychain::from_seed(&secp, &SecretKey::new(&secp, &mut SysRng).unwrap().0, false)
				.unwrap();
		let pb = ProofBuilder::new(&secp, &kc).unwrap();
		let mut head = chain.head_header().unwrap();

		// Mine a few blocks so the coinbase from key_idx 1 is spendable.
		for key_idx in 1..=3 {
			let block =
				prepare_block_key_idx(&mut secp, &kc, &head, &chain, u64::from(key_idx), key_idx);
			head = block.header.clone();
			chain
				.process_block(
					&mut secp,
					block,
					Options::SKIP_POW,
					std::collections::HashSet::new(),
				)
				.unwrap();
		}

		let key_id_coinbase = ExtKeychainPath::new(1, 1, 0, 0, 0)
			.unwrap()
			.to_identifier()
			.unwrap();
		let key_id30 = ExtKeychainPath::new(3, 0, 0, 30, 0)
			.unwrap()
			.to_identifier()
			.unwrap();
		let spend = build::transaction(
			0,
			&mut secp,
			KernelFeatures::Plain {
				fee: 20000u32.try_into().unwrap(),
			},
			&[
				build::feature_input(
					consensus::MWC_FIRST_GROUP_REWARD,
					OutputFeatures::Coinbase,
					key_id_coinbase,
				),
				build::height_tagged_output(consensus::MWC_FIRST_GROUP_REWARD - 20000, key_id30, 1),
			],
			&kc,
			&pb,
		)
		.unwrap();
		let spend_block = prepare_block_tx(&mut secp, &kc, &head, &chain, 4, &[spend]);
		let spend_hash = spend_block.hash(0).unwrap();
		chain
			.process_block(
				&mut secp,
				spend_block,
				Options::SKIP_POW,
				std::collections::HashSet::new(),
			)
			.unwrap();

		let store = chain.get_store_for_tests();
		let expected = store
			.batch_read()
			.unwrap()
			.get_spent_index(&spend_hash)
			.unwrap();
		assert!(!expected.is_empty());

		// Model a pre-upgrade database: the same entry in the legacy
		// positions-only format, with the migration marker unset. Remove the
		// full block as well: migration is driven by the spent-index key and its
		// canonical header, and resolves data through the output PMMR directly.
		{
			let batch = store.batch_write().unwrap();
			let legacy: Vec<CommitPos> = expected.iter().map(|spent| spent.position).collect();
			batch.save_spent_index_legacy(&spend_hash, &legacy).unwrap();
			batch.delete(&mwc_store::to_key(b'b', spend_hash)).unwrap();
			batch.set_spent_index_migrated(false).unwrap();
			batch.commit().unwrap();
		}
		// The legacy entry no longer parses in the current format.
		assert!(store
			.batch_read()
			.unwrap()
			.get_spent_index(&spend_hash)
			.is_err());

		{
			let txhashset = chain.get_txhashset_for_test();
			let txhashset = txhashset.read();
			Chain::migrate_spent_index(&store, &txhashset, None).unwrap();
		}

		let batch = store.batch_read().unwrap();
		assert!(batch.is_spent_index_migrated().unwrap());
		// The migration must reproduce the exact occurrences recorded when the
		// block was applied, resolving commitments from the output MMR data.
		assert_eq!(batch.get_spent_index(&spend_hash).unwrap(), expected);
	}

	clean_output_dir(&chain_dir);
}

#[test]
fn migrate_spent_index_deletes_records_outside_active_window() {
	global::set_local_chain_type(ChainTypes::AutomatedTesting);
	global::set_local_nrd_enabled(false);
	mwc_util::init_test_logger().unwrap();
	let chain_dir = test_chain_dir("migrate_spent_index_deletes_records_outside_active_window");
	clean_output_dir(&chain_dir);
	let mut secp = Secp256k1::with_caps(ContextFlag::Commit).unwrap();

	{
		let chain = init_chain(
			&secp,
			&chain_dir,
			global::get_genesis_block(&secp, 0).unwrap(),
		);
		let kc =
			ExtKeychain::from_seed(&secp, &SecretKey::new(&secp, &mut SysRng).unwrap().0, false)
				.unwrap();
		let mut head = chain.head_header().unwrap();

		// Mine past the cut-through horizon so early blocks fall out of the
		// migration window.
		let horizon = u64::from(global::cut_through_horizon(0));
		let mut hashes = vec![head.hash(0).unwrap()];
		for height in 1..=(horizon + 10) {
			let block = prepare_block_key_idx(&mut secp, &kc, &head, &chain, height, height as u32);
			head = block.header.clone();
			chain
				.process_block(
					&mut secp,
					block,
					Options::SKIP_POW,
					std::collections::HashSet::new(),
				)
				.unwrap();
			hashes.push(head.hash(0).unwrap());
		}
		let window_start = head.height - horizon;

		let store = chain.get_store_for_tests();

		// Every applied block carries a spent index record before migration.
		{
			let batch = store.batch_read().unwrap();
			for hash in &hashes {
				batch.get_spent_index(hash).unwrap();
			}
		}

		// Plant inactive legacy records with positions that cannot be resolved.
		// Migration must delete both without trying to read compactable PMMR data.
		let old_hash = hashes[1];
		let boundary_hash = hashes[window_start as usize];
		let inactive_legacy = vec![CommitPos {
			pos: u64::MAX,
			height: 0,
		}];

		// Also plant two records that must be deleted: one selected by HEADER_HEAD
		// but absent from the canonical body chain, and one with no header at all.
		let (fork_hash, orphan_hash) = {
			let batch = store.batch_write().unwrap();
			batch
				.save_spent_index_legacy(&old_hash, &inactive_legacy)
				.unwrap();
			batch
				.save_spent_index_legacy(&boundary_hash, &inactive_legacy)
				.unwrap();
			// Extend the body head with a header-only block and make it HEADER_HEAD.
			// Migration must still anchor canonicality at the persisted body HEAD.
			let body_head_hash = head.hash(0).unwrap();
			let mut fork_header = head.clone();
			fork_header.height += 1;
			fork_header.prev_hash = body_head_hash;
			fork_header.pow.proof.nonces[0] = fork_header.pow.proof.nonces[0].wrapping_add(1);
			let fork_hash = fork_header.hash(0).unwrap();
			assert_ne!(fork_hash, body_head_hash);
			batch.save_block_header(&fork_header).unwrap();
			batch
				.save_header_head(&Tip::try_from_header(&fork_header).unwrap())
				.unwrap();
			batch
				.save_spent_index_legacy(&fork_hash, &[CommitPos { pos: 1, height: 1 }])
				.unwrap();
			let orphan_hash = Hash::from_vec(&[9u8; Hash::LEN]);
			batch
				.save_spent_index_legacy(&orphan_hash, &[CommitPos { pos: 1, height: 1 }])
				.unwrap();
			batch.set_spent_index_migrated(false).unwrap();
			batch.commit().unwrap();
			(fork_hash, orphan_hash)
		};

		{
			let txhashset = chain.get_txhashset_for_test();
			let txhashset = txhashset.read();
			Chain::migrate_spent_index(&store, &txhashset, None).unwrap();
		}

		{
			let batch = store.batch_read().unwrap();
			assert!(batch.is_spent_index_migrated().unwrap());
			for (height, hash) in hashes.iter().enumerate() {
				if (height as u64) <= window_start {
					let err = batch.get_spent_index_legacy(hash).unwrap_err();
					assert!(
						err.store_error_is_not_found(),
						"inactive record at height {} survived",
						height
					);
				} else {
					assert!(
						batch.get_spent_index(hash).is_ok(),
						"active record at height {} was deleted",
						height
					);
				}
			}
			// Per-block spent indexes are derived caches. Removing them does not
			// remove the retained full blocks, including the boundary block.
			assert!(batch.get_block(&old_hash).is_ok());
			assert!(batch.get_block(&boundary_hash).is_ok());
			let fork_err = batch.get_spent_index_legacy(&fork_hash).unwrap_err();
			assert!(fork_err.store_error_is_not_found(), "{:?}", fork_err);
			let orphan_err = batch.get_spent_index_legacy(&orphan_hash).unwrap_err();
			assert!(orphan_err.store_error_is_not_found(), "{:?}", orphan_err);
		}

		// Rebuilding the active spent-commitment index must also skip the exact
		// boundary, whose per-block spent index was deleted above.
		{
			let batch = store.batch_write().unwrap();
			batch
				.set_spent_commitment_record_index_complete(false)
				.unwrap();
			batch.commit().unwrap();
		}
		Chain::init_spent_commitment_index(&store, None).unwrap();
		let batch = store.batch_read().unwrap();
		assert!(batch.is_spent_commitment_record_index_complete().unwrap());
	}

	clean_output_dir(&chain_dir);
}

#[test]
fn spent_output_replay_within_cut_through_horizon_is_rejected() {
	global::set_local_chain_type(ChainTypes::AutomatedTesting);
	global::set_local_nrd_enabled(false);
	mwc_util::init_test_logger().unwrap();
	let chain_dir = test_chain_dir("spent_output_replay_within_cut_through_horizon");
	clean_output_dir(&chain_dir);
	let mut secp = Secp256k1::with_caps(ContextFlag::Commit).unwrap();

	{
		let chain = init_chain(
			&secp,
			&chain_dir,
			global::get_genesis_block(&secp, 0).unwrap(),
		);
		let kc =
			ExtKeychain::from_seed(&secp, &SecretKey::new(&secp, &mut SysRng).unwrap().0, false)
				.unwrap();
		let pb = ProofBuilder::new(&secp, &kc).unwrap();
		let mut head = chain.head_header().unwrap();

		for key_idx in 1..=3 {
			let block =
				prepare_block_key_idx(&mut secp, &kc, &head, &chain, u64::from(key_idx), key_idx);
			head = block.header.clone();
			chain
				.process_block(
					&mut secp,
					block,
					Options::SKIP_POW,
					std::collections::HashSet::new(),
				)
				.unwrap();
		}

		let key_id_coinbase_1 = ExtKeychainPath::new(1, 1, 0, 0, 0)
			.unwrap()
			.to_identifier()
			.unwrap();
		let key_id_coinbase_2 = ExtKeychainPath::new(1, 2, 0, 0, 0)
			.unwrap()
			.to_identifier()
			.unwrap();
		let key_id30 = ExtKeychainPath::new(3, 0, 0, 30, 0)
			.unwrap()
			.to_identifier()
			.unwrap();
		let spend = build::transaction(
			0,
			&mut secp,
			KernelFeatures::Plain {
				fee: 20000u32.try_into().unwrap(),
			},
			&[
				build::feature_input(
					consensus::MWC_FIRST_GROUP_REWARD,
					OutputFeatures::Coinbase,
					key_id_coinbase_1,
				),
				build::height_tagged_output(
					consensus::MWC_FIRST_GROUP_REWARD - 20000,
					key_id30.clone(),
					1,
				),
			],
			&kc,
			&pb,
		)
		.unwrap();
		let replayed_commitment = spend.outputs()[0].commitment();
		let create_block = prepare_block_tx(&mut secp, &kc, &head, &chain, 4, &[spend]);
		head = create_block.header.clone();
		chain
			.process_block(
				&mut secp,
				create_block,
				Options::SKIP_POW,
				std::collections::HashSet::new(),
			)
			.unwrap();

		let key_id31 = ExtKeychainPath::new(3, 0, 0, 31, 0)
			.unwrap()
			.to_identifier()
			.unwrap();
		let spend_replayed_output = build::transaction(
			0,
			&mut secp,
			KernelFeatures::Plain {
				fee: 20000u32.try_into().unwrap(),
			},
			&[
				build::feature_input(
					consensus::MWC_FIRST_GROUP_REWARD - 20000,
					OutputFeatures::Plain,
					key_id30.clone(),
				),
				build::height_tagged_output(consensus::MWC_FIRST_GROUP_REWARD - 40000, key_id31, 1),
			],
			&kc,
			&pb,
		)
		.unwrap();
		let spend_block =
			prepare_block_tx(&mut secp, &kc, &head, &chain, 5, &[spend_replayed_output]);
		head = spend_block.header.clone();
		chain
			.process_block(
				&mut secp,
				spend_block,
				Options::SKIP_POW,
				std::collections::HashSet::new(),
			)
			.unwrap();

		let recreate = build::transaction(
			0,
			&mut secp,
			KernelFeatures::Plain {
				fee: 20000u32.try_into().unwrap(),
			},
			&[
				build::feature_input(
					consensus::MWC_FIRST_GROUP_REWARD,
					OutputFeatures::Coinbase,
					key_id_coinbase_2,
				),
				build::height_tagged_output(consensus::MWC_FIRST_GROUP_REWARD - 20000, key_id30, 1),
			],
			&kc,
			&pb,
		)
		.unwrap();
		assert_eq!(recreate.outputs()[0].commitment(), replayed_commitment);
		let recreate_block = prepare_block_tx(&mut secp, &kc, &head, &chain, 6, &[recreate]);
		let err = chain
			.process_block(
				&mut secp,
				recreate_block,
				Options::SKIP_POW,
				std::collections::HashSet::new(),
			)
			.unwrap_err();
		assert!(matches!(&err, mwc_chain::Error::ReplayAttack(_, _, _)));
		assert!(err.is_bad_data());
		assert!(chain.get_unspent(replayed_commitment).unwrap().is_none());
	}

	clean_output_dir(&chain_dir);
}

#[test]
fn replay_cutoff_uses_shorter_higher_work_candidate_tip() {
	global::set_local_chain_type(ChainTypes::AutomatedTesting);
	global::set_local_nrd_enabled(false);
	mwc_util::init_test_logger().unwrap();
	let chain_dir = test_chain_dir("replay_cutoff_uses_shorter_higher_work_candidate_tip");
	clean_output_dir(&chain_dir);
	let mut secp = Secp256k1::with_caps(ContextFlag::Commit).unwrap();

	{
		let chain = init_chain(
			&secp,
			&chain_dir,
			global::get_genesis_block(&secp, 0).unwrap(),
		);
		let kc =
			ExtKeychain::from_seed(&secp, &SecretKey::new(&secp, &mut SysRng).unwrap().0, false)
				.unwrap();
		let pb = ProofBuilder::new(&secp, &kc).unwrap();
		let mut common_head = chain.head_header().unwrap();

		for key_idx in 1..=3 {
			let block = prepare_block_key_idx(
				&mut secp,
				&kc,
				&common_head,
				&chain,
				u64::from(key_idx),
				key_idx,
			);
			common_head = block.header.clone();
			chain
				.process_block(&mut secp, block, Options::SKIP_POW, HashSet::new())
				.unwrap();
		}
		let fork_head = common_head.clone();

		// Move the durable body head far enough ahead that deriving the replay
		// cutoff from it would skip the candidate spend at height 5.
		let mut main_head = common_head;
		for height in 4u32..=45 {
			let block = prepare_block_key_idx(
				&mut secp,
				&kc,
				&main_head,
				&chain,
				u64::from(height),
				height,
			);
			main_head = block.header.clone();
			chain
				.process_block(&mut secp, block, Options::SKIP_POW, HashSet::new())
				.unwrap();
		}
		assert_eq!(chain.head().unwrap().height, 45);

		let key_id_coinbase_1 = ExtKeychainPath::new(1, 1, 0, 0, 0)
			.unwrap()
			.to_identifier()
			.unwrap();
		let key_id_coinbase_2 = ExtKeychainPath::new(1, 2, 0, 0, 0)
			.unwrap()
			.to_identifier()
			.unwrap();
		let key_id30 = ExtKeychainPath::new(3, 0, 0, 30, 0)
			.unwrap()
			.to_identifier()
			.unwrap();
		let key_id31 = ExtKeychainPath::new(3, 0, 0, 31, 0)
			.unwrap()
			.to_identifier()
			.unwrap();

		let create = build::transaction(
			0,
			&mut secp,
			KernelFeatures::Plain {
				fee: 20000u32.try_into().unwrap(),
			},
			&[
				build::feature_input(
					consensus::MWC_FIRST_GROUP_REWARD,
					OutputFeatures::Coinbase,
					key_id_coinbase_1,
				),
				build::height_tagged_output(
					consensus::MWC_FIRST_GROUP_REWARD - 20000,
					key_id30.clone(),
					1,
				),
			],
			&kc,
			&pb,
		)
		.unwrap();
		let replayed_commitment = create.outputs()[0].commitment();
		let create_block =
			prepare_block_tx_key_idx(&mut secp, &kc, &fork_head, &chain, 1, 300, &[create]);
		let create_head = create_block.header.clone();
		chain
			.process_block(&mut secp, create_block, Options::SKIP_POW, HashSet::new())
			.unwrap();

		let spend = build::transaction(
			0,
			&mut secp,
			KernelFeatures::Plain {
				fee: 20000u32.try_into().unwrap(),
			},
			&[
				build::feature_input(
					consensus::MWC_FIRST_GROUP_REWARD - 20000,
					OutputFeatures::Plain,
					key_id30.clone(),
				),
				build::height_tagged_output(consensus::MWC_FIRST_GROUP_REWARD - 40000, key_id31, 1),
			],
			&kc,
			&pb,
		)
		.unwrap();
		let spend_block =
			prepare_block_tx_key_idx(&mut secp, &kc, &create_head, &chain, 1, 301, &[spend]);
		let candidate_tip = spend_block.header.clone();
		chain
			.process_block(&mut secp, spend_block, Options::SKIP_POW, HashSet::new())
			.unwrap();
		assert_eq!(candidate_tip.height, 5);
		assert_eq!(chain.head().unwrap().height, 45);

		let recreate = build::transaction(
			0,
			&mut secp,
			KernelFeatures::Plain {
				fee: 20000u32.try_into().unwrap(),
			},
			&[
				build::feature_input(
					consensus::MWC_FIRST_GROUP_REWARD,
					OutputFeatures::Coinbase,
					key_id_coinbase_2,
				),
				build::height_tagged_output(consensus::MWC_FIRST_GROUP_REWARD - 20000, key_id30, 1),
			],
			&kc,
			&pb,
		)
		.unwrap();
		assert_eq!(recreate.outputs()[0].commitment(), replayed_commitment);

		let winning_difficulty = chain.head().unwrap().total_difficulty.to_num();
		let replay = prepare_block_tx_key_idx(
			&mut secp,
			&kc,
			&candidate_tip,
			&chain,
			winning_difficulty,
			302,
			&[recreate],
		);
		assert!(replay.header.total_difficulty() > chain.head().unwrap().total_difficulty);
		let err = chain
			.process_block(&mut secp, replay, Options::SKIP_POW, HashSet::new())
			.unwrap_err();
		assert!(matches!(err, mwc_chain::Error::ReplayAttack(_, 5, 5)));
		assert_eq!(chain.head().unwrap().height, 45);
	}

	clean_output_dir(&chain_dir);
}

#[test]
fn spent_output_replay_below_cut_through_horizon_is_accepted() {
	global::set_local_chain_type(ChainTypes::AutomatedTesting);
	global::set_local_nrd_enabled(false);
	mwc_util::init_test_logger().unwrap();
	let chain_dir = test_chain_dir("spent_output_replay_below_cut_through_horizon");
	clean_output_dir(&chain_dir);
	let mut secp = Secp256k1::with_caps(ContextFlag::Commit).unwrap();

	{
		let chain = init_chain(
			&secp,
			&chain_dir,
			global::get_genesis_block(&secp, 0).unwrap(),
		);
		let kc =
			ExtKeychain::from_seed(&secp, &SecretKey::new(&secp, &mut SysRng).unwrap().0, false)
				.unwrap();
		let pb = ProofBuilder::new(&secp, &kc).unwrap();
		let mut head = chain.head_header().unwrap();

		for key_idx in 1..=3 {
			let block =
				prepare_block_key_idx(&mut secp, &kc, &head, &chain, u64::from(key_idx), key_idx);
			head = block.header.clone();
			chain
				.process_block(
					&mut secp,
					block,
					Options::SKIP_POW,
					std::collections::HashSet::new(),
				)
				.unwrap();
		}

		let key_id_coinbase_1 = ExtKeychainPath::new(1, 1, 0, 0, 0)
			.unwrap()
			.to_identifier()
			.unwrap();
		let key_id_coinbase_2 = ExtKeychainPath::new(1, 2, 0, 0, 0)
			.unwrap()
			.to_identifier()
			.unwrap();
		let key_id30 = ExtKeychainPath::new(3, 0, 0, 30, 0)
			.unwrap()
			.to_identifier()
			.unwrap();
		let spend = build::transaction(
			0,
			&mut secp,
			KernelFeatures::Plain {
				fee: 20000u32.try_into().unwrap(),
			},
			&[
				build::feature_input(
					consensus::MWC_FIRST_GROUP_REWARD,
					OutputFeatures::Coinbase,
					key_id_coinbase_1,
				),
				build::height_tagged_output(
					consensus::MWC_FIRST_GROUP_REWARD - 20000,
					key_id30.clone(),
					1,
				),
			],
			&kc,
			&pb,
		)
		.unwrap();
		let replayed_commitment = spend.outputs()[0].commitment();
		let create_block = prepare_block_tx(&mut secp, &kc, &head, &chain, 4, &[spend]);
		head = create_block.header.clone();
		chain
			.process_block(
				&mut secp,
				create_block,
				Options::SKIP_POW,
				std::collections::HashSet::new(),
			)
			.unwrap();

		let key_id31 = ExtKeychainPath::new(3, 0, 0, 31, 0)
			.unwrap()
			.to_identifier()
			.unwrap();
		let spend_replayed_output = build::transaction(
			0,
			&mut secp,
			KernelFeatures::Plain {
				fee: 20000u32.try_into().unwrap(),
			},
			&[
				build::feature_input(
					consensus::MWC_FIRST_GROUP_REWARD - 20000,
					OutputFeatures::Plain,
					key_id30.clone(),
				),
				build::height_tagged_output(consensus::MWC_FIRST_GROUP_REWARD - 40000, key_id31, 1),
			],
			&kc,
			&pb,
		)
		.unwrap();
		let spend_block =
			prepare_block_tx(&mut secp, &kc, &head, &chain, 5, &[spend_replayed_output]);
		let spent_height = spend_block.header.height;
		head = spend_block.header.clone();
		chain
			.process_block(
				&mut secp,
				spend_block,
				Options::SKIP_POW,
				std::collections::HashSet::new(),
			)
			.unwrap();

		let recreate = build::transaction(
			0,
			&mut secp,
			KernelFeatures::Plain {
				fee: 20000u32.try_into().unwrap(),
			},
			&[
				build::feature_input(
					consensus::MWC_FIRST_GROUP_REWARD,
					OutputFeatures::Coinbase,
					key_id_coinbase_2,
				),
				build::height_tagged_output(consensus::MWC_FIRST_GROUP_REWARD - 20000, key_id30, 1),
			],
			&kc,
			&pb,
		)
		.unwrap();
		assert_eq!(recreate.outputs()[0].commitment(), replayed_commitment);
		assert!(matches!(
			chain.replay_attack_check(&recreate),
			Err(mwc_chain::Error::ReplayAttack(_, _, _))
		));

		let horizon = u64::from(global::cut_through_horizon(0));
		for n in 0..=horizon {
			let key_idx = 100 + u32::try_from(n).unwrap();
			let block = prepare_block_key_idx(&mut secp, &kc, &head, &chain, 10 + n, key_idx);
			head = block.header.clone();
			chain
				.process_block(
					&mut secp,
					block,
					Options::SKIP_POW,
					std::collections::HashSet::new(),
				)
				.unwrap();
		}
		assert!(spent_height < head.height.saturating_sub(horizon));

		// The historical record is intentionally still present. This models an
		// archive node and proves that the explicit height cutoff, rather than
		// physical index pruning, makes the replay acceptable.
		let retained_spends = chain
			.get_store_for_tests()
			.batch_read()
			.unwrap()
			.get_spent_commitments(&replayed_commitment)
			.unwrap()
			.unwrap();
		assert!(retained_spends
			.iter()
			.any(|spent| spent.spending_block.height == spent_height));

		chain.replay_attack_check(&recreate).unwrap();
		let replay = prepare_block_tx(&mut secp, &kc, &head, &chain, 1000, &[recreate]);
		chain
			.process_block(
				&mut secp,
				replay,
				Options::SKIP_POW,
				std::collections::HashSet::new(),
			)
			.unwrap();
		assert!(chain.get_unspent(replayed_commitment).unwrap().is_some());
	}

	clean_output_dir(&chain_dir);
}

#[test]
fn spend_in_fork_and_compact() {
	clean_output_dir(".mwc6");
	global::set_local_chain_type(ChainTypes::AutomatedTesting);
	global::set_local_nrd_enabled(false);
	mwc_util::init_test_logger().unwrap();
	let mut secp = Secp256k1::with_caps(ContextFlag::Commit).unwrap();
	{
		let chain = init_chain(&secp, ".mwc6", global::get_genesis_block(&secp, 0).unwrap());
		let prev = chain.head_header().unwrap();
		let kc =
			ExtKeychain::from_seed(&secp, &SecretKey::new(&secp, &mut SysRng).unwrap().0, false)
				.unwrap();
		let pb = ProofBuilder::new(&secp, &kc).unwrap();

		let mut fork_head = prev;

		// mine the first block and keep track of the block_hash
		// so we can spend the coinbase later
		let b = prepare_block(&mut secp, &kc, &fork_head, &chain, 2);
		assert!(b.outputs()[0].is_coinbase());
		fork_head = b.header.clone();
		chain
			.process_block(
				&mut secp,
				b.clone(),
				Options::SKIP_POW,
				std::collections::HashSet::new(),
			)
			.unwrap();

		// Build the common prefix needed for the fork/replay scenario. Replay
		// protection is enabled for this test at every header version.
		for n in 3..5 {
			let b = prepare_block(&mut secp, &kc, &fork_head, &chain, n);
			fork_head = b.header.clone();
			chain
				.process_block(
					&mut secp,
					b,
					Options::SKIP_POW,
					std::collections::HashSet::new(),
				)
				.unwrap();
		}

		// Check the height of the "fork block".
		assert_eq!(fork_head.height, 3);
		let key_id2 = ExtKeychainPath::new(1, 2, 0, 0, 0)
			.unwrap()
			.to_identifier()
			.unwrap();
		let key_id30 = ExtKeychainPath::new(3, 0, 0, 30, 0)
			.unwrap()
			.to_identifier()
			.unwrap();
		let key_id31 = ExtKeychainPath::new(3, 0, 0, 31, 0)
			.unwrap()
			.to_identifier()
			.unwrap();

		let tx1 = build::transaction(
			0,
			&mut secp,
			KernelFeatures::Plain {
				fee: 20000u32.try_into().unwrap(),
			},
			&[
				build::feature_input(
					consensus::MWC_FIRST_GROUP_REWARD,
					OutputFeatures::Coinbase,
					key_id2.clone(),
				),
				build::height_tagged_output(
					consensus::MWC_FIRST_GROUP_REWARD - 20000,
					key_id30.clone(),
					1,
				),
			],
			&kc,
			&pb,
		)
		.unwrap();

		let next = prepare_block_tx(&mut secp, &kc, &fork_head, &chain, 7, &[tx1.clone()]);
		let main_tx1_spend_hash = next.hash(0).unwrap();
		let prev_main = next.header.clone();
		chain
			.process_block(
				&mut secp,
				next.clone(),
				Options::SKIP_POW,
				std::collections::HashSet::new(),
			)
			.unwrap();
		chain.validate(&secp, false).unwrap();

		let tx2 = build::transaction(
			0,
			&mut secp,
			KernelFeatures::Plain {
				fee: 20000u32.try_into().unwrap(),
			},
			&[
				build::feature_input(
					consensus::MWC_FIRST_GROUP_REWARD - 20000,
					OutputFeatures::Plain,
					key_id30.clone(),
				),
				build::height_tagged_output(
					consensus::MWC_FIRST_GROUP_REWARD - 40000,
					key_id31.clone(),
					1,
				),
			],
			&kc,
			&pb,
		)
		.unwrap();

		let next = prepare_block_tx(&mut secp, &kc, &prev_main, &chain, 9, &[tx2.clone()]);
		let prev_main = next.header.clone();
		chain
			.process_block(
				&mut secp,
				next,
				Options::SKIP_POW,
				std::collections::HashSet::new(),
			)
			.unwrap();

		// Full chain validation for completeness.
		chain.validate(&secp, false).unwrap();
		// check state
		let head = chain.head_header().unwrap();
		assert_eq!(head.height, 5);
		assert_eq!(head.hash(0).unwrap(), prev_main.hash(0).unwrap());
		assert!(chain
			.get_unspent(tx2.outputs()[0].commitment())
			.unwrap()
			.is_some());
		assert!(chain
			.get_unspent(tx1.outputs()[0].commitment())
			.unwrap()
			.is_none());

		// mine 2 forked blocks from the first
		let fork = prepare_block_tx(&mut secp, &kc, &fork_head, &chain, 6, &[tx1.clone()]);
		let fork_tx1_spend_hash = fork.hash(0).unwrap();
		let prev_fork = fork.header.clone();
		chain
			.process_block(
				&mut secp,
				fork,
				Options::SKIP_POW,
				std::collections::HashSet::new(),
			)
			.unwrap();

		let fork_next = prepare_block_tx(&mut secp, &kc, &prev_fork, &chain, 8, &[tx2.clone()]);
		let prev_fork = fork_next.header.clone();
		chain
			.process_block(
				&mut secp,
				fork_next,
				Options::SKIP_POW,
				std::collections::HashSet::new(),
			)
			.unwrap();

		chain.validate(&secp, false).unwrap();

		// The fork is still losing, but it was fully validated and retained. Its
		// per-block positions and exact commitment record must already be durable;
		// a later reorg must not depend on scanning output history to recover them.
		let spent_commitment = b.outputs()[0].commitment();
		let store = chain.get_store_for_tests();
		let batch = store.batch_read().unwrap();
		assert!(batch.get_spent_index(&fork_tx1_spend_hash).is_ok());
		let records = batch
			.get_spent_commitments(&spent_commitment)
			.unwrap()
			.unwrap();
		assert!(records
			.iter()
			.any(|record| { record.spending_block.hash == main_tx1_spend_hash }));
		assert!(records
			.iter()
			.any(|record| { record.spending_block.hash == fork_tx1_spend_hash }));
		drop(batch);
		drop(store);

		// check state
		let head = chain.head_header().unwrap();
		assert_eq!(head.height, 5);
		assert_eq!(head.hash(0).unwrap(), prev_main.hash(0).unwrap());
		assert!(chain
			.get_unspent(tx2.outputs()[0].commitment())
			.unwrap()
			.is_some());
		assert!(chain
			.get_unspent(tx1.outputs()[0].commitment())
			.unwrap()
			.is_none());

		// make the fork win
		let fork_next = prepare_block(&mut secp, &kc, &prev_fork, &chain, 10);
		let prev_fork = fork_next.header.clone();
		chain
			.process_block(
				&mut secp,
				fork_next,
				Options::SKIP_POW,
				std::collections::HashSet::new(),
			)
			.unwrap();
		chain.validate(&secp, false).unwrap();

		// check state
		let head = chain.head_header().unwrap();
		assert_eq!(head.height, 6);
		assert_eq!(head.hash(0).unwrap(), prev_fork.hash(0).unwrap());
		assert!(chain
			.get_unspent(tx2.outputs()[0].commitment())
			.unwrap()
			.is_some());
		assert!(chain
			.get_unspent(tx1.outputs()[0].commitment())
			.unwrap()
			.is_none());

		// add 20 blocks to go past the test horizon
		let mut prev = prev_fork;
		for n in 0..20 {
			let next = prepare_block(&mut secp, &kc, &prev, &chain, 11 + n);
			prev = next.header.clone();
			chain
				.process_block(
					&mut secp,
					next,
					Options::SKIP_POW,
					std::collections::HashSet::new(),
				)
				.unwrap();
		}

		chain.validate(&secp, false).unwrap();
		if let Err(e) = chain.compact(Arc::new(StopState::new())) {
			panic!("Error compacting chain: {:?}", e);
		}
		if let Err(e) = chain.validate(&secp, false) {
			panic!("Validation error after compacting chain: {:?}", e);
		}
	}
	// Cleanup chain directory
	clean_output_dir(".mwc6");
}

#[test]
fn compact_skips_output_pos_rebuild_when_index_complete() {
	let chain_dir = test_chain_dir("compact_skips_output_pos_rebuild_when_index_complete");
	clean_output_dir(&chain_dir);
	global::set_local_chain_type(ChainTypes::AutomatedTesting);
	global::set_local_nrd_enabled(false);
	mwc_util::init_test_logger().unwrap();
	let mut secp = Secp256k1::with_caps(ContextFlag::Commit).unwrap();
	let keychain =
		ExtKeychain::from_seed(&secp, &SecretKey::new(&secp, &mut SysRng).unwrap().0, false)
			.unwrap();
	let genesis = genesis_block(&mut secp, &keychain);
	let genesis_commit = genesis.outputs()[0].commitment();

	{
		let chain = init_chain(&secp, &chain_dir, genesis);
		let mut head = chain.head_header().unwrap();
		for n in 1..80 {
			let next = prepare_block(&mut secp, &keychain, &head, &chain, n);
			head = next.header.clone();
			chain
				.process_block(
					&mut secp,
					next,
					Options::SKIP_POW,
					std::collections::HashSet::new(),
				)
				.unwrap();
		}

		let store = chain.get_store_for_tests();
		assert!(store
			.get_output_pos_height(&genesis_commit)
			.unwrap()
			.is_some());
		{
			let batch = store.batch_write().unwrap();
			assert!(batch.is_output_pos_index_complete().unwrap());
			batch.delete_output_pos_height(&genesis_commit).unwrap();
			batch.commit().unwrap();
		}

		chain.compact(Arc::new(StopState::new())).unwrap();
		assert!(store
			.get_output_pos_height(&genesis_commit)
			.unwrap()
			.is_none());
	}

	clean_output_dir(&chain_dir);
}

#[test]
fn interrupted_compaction_recovers_recorded_body_tail() {
	let chain_dir = test_chain_dir("interrupted_compaction_recovers_recorded_body_tail");
	clean_output_dir(&chain_dir);
	global::set_local_chain_type(ChainTypes::AutomatedTesting);
	global::set_local_nrd_enabled(false);
	mwc_util::init_test_logger().unwrap();
	let mut secp = Secp256k1::with_caps(ContextFlag::Commit).unwrap();
	let keychain =
		ExtKeychain::from_seed(&secp, &SecretKey::new(&secp, &mut SysRng).unwrap().0, false)
			.unwrap();
	let genesis = genesis_block(&mut secp, &keychain);
	let restart_genesis = genesis.clone();

	let expected_tail = {
		let chain = init_chain_accepting_test_pow(&secp, &chain_dir, genesis);
		let mut head = chain.head_header().unwrap();
		for n in 1..80 {
			let next = prepare_block(&mut secp, &keychain, &head, &chain, n);
			head = next.header.clone();
			process_block(&mut secp, &chain, &next);
		}

		let store = chain.get_store_for_tests();
		let original_body_head = chain.head().unwrap();
		let original_header_head = chain.header_head().unwrap();
		let old_tail = chain.tail().unwrap();
		let horizon_height = original_body_head
			.height
			.saturating_sub(u64::from(global::cut_through_horizon(0)));
		let horizon_header = chain.get_header_by_height(horizon_height).unwrap();
		let target_body_tail = Tip::try_from_header(&horizon_header).unwrap();
		assert!(old_tail.height < target_body_tail.height);

		let marker = PendingChainOperation::Compact {
			original_body_head,
			original_header_head,
			target_body_tail,
		};
		store.set_pending_chain_operation(&marker).unwrap();

		// Model a crash after the PMMR file replacements have been flushed but
		// before BODY_TAIL is staged and the enclosing LMDB batch commits.
		{
			let header_pmmr = chain.get_header_pmmr_for_test();
			let _header_pmmr = header_pmmr.read();
			let txhashset = chain.get_txhashset_for_test();
			let mut txhashset = txhashset.write();
			let batch = store.batch_write().unwrap();
			txhashset.compact(&horizon_header, &batch).unwrap();
			drop(batch);
		}

		assert_eq!(store.tail().unwrap(), old_tail);
		assert_eq!(store.pending_chain_operation().unwrap(), Some(marker));
		mwc_chain::pipe::release_context_data(chain.get_context_id());
		drop(store);
		drop(chain);
		target_body_tail
	};

	let restarted = init_chain_accepting_test_pow(&secp, &chain_dir, restart_genesis);
	let store = restarted.get_store_for_tests();
	assert_eq!(restarted.tail().unwrap(), expected_tail);
	assert!(store.pending_chain_operation().unwrap().is_none());

	mwc_chain::pipe::release_context_data(restarted.get_context_id());
	drop(store);
	drop(restarted);
	clean_output_dir(&chain_dir);
}

/// Test ability to retrieve block headers for a given output
#[test]
fn output_header_mappings() {
	let chain_dir = test_chain_dir("output_header_mappings");
	clean_output_dir(&chain_dir);
	global::set_local_chain_type(ChainTypes::AutomatedTesting);
	global::set_local_nrd_enabled(false);
	mwc_util::init_test_logger().unwrap();
	let mut secp = Secp256k1::with_caps(ContextFlag::Commit).unwrap();
	{
		clean_output_dir(&chain_dir);
		let chain = init_chain(
			&secp,
			&chain_dir,
			global::get_genesis_block(&secp, 0).unwrap(),
		);
		let keychain =
			ExtKeychain::from_seed(&secp, &SecretKey::new(&secp, &mut SysRng).unwrap().0, false)
				.unwrap();
		let mut reward_outputs = vec![];

		let mut cache_values = consensus::DifficultyCache::new();

		for n in 1..15 {
			let prev = chain.head_header().unwrap();
			let next_header_info = consensus::next_difficulty(
				0,
				prev.height + 1,
				chain.difficulty_iter().unwrap(),
				&mut cache_values,
			)
			.unwrap();
			let pk = ExtKeychainPath::new(1, n as u32, 0, 0, 0)
				.unwrap()
				.to_identifier()
				.unwrap();
			let binding = chain
				.coinbase_binding_for_template(
					&mut secp,
					&prev,
					&mwc_core::core::TransactionBody::empty(),
				)
				.unwrap();
			let (output, kernel, opening) = libtx::reward::output_s2c(
				0,
				&keychain,
				&libtx::ProofBuilder::new(&secp, &keychain).unwrap(),
				&pk,
				0,
				prev.height + 1,
				&mut secp,
				binding.digest().unwrap(),
			)
			.unwrap();
			let reward = (output, kernel);
			reward_outputs.push(reward.0.clone());
			let mut b = Block::new(
				0,
				&prev,
				&[],
				next_header_info.clone().difficulty,
				reward,
				&mut secp,
			)
			.unwrap();
			b.header.timestamp = prev.timestamp + Duration::seconds(60);
			b.header.pow.secondary_scaling = next_header_info.secondary_scaling;

			b.coinbase_opening =
				consensus::is_coinbase_binding_enabled(0, b.header.height).then_some(opening);
			chain.set_txhashset_roots(&secp, &mut b).unwrap();

			let edge_bits = global::min_edge_bits(0);
			b.header.pow.proof.edge_bits = edge_bits;
			pow::pow_size(
				0,
				&mut b.header,
				next_header_info.difficulty,
				global::proofsize(0),
				edge_bits,
			)
			.unwrap();
			b.header.pow.proof.edge_bits = edge_bits;

			chain
				.process_block(
					&mut secp,
					b,
					Options::MINE,
					std::collections::HashSet::new(),
				)
				.unwrap();

			let header_for_output = chain
				.get_header_for_output(reward_outputs[n - 1].commitment())
				.unwrap();
			assert_eq!(header_for_output.height, n as u64);
		}
		chain.validate(&secp, false).unwrap();

		// Check all output positions are as expected
		for n in 1..15 {
			let header_for_output = chain
				.get_header_for_output(reward_outputs[n - 1].commitment())
				.unwrap();
			assert_eq!(header_for_output.height, n as u64);
		}
	}
	// Cleanup chain directory
	clean_output_dir(&chain_dir);
}

/// Build a negative output. This function must not be used outside of tests.
/// The commitment will be an inversion of the value passed in and the value is
/// subtracted from the sum.
fn build_output_negative<K, B>(value: u64, key_id: Identifier) -> Box<Append<K, B>>
where
	K: Keychain,
	B: ProofBuild,
{
	Box::new(
		move |build, acc| -> Result<(Transaction, BlindSum), Error> {
			let (tx, sum) = acc?;

			// TODO: proper support for different switch commitment schemes
			let switch = SwitchCommitmentType::Regular;

			// Keep the output commitment inverted for this negative-output test, but build
			// the temporary proof against a matching normal commitment. proof::create
			// validates its commitment argument, and this proof is replaced before block
			// validation below.
			// Reason for that - rengeproof validating input data, so the real commit must match expected
			//  values now. Invert commitment will fail the test, that is why proof_commit is introduced.
			let output_commit = build.keychain.commit(build.secp, value, &key_id, switch)?;
			let proof_commit = build.keychain.commit(build.secp, 0, &key_id, switch)?;

			// invert commitment
			let commit = build.secp.commit_sum(vec![], vec![output_commit])?;

			eprintln!("Building output: {}, {:?}", value, commit);

			// Build a valid placeholder proof; the test replaces it before block validation.
			let proof = proof::create(
				build.secp,
				build.keychain,
				build.builder,
				0,
				&key_id,
				switch,
				proof_commit,
			)?;

			// we return the output and the value is subtracted instead of added
			Ok((
				tx.with_output(0, Output::new(OutputFeatures::Plain, commit, proof))?,
				sum.sub_key_id(key_id.to_value_path(value).unwrap()),
			))
		},
	)
}

/// Test the duplicate rangeproof bug
#[test]
fn test_overflow_cached_rangeproof() {
	clean_output_dir(".mwc_overflow");
	global::set_local_chain_type(ChainTypes::AutomatedTesting);
	global::set_local_nrd_enabled(false);
	mwc_util::init_test_logger().unwrap();
	let mut secp = Secp256k1::with_caps(ContextFlag::Commit).unwrap();
	{
		let chain = init_chain(
			&secp,
			".mwc_overflow",
			global::get_genesis_block(&secp, 0).unwrap(),
		);
		let prev = chain.head_header().unwrap();
		let kc =
			ExtKeychain::from_seed(&secp, &SecretKey::new(&secp, &mut SysRng).unwrap().0, false)
				.unwrap();
		let pb = ProofBuilder::new(&secp, &kc).unwrap();

		let mut head = prev;

		// mine the first block and keep track of the block_hash
		// so we can spend the coinbase later
		let b = prepare_block(&mut secp, &kc, &head, &chain, 2);

		assert!(b.outputs()[0].is_coinbase());
		head = b.header.clone();
		chain
			.process_block(
				&mut secp,
				b.clone(),
				Options::SKIP_POW,
				std::collections::HashSet::new(),
			)
			.unwrap();

		// now mine three further blocks
		for n in 3..6 {
			let b = prepare_block(&mut secp, &kc, &head, &chain, n);
			head = b.header.clone();
			chain
				.process_block(
					&mut secp,
					b,
					Options::SKIP_POW,
					std::collections::HashSet::new(),
				)
				.unwrap();
		}

		// create a few keys for use in txns
		let key_id2 = ExtKeychainPath::new(1, 2, 0, 0, 0)
			.unwrap()
			.to_identifier()
			.unwrap();
		let key_id30 = ExtKeychainPath::new(3, 0, 0, 30, 0)
			.unwrap()
			.to_identifier()
			.unwrap();
		let key_id31 = ExtKeychainPath::new(3, 0, 0, 31, 0)
			.unwrap()
			.to_identifier()
			.unwrap();
		let key_id32 = ExtKeychainPath::new(3, 0, 0, 32, 0)
			.unwrap()
			.to_identifier()
			.unwrap();

		// build a regular transaction so we have a rangeproof to copy
		let tx1 = build::transaction(
			0,
			&mut secp,
			KernelFeatures::Plain {
				fee: 20000u32.try_into().unwrap(),
			},
			&[
				build::feature_input(
					consensus::calc_mwc_block_reward(0, chain.head().unwrap().height),
					OutputFeatures::Coinbase,
					key_id2.clone(),
				),
				build::height_tagged_output(
					consensus::calc_mwc_block_reward(0, chain.head().unwrap().height) - 20000,
					key_id30.clone(),
					1,
				),
			],
			&kc,
			&pb,
		)
		.unwrap();

		// mine block with tx1
		let next = prepare_block_tx(&mut secp, &kc, &head, &chain, 7, &[tx1.clone()]);
		let prev_main = next.header.clone();
		chain
			.process_block(
				&mut secp,
				next.clone(),
				Options::SKIP_POW,
				std::collections::HashSet::new(),
			)
			.unwrap();
		chain.validate(&secp, false).unwrap();

		// create a second tx that contains a negative output
		// and a positive output for 1m mwc
		let tx2_fee = 20u32;
		let mut tx2 = build::transaction(
			0,
			&mut secp,
			KernelFeatures::Plain {
				fee: tx2_fee.try_into().unwrap(),
			},
			&[
				build::feature_input(
					consensus::calc_mwc_block_reward(0, chain.head().unwrap().height) - 20000,
					OutputFeatures::Plain,
					key_id30.clone(),
				),
				build::height_tagged_output(
					consensus::calc_mwc_block_reward(0, chain.head().unwrap().height)
						- 20000
						- u64::from(tx2_fee)
						+ 1_000_000_000_000_000,
					key_id31.clone(),
					1,
				),
				build_output_negative(1_000_000_000_000_000, key_id32.clone()),
			],
			&kc,
			&pb,
		)
		.unwrap();

		// make sure tx1 only has one output as expected
		assert_eq!(tx1.body.outputs.len(), 1);
		let last_rp = tx1.body.outputs[0].proof;

		// overwrite all our rangeproofs with the rangeproof from last block
		for i in 0..tx2.body.outputs.len() {
			tx2.body.outputs[i].proof = last_rp;
		}

		let next = prepare_block_tx(&mut secp, &kc, &prev_main, &chain, 8, &[tx2.clone()]);
		// process_block fails with verifier_cache disabled or with correct verifier_cache
		// implementations
		let res = chain.process_block(
			&mut secp,
			next,
			Options::SKIP_POW,
			std::collections::HashSet::new(),
		);

		assert!(matches!(
			res,
			Err(mwc_chain::Error::Block(block::Error::Transaction(
				transaction::Error::Secp(secp::Error::InvalidRangeProof)
			)))
		));
	}
	clean_output_dir(".mwc_overflow");
}

// Use diff as both diff *and* key_idx for convenience (deterministic private key for test blocks)
fn prepare_block<K>(
	secp: &mut Secp256k1,
	kc: &K,
	prev: &BlockHeader,
	chain: &Chain,
	diff: u64,
) -> Block
where
	K: Keychain,
{
	let key_idx = diff as u32;
	prepare_block_key_idx(secp, kc, prev, chain, diff, key_idx)
}

fn prepare_block_key_idx<K>(
	secp: &mut Secp256k1,
	kc: &K,
	prev: &BlockHeader,
	chain: &Chain,
	diff: u64,
	key_idx: u32,
) -> Block
where
	K: Keychain,
{
	let mut b = prepare_block_nosum(secp, kc, prev, chain, diff, key_idx, &[]);
	chain.set_txhashset_roots(secp, &mut b).unwrap();
	b
}

// Use diff as both diff *and* key_idx for convenience (deterministic private key for test blocks)
fn prepare_block_tx<K>(
	secp: &mut Secp256k1,
	kc: &K,
	prev: &BlockHeader,
	chain: &Chain,
	diff: u64,
	txs: &[Transaction],
) -> Block
where
	K: Keychain,
{
	let key_idx = diff as u32;
	prepare_block_tx_key_idx(secp, kc, prev, chain, diff, key_idx, txs)
}

fn prepare_block_tx_key_idx<K>(
	secp: &mut Secp256k1,
	kc: &K,
	prev: &BlockHeader,
	chain: &Chain,
	diff: u64,
	key_idx: u32,
	txs: &[Transaction],
) -> Block
where
	K: Keychain,
{
	let mut b = prepare_block_nosum(secp, kc, prev, chain, diff, key_idx, txs);
	chain.set_txhashset_roots(secp, &mut b).unwrap();
	b
}

fn prepare_block_nosum<K>(
	secp: &mut Secp256k1,
	kc: &K,
	prev: &BlockHeader,
	chain: &Chain,
	diff: u64,
	key_idx: u32,
	txs: &[Transaction],
) -> Block
where
	K: Keychain,
{
	let context_id = prev.pow.proof.context_id;
	let proof_size = global::proofsize(context_id);
	let key_id = ExtKeychainPath::new(1, key_idx, 0, 0, 0)
		.unwrap()
		.to_identifier()
		.unwrap();

	let fees = txs.iter().map(|tx| tx.fee().unwrap()).sum();
	let aggregate = mwc_core::core::transaction::aggregate(context_id, txs, secp).unwrap();
	let binding = chain
		.coinbase_binding_for_template(secp, prev, &aggregate.body)
		.unwrap();
	let (output, kernel, opening) = libtx::reward::output_s2c(
		context_id,
		kc,
		&libtx::ProofBuilder::new(secp, kc).unwrap(),
		&key_id,
		fees,
		prev.height + 1,
		secp,
		binding.digest().unwrap(),
	)
	.unwrap();
	let reward = (output, kernel);
	let mut b = match Block::new(
		context_id,
		prev,
		txs,
		Difficulty::from_num(diff),
		reward,
		secp,
	) {
		Err(e) => panic!("{:?}", e),
		Ok(b) => b,
	};
	b.coinbase_opening =
		consensus::is_coinbase_binding_enabled(context_id, b.header.height).then_some(opening);
	b.header.timestamp = prev.timestamp + Duration::seconds(60);
	b.header.pow.total_difficulty = (prev.total_difficulty() + Difficulty::from_num(diff)).unwrap();
	b.header.pow.proof = pow::Proof::random(context_id, proof_size).unwrap();
	b
}

#[test]
#[ignore]
fn actual_diff_iter_output() {
	global::set_local_chain_type(ChainTypes::AutomatedTesting);
	global::set_local_nrd_enabled(false);
	let secp = Secp256k1::with_caps(ContextFlag::Commit).unwrap();
	let genesis_block = global::get_genesis_block(&secp, 0).unwrap();
	let chain = Chain::init(
		&secp,
		0,
		"../.mwc".to_string(),
		Arc::new(NoopAdapter {}),
		genesis_block,
		pow::verify_size,
		false,
		HashSet::new(),
		None,
		None,
		false,
	)
	.unwrap();
	let iter = chain.difficulty_iter().unwrap();
	let mut last_time = 0;
	let mut first = true;
	for elem in iter.into_iter() {
		let elem = elem.unwrap();
		if first {
			last_time = elem.timestamp;
			first = false;
		}
		println!(
			"next_difficulty time: {}, diff: {}, duration: {} ",
			elem.timestamp,
			elem.difficulty.to_num(),
			last_time - elem.timestamp
		);
		last_time = elem.timestamp;
	}
}
