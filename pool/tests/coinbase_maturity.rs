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

pub mod common;

use crate::common::*;
use mwc_core::global;
use mwc_crates::rand::rngs::SysRng;
use mwc_crates::secp::{ContextFlag, Secp256k1, SecretKey};
use mwc_keychain::{ExtKeychain, Keychain};
use mwc_pool::types::PoolError;
use std::sync::Arc;

/// Test we correctly verify coinbase maturity when adding txs to the pool.
#[test]
fn test_coinbase_maturity() {
	mwc_util::init_test_logger().unwrap();
	global::set_local_chain_type(global::ChainTypes::AutomatedTesting);
	global::set_local_nrd_enabled(false);
	global::set_local_accept_fee_base(50_000_000).unwrap();
	let mut secp = Secp256k1::with_caps(ContextFlag::Commit).unwrap();
	let keychain: ExtKeychain =
		ExtKeychain::from_seed(&secp, &SecretKey::new(&secp, &mut SysRng).unwrap().0, false)
			.unwrap();

	let db_root = "target/.coinbase_maturity";
	clean_output_dir(db_root.into());

	let genesis = genesis_block(&keychain);
	let chain = Arc::new(init_chain(&secp, db_root, genesis));

	// Initialize a new pool with our chain adapter.
	let mut pool = init_transaction_pool(Arc::new(PoolTestChainAdapter {
		chain: chain.clone(),
	}));

	// Add a single block, introducing coinbase output to be spent later.
	add_block(&mut secp, &chain, &[], &keychain);

	let header_1 = chain.get_header_by_height(1).unwrap();
	let tx = test_transaction_spending_coinbase(&mut secp, &keychain, &header_1, vec![100]);

	// Coinbase is not yet matured and cannot be spent.
	let header = chain.head_header().unwrap();
	assert!(matches!(
		submit_to_pool!(pool, test_source(), tx.clone(), true, &header, &mut secp),
		Err(PoolError::ImmatureCoinbase)
	));

	// Add 2 more blocks. Original coinbase output is now matured and can be spent.
	add_some_blocks(&mut secp, &chain, 2, &keychain);
	let header = chain.head_header().unwrap();
	assert!(submit_to_pool!(pool, test_source(), tx.clone(), true, &header, &mut secp).is_ok());
	assert_eq!(pool.stempool.size(), 1);

	clean_output_dir(db_root.into());
}
