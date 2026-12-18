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

//! Common fuzz-test helpers.
//!
//! This module is compiled for the `pool/fuzz` libFuzzer targets, not for
//! production transaction-pool code. `PoolFuzzer::new` intentionally seeds its
//! keychain from `SysRng`, so keys and key-dependent generated transactions vary
//! across fixture constructions. Within one fixture, derived key paths, genesis
//! blocks, PMMR roots, short chains, and transactions are built predictably from
//! that seed.
//! `unwrap`/`expect` calls in this file are intentional harness invariants. If
//! one of them fails, the fuzz environment or per-fixture setup is
//! broken, so panicking is preferable to hiding the failure as a recoverable pool
//! validation result. Production code should continue returning typed errors.
//! Unchecked numeric conversions, wrapping arithmetic, and panicking timestamp
//! arithmetic in these helpers are also fuzz-only fixture behavior: they may
//! collapse arbitrary generated values onto repeatable per-fixture key paths or
//! abort impossible synthetic-chain states, which is acceptable here because
//! this code does not derive production wallet/user keys.

#[path = "../../tests/common/chain.rs"]
mod chain;
use self::chain::PoolTestChainAdapter;
use mwc_chain::Chain;
use mwc_core::core::{KernelFeatures, OutputFeatures, Transaction};
use mwc_core::libtx::{build, ProofBuilder};
use mwc_crates::parking_lot::RecursiveRwLock;
use mwc_crates::rand::rngs::SysRng;
use mwc_crates::secp::{ContextFlag, Secp256k1, SecretKey};
use mwc_keychain::{ExtKeychain, Keychain};
use mwc_pool::types::{NoopPoolAdapter, PoolError, TxSource};
use mwc_pool::TransactionPool;
use std::convert::TryInto;
use std::fs;
use std::sync::Arc;

pub fn fuzz_tx_source(nonce: u8) -> TxSource {
	if nonce < 51 {
		TxSource::PushApi
	} else if nonce < 102 {
		TxSource::Broadcast
	} else if nonce < 153 {
		TxSource::Fluff
	} else if nonce < 204 {
		TxSource::EmbargoExpired
	} else {
		TxSource::Deaggregate
	}
}

fn lock_height_error(e: mwc_chain::Error) -> PoolError {
	match e {
		mwc_chain::Error::TxLockHeight => PoolError::ImmatureTransaction,
		_ => PoolError::Other(format!("failed to verify tx lock height, {}", e)),
	}
}

pub fn clean_output_dir(db_root: String) {
	if let Err(e) = fs::remove_dir_all(db_root) {
		if e.kind() != std::io::ErrorKind::NotFound {
			panic!("cleaning output dir failed - {:?}", e);
		}
	}
}

/// Fuzz fixture used by the fuzz target.
///
/// Each construction uses a fresh random keychain seed from `SysRng`. The
/// synthetic chain and transactions are therefore stable only within that
/// `PoolFuzzer` instance, not across separate harness runs.
///
/// Setup/build methods intentionally panic on failed fixture invariants. The
/// fuzz target handles malformed serialized transactions at its input boundary;
/// this helper is not production code and does not model recoverable errors.
pub struct PoolFuzzer {
	pub chain: Arc<Chain>,
	pub secp: Secp256k1,
	pub keychain: ExtKeychain,
	pub pool: RecursiveRwLock<TransactionPool<PoolTestChainAdapter, NoopPoolAdapter>>,
}

impl PoolFuzzer {
	pub fn new(db_root: &str) -> Self {
		let mut secp = Secp256k1::with_caps(ContextFlag::Commit).unwrap();
		let keychain: ExtKeychain =
			ExtKeychain::from_seed(&secp, &SecretKey::new(&secp, &mut SysRng).unwrap().0, false)
				.unwrap();

		clean_output_dir(db_root.into());

		let genesis = chain::pool_genesis(&mut secp, &keychain);
		let chain = Arc::new(chain::init_chain(&secp, db_root, genesis));

		// Initialize a new pool with our chain adapter.
		let pool = chain::init_transaction_pool(Arc::new(PoolTestChainAdapter {
			chain: chain.clone(),
		}));

		chain::add_some_blocks(&mut secp, &chain, 3, &keychain);
		Self {
			chain,
			secp,
			keychain,
			pool: RecursiveRwLock::new(pool),
		}
	}

	pub fn test_transaction_spending_coinbase(&mut self, output_values: Vec<u64>) -> Transaction {
		let header = self.chain.get_header_by_height(1).unwrap();

		// Fuzz-only fixture math: unchecked wrapping is accepted so arbitrary
		// generated amounts can still drive deterministic transaction building.
		let mut output_sum = 0u64;
		for &s in output_values.iter() {
			output_sum = output_sum.overflowing_add(s).0;
		}

		let coinbase_reward: u64 = 2_380_952_380;
		let fees = coinbase_reward.overflowing_sub(output_sum).0;

		let mut tx_elements = Vec::new();

		// single input spending a single coinbase (deterministic key_id aka height)
		{
			// Fuzz-only key path construction: unchecked narrowing to u32 is
			// accepted for deterministic fixture keys.
			let key_id = ExtKeychain::derive_key_id(1, header.height as u32, 0, 0, 0).unwrap();
			tx_elements.push(build::feature_input(
				coinbase_reward,
				OutputFeatures::Coinbase,
				key_id,
			));
		}

		for output_value in output_values {
			// Fuzz-only key path construction: unchecked narrowing of arbitrary
			// output values is accepted; collisions only reuse fixture keys here.
			let key_id = ExtKeychain::derive_key_id(3, output_value as u32, 0, 0, 0).unwrap();
			tx_elements.push(build::height_tagged_output(output_value, key_id, 1));
		}

		let keychain = &self.keychain;
		let secp = &mut self.secp;
		let proof_builder = ProofBuilder::new(secp, keychain).unwrap();

		build::transaction(
			0,
			secp,
			KernelFeatures::Plain {
				// Fuzz-only fee conversion: unchecked fixture fees are accepted
				// here, and invalid values should abort harness setup loudly.
				fee: fees.try_into().unwrap(),
			},
			&tx_elements,
			keychain,
			&proof_builder,
		)
		.unwrap()
	}

	// Same as from pool/tests/common.rs,
	//   with changes for summing inputs and outputs
	pub fn test_transaction(
		&mut self,
		input_values: Vec<u64>,
		output_values: Vec<u64>,
	) -> Transaction {
		// Fuzz-only fixture math: unchecked wrapping is accepted so arbitrary
		// generated amounts can still drive deterministic transaction building.
		let mut input_sum = 0u64;
		for &s in input_values.iter() {
			input_sum = input_sum.overflowing_add(s).0;
		}

		let mut output_sum = 0u64;
		for &s in output_values.iter() {
			output_sum = output_sum.overflowing_add(s).0;
		}

		let fees = input_sum.overflowing_sub(output_sum).0;

		self.test_transaction_with_kernel_features(
			input_values,
			output_values,
			KernelFeatures::Plain {
				// Fuzz-only fee conversion: unchecked fixture fees are accepted
				// here, and invalid values should abort harness setup loudly.
				fee: fees.try_into().unwrap(),
			},
		)
	}

	pub fn test_transaction_with_kernel_features(
		&mut self,
		input_values: Vec<u64>,
		output_values: Vec<u64>,
		kernel_features: KernelFeatures,
	) -> Transaction {
		let mut tx_elements = Vec::new();

		for input_value in input_values {
			// Fuzz-only key path construction: unchecked narrowing of arbitrary
			// input values is accepted; collisions only reuse fixture keys here.
			let key_id = ExtKeychain::derive_key_id(3, input_value as u32, 0, 0, 0).unwrap();
			tx_elements.push(build::feature_input(
				input_value,
				OutputFeatures::Plain,
				key_id,
			));
		}

		for output_value in output_values {
			// Fuzz-only key path construction: unchecked narrowing of arbitrary
			// output values is accepted; collisions only reuse fixture keys here.
			let key_id = ExtKeychain::derive_key_id(3, output_value as u32, 0, 0, 0).unwrap();
			tx_elements.push(build::height_tagged_output(output_value, key_id, 1));
		}

		let keychain = &self.keychain;
		let secp = &mut self.secp;
		let proof_builder = ProofBuilder::new(secp, keychain).unwrap();

		build::transaction(
			0,
			secp,
			kernel_features,
			&tx_elements,
			keychain,
			&proof_builder,
		)
		.unwrap()
	}
}
