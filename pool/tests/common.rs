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

//! Common test functions

#[path = "common/chain.rs"]
mod chain;
pub use self::chain::{
	add_block, add_some_blocks, init_chain, init_transaction_pool, PoolTestChainAdapter,
};
use mwc_core::consensus;
use mwc_core::core::{Block, BlockHeader, KernelFeatures, OutputFeatures, Transaction, TxKernel};
use mwc_core::libtx::ProofBuilder;
use mwc_crates::secp::{ContextFlag, Secp256k1};
use mwc_keychain::{BlindingFactor, ExtKeychain, Keychain};
use mwc_pool::types::{PoolError, TxSource};
use std::convert::TryInto;
use std::fs;

#[allow(unused_macros)]
macro_rules! submit_to_pool {
	($pool:expr, $src:expr, $tx:expr, $stem:expr, $header:expr, $secp:expr) => {{
		let tx_pool_lock = mwc_crates::parking_lot::RecursiveRwLock::new($pool);
		let result = mwc_pool::TransactionPool::submit_to_pool(
			&tx_pool_lock,
			$src,
			$tx,
			$stem,
			$header,
			$secp,
		);
		$pool = tx_pool_lock.into_inner();
		result
	}};
}
#[allow(unused_imports)]
pub(crate) use submit_to_pool;

#[allow(unused_imports)]
pub use mwc_core::libtx::build;

fn lock_height_error(_: mwc_chain::Error) -> PoolError {
	PoolError::ImmatureTransaction
}

pub fn genesis_block<K: Keychain>(keychain: &K) -> Block {
	let mut secp = Secp256k1::with_caps(ContextFlag::Commit).unwrap();
	chain::pool_genesis(&mut secp, keychain)
}

pub fn test_transaction_spending_coinbase<K>(
	secp: &mut Secp256k1,
	keychain: &K,
	header: &BlockHeader,
	output_values: Vec<u64>,
) -> Transaction
where
	K: Keychain,
{
	let output_sum = output_values.iter().sum::<u64>() as i64;

	let coinbase_reward: u64 = consensus::MWC_FIRST_GROUP_REWARD;

	let fees: i64 = coinbase_reward as i64 - output_sum;
	assert!(fees >= 0);

	let mut tx_elements = Vec::new();

	// single input spending a single coinbase (deterministic key_id aka height)
	{
		let key_id = ExtKeychain::derive_key_id(1, header.height as u32, 0, 0, 0).unwrap();
		tx_elements.push(build::feature_input(
			coinbase_reward,
			OutputFeatures::Coinbase,
			key_id,
		));
	}

	for output_value in output_values {
		let key_id = ExtKeychain::derive_key_id(3, output_value as u32, 0, 0, 0).unwrap();
		tx_elements.push(build::height_tagged_output(output_value, key_id, 1));
	}

	build::transaction(
		0,
		secp,
		KernelFeatures::Plain {
			fee: (fees as u64).try_into().unwrap(),
		},
		&tx_elements,
		keychain,
		&ProofBuilder::new(secp, keychain).unwrap(),
	)
	.unwrap()
}

pub fn test_transaction<K>(
	secp: &mut Secp256k1,
	keychain: &K,
	input_values: Vec<u64>,
	output_values: Vec<u64>,
) -> Transaction
where
	K: Keychain,
{
	let input_sum = input_values.iter().sum::<u64>() as i64;
	let output_sum = output_values.iter().sum::<u64>() as i64;
	let fees: i64 = input_sum - output_sum;
	assert!(fees >= 0);

	test_transaction_with_kernel_features(
		secp,
		keychain,
		input_values,
		output_values,
		KernelFeatures::Plain {
			fee: (fees as u64).try_into().unwrap(),
		},
	)
}

pub fn test_transaction_with_kernel_features<K>(
	secp: &mut Secp256k1,
	keychain: &K,
	input_values: Vec<u64>,
	output_values: Vec<u64>,
	kernel_features: KernelFeatures,
) -> Transaction
where
	K: Keychain,
{
	let mut tx_elements = Vec::new();

	for input_value in input_values {
		let key_id = ExtKeychain::derive_key_id(3, input_value as u32, 0, 0, 0).unwrap();
		tx_elements.push(build::feature_input(
			input_value,
			OutputFeatures::Plain,
			key_id,
		));
	}

	for output_value in output_values {
		let key_id = ExtKeychain::derive_key_id(3, output_value as u32, 0, 0, 0).unwrap();
		tx_elements.push(build::height_tagged_output(output_value, key_id, 1));
	}

	build::transaction(
		0,
		secp,
		kernel_features,
		&tx_elements,
		keychain,
		&ProofBuilder::new(secp, keychain).unwrap(),
	)
	.unwrap()
}

pub fn test_transaction_with_kernel<K>(
	secp: &mut Secp256k1,
	keychain: &K,
	input_values: Vec<u64>,
	output_values: Vec<u64>,
	kernel: TxKernel,
	excess: BlindingFactor,
) -> Transaction
where
	K: Keychain,
{
	let mut tx_elements = Vec::new();

	for input_value in input_values {
		let key_id = ExtKeychain::derive_key_id(3, input_value as u32, 0, 0, 0).unwrap();
		tx_elements.push(build::feature_input(
			input_value,
			OutputFeatures::Plain,
			key_id,
		));
	}

	for output_value in output_values {
		let key_id = ExtKeychain::derive_key_id(3, output_value as u32, 0, 0, 0).unwrap();
		tx_elements.push(build::height_tagged_output(output_value, key_id, 1));
	}

	build::transaction_with_kernel(
		0,
		secp,
		&tx_elements,
		kernel,
		excess,
		keychain,
		&ProofBuilder::new(secp, keychain).unwrap(),
	)
	.unwrap()
}

pub fn test_source() -> TxSource {
	TxSource::Broadcast
}

pub fn clean_output_dir(db_root: String) {
	if let Err(e) = fs::remove_dir_all(db_root) {
		if e.kind() != std::io::ErrorKind::NotFound {
			println!("cleaning output dir failed - {:?}", e)
		}
	}
}
