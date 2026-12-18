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

//! Chain and transaction pool fixtures shared by the integration tests and fuzzer.

#[path = "../../../tests/common/genesis.rs"]
mod genesis;

use mwc_chain::types::{NoopAdapter, Options};
use mwc_chain::Chain;
use mwc_core::consensus;
use mwc_core::core::hash::Hash;
use mwc_core::core::{
	Block, BlockHeader, BlockSums, Inputs, Output, OutputIdentifier, Transaction,
};
use mwc_core::global;
use mwc_core::libtx::{reward, ProofBuilder};
use mwc_core::pow;
use mwc_crates::chrono::Duration;
use mwc_crates::secp::Secp256k1;
use mwc_keychain::{ExtKeychain, ExtKeychainPath, Keychain};
use mwc_pool::types::*;
use mwc_pool::TransactionPool;
use std::collections::HashSet;
use std::sync::Arc;

pub fn pool_genesis<K: Keychain>(secp: &mut Secp256k1, keychain: &K) -> Block {
	let key_id = ExtKeychain::derive_key_id(1, 0, 0, 0, 0).unwrap();
	genesis::genesis_with_reward(secp, keychain, &key_id)
}

pub fn init_chain(secp: &Secp256k1, dir_name: &str, genesis: Block) -> Chain {
	Chain::init(
		secp,
		0,
		dir_name.to_string(),
		Arc::new(NoopAdapter {}),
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

pub fn add_some_blocks<K>(secp: &mut Secp256k1, chain: &Chain, count: u64, keychain: &K)
where
	K: Keychain,
{
	for _ in 0..count {
		add_block(secp, chain, &[], keychain);
	}
}

pub fn add_block<K>(secp: &mut Secp256k1, chain: &Chain, txs: &[Transaction], keychain: &K)
where
	K: Keychain,
{
	let prev = chain.head_header().unwrap();
	let height = prev.height + 1;
	let mut cache_values = consensus::DifficultyCache::new();
	let next_header_info = consensus::next_difficulty(
		0,
		height,
		chain.difficulty_iter().unwrap(),
		&mut cache_values,
	)
	.unwrap();
	let fee = txs.iter().map(|x| x.fee().unwrap()).sum();
	let key_id = ExtKeychainPath::new(1, height as u32, 0, 0, 0)
		.unwrap()
		.to_identifier()
		.unwrap();
	let aggregate = mwc_core::core::transaction::aggregate(0, txs, secp).unwrap();
	let binding = chain
		.coinbase_binding_for_template(secp, &prev, &aggregate.body)
		.unwrap();
	let builder = ProofBuilder::new(secp, keychain).unwrap();
	let (output, kernel, opening) = reward::output_s2c(
		0,
		keychain,
		&builder,
		&key_id,
		fee,
		height,
		secp,
		binding.digest().unwrap(),
	)
	.unwrap();
	let reward = (output, kernel);

	let mut block = Block::new(
		0,
		&prev,
		txs,
		next_header_info.clone().difficulty,
		reward,
		secp,
	)
	.unwrap();

	block.coinbase_opening = consensus::is_coinbase_binding_enabled(0, height).then_some(opening);

	block.header.timestamp = prev.timestamp + Duration::seconds(60);
	block.header.pow.secondary_scaling = next_header_info.secondary_scaling;

	chain.set_txhashset_roots(secp, &mut block).unwrap();

	let edge_bits = global::min_edge_bits(0);
	block.header.pow.proof.edge_bits = edge_bits;
	pow::pow_size(
		0,
		&mut block.header,
		next_header_info.difficulty,
		global::proofsize(0),
		edge_bits,
	)
	.unwrap();

	chain
		.process_block(secp, block, Options::NONE, std::collections::HashSet::new())
		.unwrap();
}

#[derive(Clone)]
pub struct PoolTestChainAdapter {
	pub chain: Arc<Chain>,
}

impl BlockChain for PoolTestChainAdapter {
	fn verify_tx_not_confirmed(&self, tx: &Transaction) -> Result<(), PoolError> {
		if self
			.chain
			.has_mined_kernel(tx)
			.map_err(|e| PoolError::Other(format!("failed to check mined kernels, {}", e)))?
		{
			return Err(PoolError::TransactionAlreadyConfirmed);
		}
		Ok(())
	}

	fn chain_head(&self) -> Result<BlockHeader, PoolError> {
		self.chain
			.head_header()
			.map_err(|e| PoolError::Other(format!("failed to get chain head, {}", e)))
	}

	fn get_block_header(&self, hash: &Hash) -> Result<BlockHeader, PoolError> {
		self.chain
			.get_block_header(hash)
			.map_err(|e| PoolError::Other(format!("failed to get block header, {}", e)))
	}

	fn get_block_sums(&self, hash: &Hash) -> Result<BlockSums, PoolError> {
		self.chain
			.get_block_sums(hash)
			.map_err(|e| PoolError::Other(format!("failed to get block sums, {}", e)))
	}

	fn validate_tx(&self, tx: &Transaction) -> Result<(), PoolError> {
		self.chain.validate_tx(tx).map_err(|e| match e {
			mwc_chain::Error::Transaction(txe) => txe.into(),
			mwc_chain::Error::NRDRelativeHeight => PoolError::NRDKernelRelativeHeight,
			_ => PoolError::Other("failed to validate tx".into()),
		})
	}

	fn validate_outputs(&self, outputs: &[Output]) -> Result<(), PoolError> {
		self.chain.validate_outputs(outputs).map_err(|e| match e {
			mwc_chain::Error::DuplicateCommitment(_) => PoolError::DuplicateCommitment,
			_ => PoolError::Other(format!("failed to validate outputs, {}", e)),
		})
	}

	fn validate_inputs(&self, inputs: &Inputs) -> Result<Vec<OutputIdentifier>, PoolError> {
		self.chain
			.validate_inputs(inputs)
			.map(|outputs| outputs.into_iter().map(|(out, _)| out).collect::<Vec<_>>())
			.map_err(|_| PoolError::Other("failed to validate inputs".into()))
	}

	fn verify_coinbase_maturity(&self, inputs: &Inputs) -> Result<(), PoolError> {
		self.chain
			.verify_coinbase_maturity(inputs)
			.map_err(|e| match e {
				mwc_chain::Error::ImmatureCoinbase => PoolError::ImmatureCoinbase,
				_ => PoolError::Other(format!("failed to verify coinbase maturity, {}", e)),
			})
	}

	fn verify_tx_lock_height(&self, tx: &Transaction) -> Result<(), PoolError> {
		self.chain
			.verify_tx_lock_height(tx)
			.map_err(super::lock_height_error)
	}
	fn replay_attack_check(&self, tx: &Transaction) -> Result<(), PoolError> {
		self.chain.replay_attack_check(tx).map_err(|e| {
			PoolError::DuplicateKernelOrDuplicateSpent(format!("Replay attack detected, {}", e))
		})
	}
}

pub fn init_transaction_pool<B>(chain: Arc<B>) -> TransactionPool<B, NoopPoolAdapter>
where
	B: BlockChain,
{
	TransactionPool::new(
		0,
		PoolConfig {
			tx_fee_base: default_tx_fee_base(),
			reorg_cache_timeout: 1_440,
			max_pool_size: 50,
			max_stempool_size: 50,
			mineable_max_weight: 10_000,
		},
		chain.clone(),
		Arc::new(NoopPoolAdapter {}),
	)
}
