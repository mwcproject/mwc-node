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

//! Build and mine a genesis block for chain tests, pool tests and the pool fuzzer.

use mwc_core::core::hash::Hash;
use mwc_core::core::pmmr::{ReadablePMMR, VecBackend, PMMR};
use mwc_core::core::Block;
use mwc_core::libtx::{reward, ProofBuilder};
use mwc_core::{global, pow};
use mwc_crates::secp::Secp256k1;
use mwc_keychain::{Identifier, Keychain};

pub fn genesis_with_reward<K>(secp: &mut Secp256k1, keychain: &K, key_id: &Identifier) -> Block
where
	K: Keychain,
{
	// Genesis has no parent binding context and does not include an opening.
	let (output, kernel, _) = reward::output_s2c(
		0,
		keychain,
		&ProofBuilder::new(secp, keychain).unwrap(),
		key_id,
		0,
		0,
		secp,
		Hash::default(),
	)
	.unwrap();

	let mut genesis = global::get_genesis_block(secp, 0)
		.expect("testing genesis must be available")
		.with_reward(output, kernel)
		.expect("genesis block body must be empty before reward");
	set_genesis_mmr_roots(&mut genesis);

	let context_id = genesis.header.pow.proof.context_id;
	let difficulty = genesis.header.pow.total_difficulty;
	pow::pow_size(
		context_id,
		&mut genesis.header,
		difficulty,
		global::proofsize(context_id),
		global::min_edge_bits(context_id),
	)
	.expect("testing genesis PoW must be mineable");

	genesis
}

fn set_genesis_mmr_roots(genesis: &mut Block) {
	// The fixture builds its own leaves. A PMMR failure indicates broken test setup.
	let context_id = genesis.header.pow.proof.context_id;

	let mut output_backend = VecBackend::new(context_id);
	let mut output_pmmr = PMMR::new(&mut output_backend);
	for output in genesis.outputs() {
		output_pmmr.push(&output.identifier()).unwrap();
	}
	genesis.header.output_mmr_size = output_pmmr.size();
	genesis.header.output_root = output_pmmr.root().unwrap();

	let mut rproof_backend = VecBackend::new(context_id);
	let mut rproof_pmmr = PMMR::new(&mut rproof_backend);
	for output in genesis.outputs() {
		rproof_pmmr.push(&output.proof()).unwrap();
	}
	genesis.header.range_proof_root = rproof_pmmr.root().unwrap();

	let mut kernel_backend = VecBackend::new(context_id);
	let mut kernel_pmmr = PMMR::new(&mut kernel_backend);
	for kernel in genesis.kernels() {
		kernel_pmmr.push(kernel).unwrap();
	}
	genesis.header.kernel_mmr_size = kernel_pmmr.size();
	genesis.header.kernel_root = kernel_pmmr.root().unwrap();
}
