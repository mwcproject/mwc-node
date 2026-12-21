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

use mwc_crates::chrono::prelude::Utc;
use mwc_crates::croaring::Bitmap;
use mwc_crates::env_logger;

use std::fs;

use mwc_core::core::hash::{DefaultHashable, Hash};
use mwc_core::core::pmmr::{self, Backend, ReadablePMMR, PMMR};
use mwc_core::ser::{
	DBReadable, DBReader, DBWriteable, DBWriter, Error, NetworkReadable, NetworkReader,
	NetworkWriteable, NetworkWriter, PMMRIndexHashable, PMMRable,
};
use mwc_store::Table;

// Convert the same serialization failure directly and through the store.
// The latter indicates corrupt data. A batch error stays internal, and each
// conversion must preserve the original error message.
#[test]
fn pmmr_error_conversions() {
	let message = Error::SortError.to_string();
	assert!(matches!(
		pmmr::Error::from(Error::SortError),
		pmmr::Error::SerializationError(s) if s == message
	));
	assert!(matches!(
		pmmr::Error::from(mwc_store::Error::SerErr(Error::SortError)),
		pmmr::Error::DataCorruption(s) if s == message
	));

	let err = mwc_store::Error::BatchTypeError("read-only batch".into());
	let message = err.to_string();
	assert!(matches!(
		pmmr::Error::from(err),
		pmmr::Error::InternalError(s) if s == message
	));
}

#[test]
fn pmmr_leaf_idx_iter() {
	let (data_dir, elems) = setup("leaf_idx_iter");
	{
		let store = mwc_store::ChainStore::new(0, &data_dir).unwrap();
		let tx = store.batch_write().unwrap();
		let mut backend =
			mwc_store::pmmr::PMMRBackend::from_batch(&tx, mwc_store::pmmr::Tree::Output).unwrap();

		// adding first set of 4 elements
		let mmr_size = load_in_batch(0, &elems[0..5], &mut backend);

		{
			let pmmr: PMMR<'_, PMMRTestElem, _> = PMMR::at(&mut backend, mmr_size);
			let leaf_idx = pmmr
				.leaf_idx_iter(0)
				.unwrap()
				.map(|x| x.unwrap())
				.collect::<Vec<_>>();
			let leaf_pos = pmmr
				.leaf_pos_iter()
				.unwrap()
				.map(|x| x.unwrap())
				.collect::<Vec<_>>();

			// The first 5 leaves [0,1,2,3,4] are at pos [1,2,4,5,8] in the MMR.
			assert_eq!(leaf_idx, vec![0, 1, 2, 3, 4]);
			assert_eq!(leaf_pos, vec![0, 1, 3, 4, 7]);
		}
	}
	teardown(data_dir);
}

#[test]
fn pmmr_leaf_pos_iter_from_starts_at_requested_position() {
	let (data_dir, elems) = setup("leaf_pos_iter_from");
	{
		let store = mwc_store::ChainStore::new(0, &data_dir).unwrap();
		let tx = store.batch_write().unwrap();
		let mut backend =
			mwc_store::pmmr::PMMRBackend::from_batch(&tx, mwc_store::pmmr::Tree::Output).unwrap();

		let mmr_size = load_in_batch(0, &elems[0..5], &mut backend);

		{
			let mut pmmr: PMMR<'_, PMMRTestElem, _> = PMMR::at(&mut backend, mmr_size);
			pmmr.prune(3).unwrap();
		}

		let leaf_pos = backend
			.leaf_pos_iter_from(2)
			.unwrap()
			.map(|x| x.unwrap())
			.collect::<Vec<_>>();
		assert_eq!(leaf_pos, vec![4, 7]);

		let leaf_pos = backend
			.leaf_pos_iter_from(7)
			.unwrap()
			.map(|x| x.unwrap())
			.collect::<Vec<_>>();
		assert_eq!(leaf_pos, vec![7]);

		let leaf_pos = backend
			.leaf_pos_iter_from(8)
			.unwrap()
			.map(|x| x.unwrap())
			.collect::<Vec<_>>();
		assert!(leaf_pos.is_empty());
	}
	teardown(data_dir);
}

#[test]
fn pmmr_n_unpruned_leaves_respects_view_size() {
	let (data_dir, elems) = setup("n_unpruned_leaves_view_size");
	{
		let store = mwc_store::ChainStore::new(0, &data_dir).unwrap();
		let tx = store.batch_write().unwrap();
		let mut backend =
			mwc_store::pmmr::PMMRBackend::from_batch(&tx, mwc_store::pmmr::Tree::Output).unwrap();

		let prefix_size = load_in_batch(0, &elems[0..4], &mut backend);

		let full_size = load_in_batch(prefix_size, &elems[4..9], &mut backend);

		assert_eq!(backend.n_unpruned_leaves().unwrap(), 9);

		let pmmr: PMMR<'_, PMMRTestElem, _> = PMMR::at(&mut backend, prefix_size);
		assert_eq!(pmmr.unpruned_size(), prefix_size);
		assert_eq!(pmmr.n_unpruned_leaves().unwrap(), 4);
		assert_eq!(pmmr.n_unpruned_leaves_to_index(9).unwrap(), 4);
		assert_eq!(
			pmmr.readonly_pmmr().n_unpruned_leaves_to_index(9).unwrap(),
			4
		);

		let pmmr: PMMR<'_, PMMRTestElem, _> = PMMR::at(&mut backend, full_size);
		assert_eq!(pmmr.n_unpruned_leaves().unwrap(), 9);
		assert_eq!(pmmr.n_unpruned_leaves_to_index(9).unwrap(), 9);
	}
	teardown(data_dir);
}

#[test]
fn pmmr_n_unpruned_leaves_to_index_uses_leaf_index_boundary() {
	let (data_dir, elems) = setup("n_unpruned_leaves_to_index");
	{
		let store = mwc_store::ChainStore::new(0, &data_dir).unwrap();
		let tx = store.batch_write().unwrap();
		let mut backend =
			mwc_store::pmmr::PMMRBackend::from_batch(&tx, mwc_store::pmmr::Tree::Output).unwrap();

		let mmr_size = load_in_batch(0, &elems[0..4], &mut backend);

		let pmmr: PMMR<'_, PMMRTestElem, _> = PMMR::at(&mut backend, mmr_size);
		assert_eq!(pmmr.n_unpruned_leaves_to_index(3).unwrap(), 3);
	}
	teardown(data_dir);
}

#[test]
fn pmmr_append() {
	let (data_dir, elems) = setup("append");
	{
		let store = mwc_store::ChainStore::new(0, &data_dir).unwrap();
		let tx = store.batch_write().unwrap();
		let mut backend =
			mwc_store::pmmr::PMMRBackend::from_batch(&tx, mwc_store::pmmr::Tree::Kernel).unwrap();

		// adding first set of 4 elements
		let mut mmr_size = load_in_batch(0, &elems[0..4], &mut backend);

		let pos_0 = elems[0].hash_with_index(0, 0).unwrap();
		let pos_1 = elems[1].hash_with_index(0, 1).unwrap();
		let pos_2 = (pos_0, pos_1).hash_with_index(0, 2).unwrap();

		// The leaf carries the test type's version. Its hash must remain
		// the raw 32 bytes computed from the unprefixed element.
		let key = 0u64.to_be_bytes();
		let leaf = tx.get_bytes(Table::KERNEL_DATA, &key).unwrap().unwrap();
		assert_eq!(leaf[0], 7);
		assert_eq!(&leaf[1..], elems[0].0.to_be_bytes());
		assert_eq!(
			tx.get_bytes(Table::KERNEL_HASHES, &key).unwrap().unwrap(),
			pos_0.as_bytes()
		);

		{
			// PMMR positions are zero-based.
			let pmmr: PMMR<'_, PMMRTestElem, _> = PMMR::at(&mut backend, mmr_size);

			assert_eq!(pmmr.n_unpruned_leaves().unwrap(), 4);
			assert_eq!(pmmr.get_data(0).unwrap(), Some(elems[0]));
			assert_eq!(pmmr.get_data(1).unwrap(), Some(elems[1]));

			assert_eq!(pmmr.get_hash(0).unwrap(), Some(pos_0));
			assert_eq!(pmmr.get_hash(1).unwrap(), Some(pos_1));
			assert_eq!(pmmr.get_hash(2).unwrap(), Some(pos_2));
		}

		// adding the rest
		mmr_size = load_in_batch(mmr_size, &elems[4..9], &mut backend);

		// 0010012001001230

		let pos_3 = elems[2].hash_with_index(0, 3).unwrap();
		let pos_4 = elems[3].hash_with_index(0, 4).unwrap();
		let pos_5 = (pos_3, pos_4).hash_with_index(0, 5).unwrap();
		let pos_6 = (pos_2, pos_5).hash_with_index(0, 6).unwrap();

		let pos_7 = elems[4].hash_with_index(0, 7).unwrap();
		let pos_8 = elems[5].hash_with_index(0, 8).unwrap();
		let pos_9 = (pos_7, pos_8).hash_with_index(0, 9).unwrap();

		let pos_10 = elems[6].hash_with_index(0, 10).unwrap();
		let pos_11 = elems[7].hash_with_index(0, 11).unwrap();
		let pos_12 = (pos_10, pos_11).hash_with_index(0, 12).unwrap();
		let pos_13 = (pos_9, pos_12).hash_with_index(0, 13).unwrap();
		let pos_14 = (pos_6, pos_13).hash_with_index(0, 14).unwrap();

		let pos_15 = elems[8].hash_with_index(0, 15).unwrap();

		{
			// PMMR positions are zero-based.
			let pmmr: PMMR<'_, PMMRTestElem, _> = PMMR::at(&mut backend, mmr_size);

			assert_eq!(pmmr.n_unpruned_leaves().unwrap(), 9);

			// First pair of leaves.
			assert_eq!(pmmr.get_data(0).unwrap(), Some(elems[0]));
			assert_eq!(pmmr.get_data(1).unwrap(), Some(elems[1]));

			// Second pair of leaves.
			assert_eq!(pmmr.get_data(3).unwrap(), Some(elems[2]));
			assert_eq!(pmmr.get_data(4).unwrap(), Some(elems[3]));

			// Third pair of leaves.
			assert_eq!(pmmr.get_data(7).unwrap(), Some(elems[4]));
			assert_eq!(pmmr.get_data(8).unwrap(), Some(elems[5]));
			assert_eq!(pmmr.get_hash(9).unwrap(), Some(pos_9));
		}

		// check the resulting backend store and the computation of the root
		let node_hash = elems[0].hash_with_index(0, 0).unwrap();
		assert_eq!(backend.get_hash(0).unwrap().unwrap(), node_hash);

		{
			let pmmr: PMMR<'_, PMMRTestElem, _> = PMMR::at(&mut backend, mmr_size);
			assert_eq!(
				pmmr.root().unwrap(),
				(pos_14, pos_15).hash_with_index(0, 16).unwrap()
			);
		}
	}

	teardown(data_dir);
}

#[test]
fn pmmr_backend_rejects_non_contiguous_pruned_subtree() {
	let (data_dir, _) = setup("non_contiguous_pruned_subtree");
	{
		let store = mwc_store::ChainStore::new(0, &data_dir).unwrap();
		let tx = store.batch_write().unwrap();
		let mut backend = mwc_store::pmmr::PMMRBackend::<PMMRTestElem>::from_batch(
			&tx,
			mwc_store::pmmr::Tree::Output,
		)
		.unwrap();

		match backend.append_pruned_subtree(Hash::default(), 5) {
			Err(pmmr::Error::InvalidState(msg)) => {
				assert!(msg.contains("non-contiguous"), "unexpected error: {}", msg);
			}
			other => panic!("expected non-contiguous subtree rejection, got {:?}", other),
		}
		assert_eq!(tx.rows(Table::OUTPUT_HASHES, &[]).unwrap().count(), 0);
	}
	teardown(data_dir);
}

#[test]
fn pmmr_backend_remove_rejects_missing_leaf() {
	let (data_dir, elems) = setup("remove_missing_leaf");
	{
		let store = mwc_store::ChainStore::new(0, &data_dir).unwrap();
		let tx = store.batch_write().unwrap();
		let mut backend = mwc_store::pmmr::PMMRBackend::<PMMRTestElem>::from_batch(
			&tx,
			mwc_store::pmmr::Tree::Output,
		)
		.unwrap();

		load_in_batch(0, &elems[0..1], &mut backend);

		let res = Backend::<PMMRTestElem>::remove(&mut backend, 0).unwrap();
		assert!(res);
		match Backend::<PMMRTestElem>::remove(&mut backend, 0) {
			Ok(false) => {}
			other => panic!("expected missing leaf rejection, got {:?}", other),
		}
	}
	teardown(data_dir);
}

#[test]
fn append_pruned_subtree_non_contiguous_error_does_not_append_hash() {
	let (data_dir, _) = setup("append_pruned_subtree_non_contiguous_error");
	{
		let store = mwc_store::ChainStore::new(0, &data_dir).unwrap();
		let tx = store.batch_write().unwrap();
		let mut backend = mwc_store::pmmr::PMMRBackend::<PMMRTestElem>::from_batch(
			&tx,
			mwc_store::pmmr::Tree::Output,
		)
		.unwrap();

		backend
			.append_pruned_subtree(Hash::from_vec(&[1]), 2)
			.unwrap();

		let hash_size = tx.rows(Table::OUTPUT_HASHES, &[]).unwrap().count();

		match backend.append_pruned_subtree(Hash::from_vec(&[2]), 0) {
			Err(mwc_core::core::pmmr::Error::InvalidState(msg)) => {
				assert!(msg.contains("non-contiguous"), "unexpected error: {}", msg);
			}
			other => panic!("expected non-contiguous subtree rejection, got {:?}", other),
		}

		assert_eq!(
			tx.rows(Table::OUTPUT_HASHES, &[]).unwrap().count(),
			hash_size
		);
	}

	teardown(data_dir);
}

#[test]
fn check_compact_rejects_future_cutoff() {
	let (data_dir, elems) = setup("check_compact_future_cutoff");
	{
		let store = mwc_store::ChainStore::new(0, &data_dir).unwrap();
		let tx = store.batch_write().unwrap();
		let mut backend =
			mwc_store::pmmr::PMMRBackend::from_batch(&tx, mwc_store::pmmr::Tree::Output).unwrap();
		let mmr_size = load_in_batch(0, &elems[0..2], &mut backend);

		match backend.check_compact_in_batch(mmr_size + 1, &Bitmap::new()) {
			Err(mwc_core::core::pmmr::Error::InvalidState(msg)) => {
				assert!(
					msg.contains("invalid compaction boundary"),
					"unexpected error: {}",
					msg
				);
			}
			other => panic!("expected future cutoff rejection, got {:?}", other),
		}
	}

	teardown(data_dir);
}

#[test]
fn push_consecutive_pruned_leaf_subtrees_reads_stored_sibling_hash() {
	let (data_dir, _) = setup("consecutive_pruned_leaf_subtrees");
	{
		let store = mwc_store::ChainStore::new(0, &data_dir).unwrap();
		let tx = store.batch_write().unwrap();
		let mut backend = mwc_store::pmmr::PMMRBackend::<PMMRTestElem>::from_batch(
			&tx,
			mwc_store::pmmr::Tree::Output,
		)
		.unwrap();
		let left = Hash::from_vec(&[1]);
		let right = Hash::from_vec(&[2]);
		let parent = (left, right).hash_with_index(0, 2).unwrap();

		let mut pmmr = PMMR::new(&mut backend);
		pmmr.push_pruned_subtree(left, 0).unwrap();
		pmmr.push_pruned_subtree(right, 1).unwrap();

		assert_eq!(pmmr.unpruned_size(), 3);
		assert_eq!(pmmr.get_hash(2).unwrap(), Some(parent));
	}

	teardown(data_dir);
}

#[test]
fn validation_uses_each_trees_pending_prune_bits_and_shared_utxos() {
	use mwc_store::pmmr::{PMMRBackend, Tree};

	let (data_dir, elems) = setup("validation_bitmaps");
	{
		let store = mwc_store::ChainStore::new(0, &data_dir).unwrap();
		let tx = store.batch_write().unwrap();
		let mut outputs = PMMRBackend::from_batch(&tx, Tree::Output).unwrap();
		let mut proofs = PMMRBackend::from_batch(&tx, Tree::RangeProof).unwrap();
		let size = load_in_batch(0, &elems[..4], &mut outputs);
		load_in_batch(0, &elems[..4], &mut proofs);
		let kernel = PMMRBackend::<PMMRTestElem>::from_batch(&tx, Tree::Kernel).unwrap();
		assert!(kernel.validation_view().unwrap().is_none());
		let before = proofs.validation_view().unwrap().unwrap();
		outputs.remove(0).unwrap();
		outputs.remove(1).unwrap();
		assert_eq!(before.get_data(0).unwrap(), Some(elems[0]));
		assert_eq!(
			proofs
				.validation_view()
				.unwrap()
				.unwrap()
				.get_data(0)
				.unwrap(),
			None
		);

		outputs
			.check_compact_in_batch(size, &Bitmap::new())
			.unwrap();
		assert!(outputs
			.validation_view()
			.unwrap()
			.unwrap()
			.is_compacted(0)
			.unwrap());
		assert!(!proofs
			.validation_view()
			.unwrap()
			.unwrap()
			.is_compacted(0)
			.unwrap());
		proofs.check_compact_in_batch(size, &Bitmap::new()).unwrap();
		for backend in [&mut outputs, &mut proofs] {
			PMMR::at(backend, size).validate(|_| {}).unwrap();
		}

		// A live leaf cannot be missing, even under a compacted parent.
		outputs.rewind(size, &Bitmap::of(&[1])).unwrap();
		for backend in [&mut outputs, &mut proofs] {
			assert!(matches!(
				PMMR::at(backend, size).validate(|_| {}),
				Err(pmmr::Error::DataCorruption(_))
			));
		}
	}
	teardown(data_dir);
}

#[test]
fn pmmr_compact_leaf_sibling() {
	let (data_dir, elems) = setup("compact_leaf_sibling");

	// setup the mmr store with all elements
	{
		let store = mwc_store::ChainStore::new(0, &data_dir).unwrap();
		let tx = store.batch_write().unwrap();
		let mut backend =
			mwc_store::pmmr::PMMRBackend::from_batch(&tx, mwc_store::pmmr::Tree::Output).unwrap();
		let mmr_size = load_in_batch(0, &elems[..], &mut backend);

		assert_eq!(backend.n_unpruned_leaves().unwrap(), 19);
		// On far left of the MMR -
		// pos 1 and 2 are leaves (and siblings)
		// the parent is pos 3

		let (pos_0_hash, pos_1_hash, pos_2_hash) = {
			let pmmr = PMMR::at(&mut backend, mmr_size);
			(
				pmmr.get_hash(0).unwrap().unwrap(),
				pmmr.get_hash(1).unwrap().unwrap(),
				pmmr.get_hash(2).unwrap().unwrap(),
			)
		};

		// prune pos 1
		{
			let mut pmmr = PMMR::at(&mut backend, mmr_size);
			pmmr.prune(0).unwrap();

			// prune pos 8 as well to push the remove list past the cutoff
			pmmr.prune(7).unwrap();
		}

		// // check pos 1, 2, 3 are in the state we expect after pruning
		{
			let pmmr = PMMR::at(&mut backend, mmr_size);

			assert_eq!(pmmr.n_unpruned_leaves().unwrap(), 17);

			// check that pos 0 is "removed"
			assert_eq!(pmmr.get_hash(0).unwrap(), None);

			// check that pos 1 and 2 are unchanged
			assert_eq!(pmmr.get_hash(1).unwrap().unwrap(), pos_1_hash);
			assert_eq!(pmmr.get_hash(2).unwrap().unwrap(), pos_2_hash);
		}

		// A spent leaf still has a hash until it is compacted.
		assert_eq!(backend.get_from_file(0).unwrap().unwrap(), pos_0_hash);

		// compact the PMMR tables
		backend.check_compact_in_batch(1, &Bitmap::new()).unwrap();

		// check pos 0, 1, 2 are in the state we expect after compacting
		{
			let pmmr = PMMR::at(&mut backend, mmr_size);

			// check that pos 0 is "removed"
			assert_eq!(pmmr.get_hash(0).unwrap(), None);

			// check that pos 1 and 2 are unchanged
			assert_eq!(pmmr.get_hash(1).unwrap().unwrap(), pos_1_hash);
			assert_eq!(pmmr.get_hash(2).unwrap().unwrap(), pos_2_hash);
		}

		// Check we can still retrieve the "removed" hash at pos 1 from the hash table.
		// It should still be available even after pruning and compacting.
		assert_eq!(backend.get_from_file(0).unwrap().unwrap(), pos_0_hash);
	}

	teardown(data_dir);
}

#[test]
fn pmmr_prune_compact() {
	let (data_dir, elems) = setup("prune_compact");

	// setup the mmr store with all elements
	{
		let store = mwc_store::ChainStore::new(0, &data_dir).unwrap();
		let tx = store.batch_write().unwrap();
		let mut backend =
			mwc_store::pmmr::PMMRBackend::from_batch(&tx, mwc_store::pmmr::Tree::Output).unwrap();
		let mmr_size = load_in_batch(0, &elems[..], &mut backend);

		// save the root
		let root = {
			let pmmr: PMMR<'_, PMMRTestElem, _> = PMMR::at(&mut backend, mmr_size);
			pmmr.root().unwrap()
		};

		// pruning some choice nodes
		{
			let mut pmmr: PMMR<'_, PMMRTestElem, _> = PMMR::at(&mut backend, mmr_size);
			pmmr.prune(0).unwrap();
			pmmr.prune(3).unwrap();
			pmmr.prune(4).unwrap();
		}

		// check the root and stored data
		{
			let pmmr: PMMR<'_, PMMRTestElem, _> = PMMR::at(&mut backend, mmr_size);
			assert_eq!(root, pmmr.root().unwrap());
			// check we can still retrieve same element from leaf index 2
			assert_eq!(pmmr.get_data(1).unwrap().unwrap(), PMMRTestElem(2));
			// and the same for leaf index 7
			assert_eq!(pmmr.get_data(10).unwrap().unwrap(), PMMRTestElem(7));
		}

		// compact
		backend.check_compact_in_batch(2, &Bitmap::new()).unwrap();

		// recheck the root and stored data
		{
			let pmmr: PMMR<'_, PMMRTestElem, _> = PMMR::at(&mut backend, mmr_size);
			assert_eq!(root, pmmr.root().unwrap());
			assert_eq!(pmmr.get_data(1).unwrap().unwrap(), PMMRTestElem(2));
			assert_eq!(pmmr.get_data(10).unwrap().unwrap(), PMMRTestElem(7));
		}
	}

	teardown(data_dir);
}

#[test]
fn pmmr_reload() {
	let (data_dir, elems) = setup("reload");

	// set everything up with an initial backend
	{
		let store = mwc_store::ChainStore::new(0, &data_dir).unwrap();
		let tx = store.batch_write().unwrap();
		let mut backend =
			mwc_store::pmmr::PMMRBackend::from_batch(&tx, mwc_store::pmmr::Tree::Output).unwrap();

		let mmr_size = load_in_batch(0, &elems[..], &mut backend);

		// retrieve entries from the hash table for comparison later
		let pos_2_hash = backend.get_hash(2).unwrap().unwrap();
		let pos_3_hash = backend.get_hash(3).unwrap().unwrap();
		let pos_4_hash = backend.get_hash(4).unwrap().unwrap();

		// save the root
		let root = {
			let pmmr: PMMR<'_, PMMRTestElem, _> = PMMR::at(&mut backend, mmr_size);
			pmmr.root().unwrap()
		};

		{
			assert_eq!(backend.unpruned_size().unwrap(), mmr_size);

			// prune a node so we have prune data
			{
				let mut pmmr: PMMR<'_, PMMRTestElem, _> = PMMR::at(&mut backend, mmr_size);
				pmmr.prune(0).unwrap();
			}

			assert_eq!(backend.unpruned_size().unwrap(), mmr_size);

			// now check and compact the backend
			backend.check_compact_in_batch(1, &Bitmap::new()).unwrap();
			assert_eq!(backend.unpruned_size().unwrap(), mmr_size);

			assert_eq!(backend.unpruned_size().unwrap(), mmr_size);

			// prune another node to force compact to actually do something
			{
				let mut pmmr: PMMR<'_, PMMRTestElem, _> = PMMR::at(&mut backend, mmr_size);
				pmmr.prune(3).unwrap();
				pmmr.prune(1).unwrap();
			}

			assert_eq!(backend.unpruned_size().unwrap(), mmr_size);

			backend.check_compact_in_batch(4, &Bitmap::new()).unwrap();

			assert_eq!(backend.unpruned_size().unwrap(), mmr_size);

			// prune some more to get rm log data
			{
				let mut pmmr: PMMR<'_, PMMRTestElem, _> = PMMR::at(&mut backend, mmr_size);
				pmmr.prune(4).unwrap();
			}

			assert_eq!(backend.unpruned_size().unwrap(), mmr_size);
		}

		tx.commit().unwrap();
		drop(store);
		// Reopen the committed tree
		// and check everything still works as expected
		{
			let store = mwc_store::ChainStore::new(0, &data_dir).unwrap();
			let tx = store.batch_write().unwrap();
			let mut backend =
				mwc_store::pmmr::PMMRBackend::from_batch(&tx, mwc_store::pmmr::Tree::Output)
					.unwrap();
			assert_eq!(backend.unpruned_size().unwrap(), mmr_size);
			{
				let pmmr: PMMR<'_, PMMRTestElem, _> = PMMR::at(&mut backend, mmr_size);
				assert_eq!(root, pmmr.root().unwrap());
			}

			// Leaves 0 and 1 are compacted under the retained root at 2.
			assert_eq!(backend.get_hash(0).unwrap(), None);
			assert_eq!(backend.get_hash(1).unwrap(), None);

			// pos 2 is "removed" but we keep the hash around for root of pruned subtree
			assert_eq!(backend.get_hash(2).unwrap(), Some(pos_2_hash));

			// Leaf 3 is a retained prune root.
			assert_eq!(backend.get_hash(3).unwrap(), None);
			// Leaf 4 is spent.
			assert_eq!(backend.get_hash(4).unwrap(), None);

			// Compaction removed the hash rows for positions 0 and 1.
			assert_eq!(backend.get_from_file(0).unwrap(), None);
			assert_eq!(backend.get_from_file(1).unwrap(), None);

			// pos 2 is still in there
			assert_eq!(backend.get_from_file(2).unwrap(), Some(pos_2_hash));

			// pos 3 and pos 4 are also still in there
			assert_eq!(backend.get_from_file(3).unwrap(), Some(pos_3_hash));
			assert_eq!(backend.get_from_file(4).unwrap(), Some(pos_4_hash));
		}
	}

	teardown(data_dir);
}

#[test]
fn pmmr_rewind() {
	let (data_dir, elems) = setup("rewind");
	{
		let store = mwc_store::ChainStore::new(0, &data_dir).unwrap();
		let tx = store.batch_write().unwrap();
		let mut backend =
			mwc_store::pmmr::PMMRBackend::from_batch(&tx, mwc_store::pmmr::Tree::Output).unwrap();

		// adding elements and keeping the corresponding root
		let mut mmr_size = load_in_batch(0, &elems[0..4], &mut backend);

		let root1 = {
			let pmmr: PMMR<'_, PMMRTestElem, _> = PMMR::at(&mut backend, mmr_size);
			pmmr.root().unwrap()
		};

		mmr_size = load_in_batch(mmr_size, &elems[4..6], &mut backend);

		let root2 = {
			let pmmr: PMMR<'_, PMMRTestElem, _> = PMMR::at(&mut backend, mmr_size);
			assert_eq!(pmmr.unpruned_size(), 10);
			pmmr.root().unwrap()
		};

		mmr_size = load_in_batch(mmr_size, &elems[6..9], &mut backend);

		let root3 = {
			let pmmr: PMMR<'_, PMMRTestElem, _> = PMMR::at(&mut backend, mmr_size);
			assert_eq!(pmmr.unpruned_size(), 16);
			pmmr.root().unwrap()
		};

		// prune the first 4 elements (leaves at pos 1, 2, 4, 5)
		{
			let mut pmmr: PMMR<'_, PMMRTestElem, _> = PMMR::at(&mut backend, mmr_size);
			pmmr.prune(0).unwrap();
			pmmr.prune(1).unwrap();
			pmmr.prune(3).unwrap();
			pmmr.prune(4).unwrap();
		}

		// and compact the MMR to remove the pruned elements
		backend.check_compact_in_batch(6, &Bitmap::new()).unwrap();

		// rewind and check the roots still match
		{
			let mut pmmr: PMMR<'_, PMMRTestElem, _> = PMMR::at(&mut backend, mmr_size);
			assert_eq!(pmmr.root().unwrap(), root3);
			pmmr.rewind(9, &Bitmap::of(&[11, 12, 16])).unwrap();
			assert_eq!(pmmr.unpruned_size(), 10);

			assert_eq!(pmmr.root().unwrap(), root2);
		}

		{
			let pmmr: PMMR<'_, PMMRTestElem, _> = PMMR::at(&mut backend, 10);
			assert_eq!(pmmr.root().unwrap(), root2);
		}

		// pos 0, 1, 3, 4 are all leaves but these have been pruned.
		for pos in vec![0, 1, 3, 4] {
			assert_eq!(backend.get_data(pos).unwrap(), None);
		}
		// pos 2, 5, 6 are non-leaves so we have no data for these
		for pos in vec![2, 5, 6] {
			assert_eq!(backend.get_data(pos).unwrap(), None);
		}

		// pos 7 and 8 are both leaves and should be unaffected by prior pruning

		assert_eq!(backend.get_data(7).unwrap(), Some(elems[4]));
		assert_eq!(
			backend.get_hash(7).unwrap(),
			Some(elems[4].hash_with_index(0, 7).unwrap())
		);

		assert_eq!(backend.get_data(8).unwrap(), Some(elems[5]));
		assert_eq!(
			backend.get_hash(8).unwrap(),
			Some(elems[5].hash_with_index(0, 8).unwrap())
		);

		// TODO - Why is this 2 here?
		assert_eq!(tx.rows(Table::OUTPUT_DATA, &[]).unwrap().count(), 2);

		{
			let mut pmmr: PMMR<'_, PMMRTestElem, _> = PMMR::at(&mut backend, 10);
			pmmr.rewind(5, &Bitmap::new()).unwrap();
			assert_eq!(pmmr.root().unwrap(), root1);
		}

		{
			let pmmr: PMMR<'_, PMMRTestElem, _> = PMMR::at(&mut backend, 7);
			assert_eq!(pmmr.root().unwrap(), root1);
		}

		// Compaction removed the first four leaves and rewind removed the rest.
		for pos in 0..16 {
			assert_eq!(backend.get_data(pos).unwrap(), None);
		}

		// check we have no data in the backend after
		// pruning, compacting and rewinding
		assert_eq!(tx.rows(Table::OUTPUT_HASHES, &[]).unwrap().count(), 1);
		assert_eq!(tx.rows(Table::OUTPUT_DATA, &[]).unwrap().count(), 0);
	}

	teardown(data_dir);
}

#[test]
fn pmmr_compact_single_leaves() {
	let (data_dir, elems) = setup("compact_single_leaves");
	{
		let store = mwc_store::ChainStore::new(0, &data_dir).unwrap();
		let tx = store.batch_write().unwrap();
		let mut backend =
			mwc_store::pmmr::PMMRBackend::from_batch(&tx, mwc_store::pmmr::Tree::Output).unwrap();
		let mmr_size = load_in_batch(0, &elems[0..5], &mut backend);

		{
			let mut pmmr: PMMR<'_, PMMRTestElem, _> = PMMR::at(&mut backend, mmr_size);
			pmmr.prune(0).unwrap();
			pmmr.prune(3).unwrap();
		}

		// compact
		backend.check_compact_in_batch(2, &Bitmap::new()).unwrap();

		{
			let mut pmmr: PMMR<'_, PMMRTestElem, _> = PMMR::at(&mut backend, mmr_size);
			pmmr.prune(1).unwrap();
			pmmr.prune(4).unwrap();
		}

		// compact
		backend.check_compact_in_batch(2, &Bitmap::new()).unwrap();
	}

	teardown(data_dir);
}

#[test]
fn pmmr_compact_entire_peak() {
	let (data_dir, elems) = setup("compact_entire_peak");
	{
		let store = mwc_store::ChainStore::new(0, &data_dir).unwrap();
		let tx = store.batch_write().unwrap();
		let mut backend =
			mwc_store::pmmr::PMMRBackend::from_batch(&tx, mwc_store::pmmr::Tree::Output).unwrap();
		let mmr_size = load_in_batch(0, &elems[0..5], &mut backend);

		let pos_6_hash = backend.get_hash(6).unwrap().unwrap();

		let pos_7 = backend.get_data(7).unwrap().unwrap();
		let pos_7_hash = backend.get_hash(7).unwrap().unwrap();

		// prune all leaves under the peak at pos 7
		{
			let mut pmmr: PMMR<'_, PMMRTestElem, _> = PMMR::at(&mut backend, mmr_size);
			pmmr.prune(0).unwrap();
			pmmr.prune(1).unwrap();
			pmmr.prune(3).unwrap();
			pmmr.prune(4).unwrap();
		}

		// compact
		backend.check_compact_in_batch(2, &Bitmap::new()).unwrap();

		// now check we have pruned up to and including the peak at pos 7
		// The peak hash remains in the hash table.
		assert_eq!(backend.get_hash(6).unwrap(), Some(pos_6_hash));
		assert_eq!(backend.get_from_file(6).unwrap(), Some(pos_6_hash));

		// now check we still have subsequent hash and data where we expect
		assert_eq!(backend.get_data(7).unwrap(), Some(pos_7));
		assert_eq!(backend.get_hash(7).unwrap(), Some(pos_7_hash));
		assert_eq!(backend.get_from_file(7).unwrap(), Some(pos_7_hash));
	}

	teardown(data_dir);
}

#[test]
fn pmmr_compact_horizon() {
	let (data_dir, elems) = setup("compact_horizon");
	{
		let pos_0_hash;
		let pos_1_hash;
		let pos_2_hash;
		let pos_5_hash;
		let pos_6_hash;

		let pos_7;
		let pos_7_hash;

		let pos_10;
		let pos_10_hash;

		let mmr_size;
		{
			let store = mwc_store::ChainStore::new(0, &data_dir).unwrap();
			let tx = store.batch_write().unwrap();
			let mut backend =
				mwc_store::pmmr::PMMRBackend::from_batch(&tx, mwc_store::pmmr::Tree::Output)
					.unwrap();
			mmr_size = load_in_batch(0, &elems[..], &mut backend);

			// 0010012001001230
			// 9 leaves
			assert_eq!(tx.rows(Table::OUTPUT_DATA, &[]).unwrap().count(), 19);
			assert_eq!(tx.rows(Table::OUTPUT_HASHES, &[]).unwrap().count(), 35);

			pos_0_hash = backend.get_hash(0).unwrap().unwrap();
			pos_1_hash = backend.get_hash(1).unwrap().unwrap();
			pos_2_hash = backend.get_hash(2).unwrap().unwrap();
			pos_5_hash = backend.get_hash(5).unwrap().unwrap();
			pos_6_hash = backend.get_hash(6).unwrap().unwrap();

			pos_7 = backend.get_data(7).unwrap().unwrap();
			pos_7_hash = backend.get_hash(7).unwrap().unwrap();

			pos_10 = backend.get_data(10).unwrap().unwrap();
			pos_10_hash = backend.get_hash(10).unwrap().unwrap();

			// pruning some choice nodes
			{
				let mut pmmr: PMMR<'_, PMMRTestElem, _> = PMMR::at(&mut backend, mmr_size);
				pmmr.prune(3).unwrap();
				pmmr.prune(4).unwrap();
				pmmr.prune(0).unwrap();
				pmmr.prune(1).unwrap();
			}

			// check we can read hashes and data correctly after pruning
			{
				// assert_eq!(backend.get_hash(3).unwrap(), None);
				assert_eq!(backend.get_from_file(2).unwrap(), Some(pos_2_hash));

				// assert_eq!(backend.get_hash(6).unwrap(), None);
				assert_eq!(backend.get_from_file(5).unwrap(), Some(pos_5_hash));

				// assert_eq!(backend.get_hash(7).unwrap(), None);
				assert_eq!(backend.get_from_file(6).unwrap(), Some(pos_6_hash));

				assert_eq!(backend.get_hash(7).unwrap(), Some(pos_7_hash));
				assert_eq!(backend.get_data(7).unwrap(), Some(pos_7));
				assert_eq!(backend.get_from_file(7).unwrap(), Some(pos_7_hash));

				assert_eq!(backend.get_hash(10).unwrap(), Some(pos_10_hash));
				assert_eq!(backend.get_data(10).unwrap(), Some(pos_10));
				assert_eq!(backend.get_from_file(10).unwrap(), Some(pos_10_hash));
			}

			// compact
			backend
				.check_compact_in_batch(4, &Bitmap::of(&vec![1, 2]))
				.unwrap();

			// check we can read a hash by pos correctly after compaction
			{
				assert_eq!(backend.get_hash(0).unwrap(), None);
				assert_eq!(backend.get_from_file(0).unwrap(), Some(pos_0_hash));

				assert_eq!(backend.get_hash(1).unwrap(), None);
				assert_eq!(backend.get_from_file(1).unwrap(), Some(pos_1_hash));

				assert_eq!(backend.get_hash(2).unwrap(), Some(pos_2_hash));

				assert_eq!(backend.get_hash(3).unwrap(), None);
				assert_eq!(backend.get_hash(4).unwrap(), None);
				assert_eq!(backend.get_hash(5).unwrap(), Some(pos_5_hash));

				assert_eq!(backend.get_from_file(6).unwrap(), Some(pos_6_hash));

				assert_eq!(backend.get_hash(7).unwrap(), Some(pos_7_hash));
				assert_eq!(backend.get_from_file(7).unwrap(), Some(pos_7_hash));
			}
			tx.commit().unwrap();
		}

		// recheck stored data
		{
			// recreate backend
			let store = mwc_store::ChainStore::new(0, &data_dir).unwrap();
			let tx = store.batch_write().unwrap();
			let backend = mwc_store::pmmr::PMMRBackend::<PMMRTestElem>::from_batch(
				&tx,
				mwc_store::pmmr::Tree::Output,
			)
			.unwrap();

			assert_eq!(tx.rows(Table::OUTPUT_DATA, &[]).unwrap().count(), 19);
			assert_eq!(tx.rows(Table::OUTPUT_HASHES, &[]).unwrap().count(), 35);

			// check we can read a hash by pos correctly from recreated backend
			assert_eq!(backend.get_hash(6).unwrap(), Some(pos_6_hash));
			assert_eq!(backend.get_from_file(6).unwrap(), Some(pos_6_hash));

			assert_eq!(backend.get_hash(7).unwrap(), Some(pos_7_hash));
			assert_eq!(backend.get_from_file(7).unwrap(), Some(pos_7_hash));
		}

		{
			let store = mwc_store::ChainStore::new(0, &data_dir).unwrap();
			let tx = store.batch_write().unwrap();
			let mut backend = mwc_store::pmmr::PMMRBackend::<PMMRTestElem>::from_batch(
				&tx,
				mwc_store::pmmr::Tree::Output,
			)
			.unwrap();

			{
				let mut pmmr: PMMR<'_, PMMRTestElem, _> = PMMR::at(&mut backend, mmr_size);

				pmmr.prune(7).unwrap();
				pmmr.prune(8).unwrap();
			}

			// compact some more
			backend.check_compact_in_batch(9, &Bitmap::new()).unwrap();
			tx.commit().unwrap();
		}

		// recheck stored data
		{
			// recreate backend
			let store = mwc_store::ChainStore::new(0, &data_dir).unwrap();
			let tx = store.batch_write().unwrap();
			let backend = mwc_store::pmmr::PMMRBackend::<PMMRTestElem>::from_batch(
				&tx,
				mwc_store::pmmr::Tree::Output,
			)
			.unwrap();

			// 0010012001001230

			assert_eq!(tx.rows(Table::OUTPUT_DATA, &[]).unwrap().count(), 13);
			assert_eq!(tx.rows(Table::OUTPUT_HASHES, &[]).unwrap().count(), 27);

			// check we can read a hash by pos correctly from recreated backend
			// get_hash() and get_from_file() should return the same value
			// because membership checks apply only to leaves.
			assert_eq!(backend.get_hash(6).unwrap(), Some(pos_6_hash));
			assert_eq!(backend.get_from_file(6).unwrap(), Some(pos_6_hash));

			assert_eq!(backend.get_hash(10).unwrap(), Some(pos_10_hash));
			assert_eq!(backend.get_data(10).unwrap(), Some(pos_10));
			assert_eq!(backend.get_from_file(10).unwrap(), Some(pos_10_hash));
		}
	}

	teardown(data_dir);
}

#[test]
fn compact_twice() {
	let (data_dir, elems) = setup("compact_twice");

	// setup the mmr store with all elements
	// Scoped to allow Windows to teardown
	{
		let store = mwc_store::ChainStore::new(0, &data_dir).unwrap();
		let tx = store.batch_write().unwrap();
		let mut backend =
			mwc_store::pmmr::PMMRBackend::from_batch(&tx, mwc_store::pmmr::Tree::Output).unwrap();
		let mmr_size = load_in_batch(0, &elems[..], &mut backend);

		// save the root
		let root = {
			let pmmr: PMMR<'_, PMMRTestElem, _> = PMMR::at(&mut backend, mmr_size);
			pmmr.root().unwrap()
		};

		// pruning some choice nodes
		{
			let mut pmmr: PMMR<'_, PMMRTestElem, _> = PMMR::at(&mut backend, mmr_size);
			pmmr.prune(0).unwrap();
			pmmr.prune(1).unwrap();
			pmmr.prune(3).unwrap();
		}

		// check the root and stored data
		{
			let pmmr: PMMR<'_, PMMRTestElem, _> = PMMR::at(&mut backend, mmr_size);
			assert_eq!(root, pmmr.root().unwrap());
			assert_eq!(pmmr.get_data(4).unwrap().unwrap(), PMMRTestElem(4));
			assert_eq!(pmmr.get_data(10).unwrap().unwrap(), PMMRTestElem(7));
		}

		// compact
		backend.check_compact_in_batch(2, &Bitmap::new()).unwrap();

		// recheck the root and stored data
		{
			let pmmr: PMMR<'_, PMMRTestElem, _> = PMMR::at(&mut backend, mmr_size);
			assert_eq!(root, pmmr.root().unwrap());
			assert_eq!(pmmr.get_data(4).unwrap().unwrap(), PMMRTestElem(4));
			assert_eq!(pmmr.get_data(10).unwrap().unwrap(), PMMRTestElem(7));
		}

		// now prune some more nodes
		{
			let mut pmmr: PMMR<'_, PMMRTestElem, _> = PMMR::at(&mut backend, mmr_size);
			pmmr.prune(4).unwrap();
			pmmr.prune(7).unwrap();
			pmmr.prune(8).unwrap();
		}

		// recheck the root and stored data
		{
			let pmmr: PMMR<'_, PMMRTestElem, _> = PMMR::at(&mut backend, mmr_size);
			assert_eq!(root, pmmr.root().unwrap());
			assert_eq!(pmmr.get_data(10).unwrap().unwrap(), PMMRTestElem(7));
		}

		// compact
		backend.check_compact_in_batch(2, &Bitmap::new()).unwrap();

		// recheck the root and stored data
		{
			let pmmr: PMMR<'_, PMMRTestElem, _> = PMMR::at(&mut backend, mmr_size);
			assert_eq!(root, pmmr.root().unwrap());
			assert_eq!(pmmr.get_data(10).unwrap().unwrap(), PMMRTestElem(7));
		}
	}

	teardown(data_dir);
}

fn setup(tag: &str) -> (String, Vec<PMMRTestElem>) {
	let _ = env_logger::try_init();
	let t = Utc::now();
	let data_dir = format!(
		"./target/tmp/{}.{}-{}",
		t.timestamp(),
		t.timestamp_subsec_nanos(),
		tag
	);
	fs::create_dir_all(data_dir.clone()).unwrap();

	let mut elems = vec![];
	for x in 1..20 {
		elems.push(PMMRTestElem(x));
	}
	(data_dir, elems)
}

/// note that taking ownership of the data_dir is a feature
/// because it will not be able to be used after teardown as intended
fn teardown(data_dir: String) {
	fs::remove_dir_all(data_dir).unwrap();
}

fn load_in_batch(
	pos: u64,
	elems: &[PMMRTestElem],
	backend: &mut mwc_store::pmmr::PMMRBackend<PMMRTestElem>,
) -> u64 {
	let mut pmmr = PMMR::at(backend, pos);
	for elem in elems {
		pmmr.push(elem).unwrap();
	}
	pmmr.unpruned_size()
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
struct PMMRTestElem(u32);

impl PMMRTestElem {
	const DB_VERSION: u8 = 7;
}

impl DefaultHashable for PMMRTestElem {}

impl PMMRable for PMMRTestElem {
	type E = Self;

	fn as_elmt(&self) -> Result<PMMRTestElem, Error> {
		Ok(self.clone())
	}
}

impl NetworkWriteable for PMMRTestElem {
	fn write_network<W: NetworkWriter>(&self, writer: &mut W) -> Result<(), Error> {
		writer.write_u32(self.0)
	}
}

impl DBWriteable for PMMRTestElem {
	fn write_db<W: DBWriter>(&self, writer: &mut W) -> Result<(), Error> {
		writer.write_u8(Self::DB_VERSION)?;
		writer.write_u32(self.0)
	}
}
impl NetworkReadable for PMMRTestElem {
	fn read_network<R: NetworkReader>(reader: &mut R) -> Result<PMMRTestElem, Error> {
		Ok(PMMRTestElem(reader.read_u32()?))
	}
}

impl DBReadable for PMMRTestElem {
	fn read_db<R: DBReader>(reader: &mut R) -> Result<PMMRTestElem, Error> {
		reader.expect_u8(Self::DB_VERSION)?;
		Ok(PMMRTestElem(reader.read_u32()?))
	}
}
