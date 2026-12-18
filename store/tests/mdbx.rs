// Copyright 2026 The MWC Developers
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

//! Atomicity across chain metadata, indexes, all four PMMRs, and UTXO membership.
use mwc_core::core::hash::Hash;
use mwc_core::core::pmmr::{Backend, PMMR};
use mwc_crates::tempfile::tempdir;
use mwc_store::pmmr::{PMMRBackend, Tree};
use mwc_store::{ChainBatch, ChainStore, PeerStore, Table};
use std::process::Command;

const TREES: [Tree; 4] = [Tree::Header, Tree::Output, Tree::RangeProof, Tree::Kernel];

// Model a block by writing the same height into the head, output index and
// all four PMMRs. A partial commit would leave them at different heights.
fn append_block(tx: &ChainBatch<'_>, height: u64) {
	let value = Hash::from_vec(&height.to_be_bytes());
	tx.set(Table::STATE, b"head", &height).unwrap();
	tx.set(Table::OUTPUT_POS, &height.to_be_bytes(), &value)
		.unwrap();
	for tree in TREES {
		let mut backend = PMMRBackend::from_batch(tx, tree).unwrap();
		let size = backend.unpruned_size().unwrap();
		PMMR::at(&mut backend, size).push(&value).unwrap();
	}
}

fn check_block(tx: &ChainBatch<'_>, height: u64) {
	assert_eq!(tx.get::<u64>(Table::STATE, b"head").unwrap(), Some(height));
	let value = Hash::from_vec(&height.to_be_bytes());
	let size = mwc_core::core::pmmr::insertion_to_pmmr_index(height).unwrap();
	let last = mwc_core::core::pmmr::insertion_to_pmmr_index(height - 1).unwrap();
	assert_eq!(
		tx.get::<Hash>(Table::OUTPUT_POS, &height.to_be_bytes())
			.unwrap(),
		Some(value)
	);
	assert!(tx
		.get_bytes(Table::OUTPUT_POS, &(height + 1).to_be_bytes())
		.unwrap()
		.is_none());
	// A cursor in this batch must see the same last entry as the point lookup.
	let key = height.to_be_bytes();
	let mut rows = tx.rows(Table::OUTPUT_POS, &key).unwrap();
	let (last_key, last_value) = rows.next().unwrap().unwrap();
	assert_eq!(last_key, key);
	assert_eq!(last_value, value.as_bytes());
	assert!(rows.next().is_none());
	for tree in TREES {
		let backend = PMMRBackend::<Hash>::from_batch(tx, tree).unwrap();
		assert_eq!(backend.unpruned_size().unwrap(), size);
		assert_eq!(backend.get_data(last).unwrap(), Some(value));
		assert_eq!(backend.get_data(size).unwrap(), None);
	}
}

// Drop the first child after it appends block 2 and spends the first output.
// The parent must still see block 1 and its unspent output.
#[test]
fn nested_commit_and_abort_preserve_consistent_snapshots() {
	let dir = tempdir().unwrap();
	let store = ChainStore::new(0, dir.path().to_str().unwrap()).unwrap();
	let mut outer = store.batch_write().unwrap();
	append_block(&outer, 1);
	{
		let child = outer.child().unwrap();
		check_block(&child, 1);
		append_block(&child, 2);
		let mut outputs = PMMRBackend::<Hash>::from_batch(&child, Tree::Output).unwrap();
		assert!(outputs.remove(0).unwrap());
		let proofs = PMMRBackend::<Hash>::from_batch(&child, Tree::RangeProof).unwrap();
		assert_eq!(proofs.get_data(0).unwrap(), None);
		assert!(proofs.get_data_from_file(0).unwrap().is_some());
	}
	check_block(&outer, 1);
	// Retry block 2 and commit the child. Only the parent sees the new state
	// until it commits. A reader opened before that commit keeps its old view.
	let child = outer.child().unwrap();
	append_block(&child, 2);
	child.commit().unwrap();
	check_block(&outer, 2);
	let before = store.batch_read().unwrap();
	assert_eq!(before.get::<u64>(Table::STATE, b"head").unwrap(), None);
	outer.commit().unwrap();
	assert_eq!(before.get::<u64>(Table::STATE, b"head").unwrap(), None);
	assert!(before
		.rows(Table::OUTPUT_POS, &[])
		.unwrap()
		.next()
		.is_none());
	assert!(before.set(Table::STATE, b"head", &8u64).is_err());
	check_block(&store.batch_read().unwrap(), 2);
	// Aborting the parent must also discard the child's committed block 3.
	let mut outer = store.batch_write().unwrap();
	let child = outer.child().unwrap();
	append_block(&child, 3);
	child.commit().unwrap();
	drop(outer);
	check_block(&store.batch_read().unwrap(), 2);
}

// Rewrite 2,048 large values in a child while the parent still holds the
// original writes. Both commits must succeed beyond the 1,024-page fallback
// limit, and a fresh reader must see every replacement.
#[test]
fn nested_write_can_replace_more_than_1024_dirty_pages() {
	let dir = tempdir().unwrap();
	let store = ChainStore::new(0, dir.path().to_str().unwrap()).unwrap();
	let mut outer = store.batch_write().unwrap();
	// Each value occupies an overflow page even with 16 KiB database pages.
	let original = [1; 8192];
	let updated = [2; 8192];
	for pos in 0u64..2048 {
		outer
			.put_bytes(Table::BLOCKS, &pos.to_be_bytes(), &original)
			.unwrap();
	}
	let child = outer.child().unwrap();
	for pos in 0u64..2048 {
		child
			.put_bytes(Table::BLOCKS, &pos.to_be_bytes(), &updated)
			.unwrap();
	}
	child.commit().unwrap();
	outer.commit().unwrap();
	let read = store.batch_read().unwrap();
	for pos in 0u64..2048 {
		let value = read
			.get_bytes(Table::BLOCKS, &pos.to_be_bytes())
			.unwrap()
			.unwrap();
		assert_eq!(value.as_slice(), updated);
	}
}

// Append a second block and reset the body in a child batch. Both headers
// and the upgrade flag must survive the reset. Dropping the child must
// restore the parent's complete view at block 1.
#[test]
fn body_reset_preserves_headers_and_rolls_back_with_the_batch() {
	let dir = tempdir().unwrap();
	let store = ChainStore::new(0, dir.path().to_str().unwrap()).unwrap();
	let mut outer = store.batch_write().unwrap();
	append_block(&outer, 1);
	outer.set(Table::META, b"upgrade", &7u64).unwrap();
	{
		let mut child = outer.child().unwrap();
		append_block(&child, 2);
		child.clear_body().unwrap();
		assert_eq!(child.get::<u64>(Table::META, b"upgrade").unwrap(), Some(7));
		assert_eq!(child.get::<u64>(Table::STATE, b"head").unwrap(), None);
		let header = PMMRBackend::<Hash>::from_batch(&child, Tree::Header).unwrap();
		assert_eq!(header.unpruned_size().unwrap(), 3);
		assert_eq!(
			header.get_data(1).unwrap(),
			Some(Hash::from_vec(&2u64.to_be_bytes()))
		);
		for tree in [Tree::Output, Tree::RangeProof, Tree::Kernel] {
			let backend = PMMRBackend::<Hash>::from_batch(&child, tree).unwrap();
			assert_eq!(backend.unpruned_size().unwrap(), 0);
		}
		assert!(child.rows(Table::OUTPUT_POS, &[]).unwrap().next().is_none());
		// Opening a child flushes dirty chunks. A reset must discard them.
		let nested = child.child().unwrap();
		assert!(nested.rows(Table::UTXO, &[]).unwrap().next().is_none());
	}
	check_block(&outer, 1);
}

// Start from a durable block 1. Run this test in a subprocess twice, exiting
// just before and just after the outer commit. Reopening must show the full
// state at block 1 in the first case and at block 2 in the second.
#[test]
fn process_exit_at_commit_boundary() {
	const DIR: &str = "MWC_TEST_MDBX_CHILD_DIR";
	if let Ok(path) = std::env::var(DIR) {
		let store = ChainStore::new(0, &path).unwrap();
		let mut tx = store.batch_write().unwrap();
		let child = tx.child().unwrap();
		append_block(&child, 2);
		child.commit().unwrap();
		if std::env::var_os("MWC_TEST_COMMIT").is_some() {
			tx.commit().unwrap();
		}
		// Exit without running transaction or environment destructors.
		std::process::exit(0);
	}
	let dir = tempdir().unwrap();
	let path = dir.path().to_str().unwrap();
	{
		let store = ChainStore::new(0, path).unwrap();
		let batch = store.batch_write().unwrap();
		append_block(&batch, 1);
		batch.commit().unwrap();
	}
	for commit in [false, true] {
		let mut cmd = Command::new(std::env::current_exe().unwrap());
		cmd.args(["--exact", "process_exit_at_commit_boundary"])
			.env(DIR, path)
			.env_remove("MWC_TEST_COMMIT");
		if commit {
			cmd.env("MWC_TEST_COMMIT", "yes");
		}
		assert!(cmd.status().unwrap().success());
		let store = ChainStore::new(0, path).unwrap();
		check_block(&store.batch_read().unwrap(), if commit { 2 } else { 1 });
	}
}

// Insert big-endian keys in reverse order. Scanning from 255 must include
// 255 and continue in numeric order. Truncating at 256 must leave 0, 1 and 255.
#[test]
fn ordered_numeric_keys_and_strict_decoding() {
	let dir = tempdir().unwrap();
	let store = ChainStore::new(0, dir.path().to_str().unwrap()).unwrap();
	let tx = store.batch_write().unwrap();
	let keys = [0u64, 1, 255, 256, 1 << 32, u64::MAX];
	for k in keys.iter().rev() {
		tx.set(Table::OUTPUT_DATA, &k.to_be_bytes(), k).unwrap();
	}
	let suffix = tx
		.rows(Table::OUTPUT_DATA, &255u64.to_be_bytes())
		.unwrap()
		.map(|row| {
			let (k, v) = row.unwrap();
			assert_eq!(k, v);
			u64::from_be_bytes(k.try_into().unwrap())
		})
		.collect::<Vec<_>>();
	assert_eq!(suffix, keys[2..]);
	tx.truncate(Table::OUTPUT_DATA, 256).unwrap();
	assert_eq!(tx.rows(Table::OUTPUT_DATA, &[]).unwrap().count(), 3);
	// A valid eight-byte integer followed by an extra byte must fail decoding.
	tx.put_bytes(Table::META, b"malformed", &[0; 9]).unwrap();
	assert!(tx.get::<u64>(Table::META, b"malformed").is_err());
}

// Spend the last output in the first 8,192-bit chunk, then abort a rewind
// across the chunk boundary. Both chunks and the spend must survive.
#[test]
fn bitmap_chunks_follow_spends_rewinds_and_rollback() {
	use mwc_core::core::pmmr::insertion_to_pmmr_index as pos;
	use mwc_crates::croaring::Bitmap;
	let dir = tempdir().unwrap();
	let store = ChainStore::new(0, dir.path().to_str().unwrap()).unwrap();
	let mut tx = store.batch_write().unwrap();
	let mut tree = PMMRBackend::<Hash>::from_batch(&tx, Tree::Output).unwrap();
	let mut mmr = PMMR::new(&mut tree);
	for _ in 0..8194 {
		mmr.push(&Hash::default()).unwrap();
	}
	assert!(mmr.prune(pos(8191).unwrap()).unwrap());
	assert_eq!(tree.n_unpruned_leaves_to_index(8192).unwrap(), 8191);
	assert_eq!(tree.n_unpruned_leaves().unwrap(), 8193);
	{
		let child = tx.child().unwrap();
		let mut temporary = PMMRBackend::<Hash>::from_batch(&child, Tree::Output).unwrap();
		temporary
			.rewind(pos(8190).unwrap(), &Bitmap::new())
			.unwrap();
		assert_eq!(temporary.n_unpruned_leaves().unwrap(), 8190);
	}
	tx.commit().unwrap();
	let snapshot = store.batch_read().unwrap();
	let mut tree = PMMRBackend::<Hash>::from_batch(&snapshot, Tree::Output).unwrap();
	assert!(tree.remove(0).is_err());
	assert_eq!(
		tree.leaf_idx_iter(8190)
			.unwrap()
			.collect::<Result<Vec<_>, _>>()
			.unwrap(),
		[8190, 8192, 8193]
	);
	// Commit a rewind to exactly one chunk and undo the spend. New readers
	// must see one full chunk while the earlier snapshot still sees two.
	let tx = store.batch_write().unwrap();
	let mut tree = PMMRBackend::<Hash>::from_batch(&tx, Tree::Output).unwrap();
	let mut restore = Bitmap::new();
	restore.add((pos(8191).unwrap() + 1) as u32);
	tree.rewind(pos(8192).unwrap(), &restore).unwrap();
	assert_eq!(tree.n_unpruned_leaves().unwrap(), 8192);
	tx.commit().unwrap();
	let after = store.batch_read().unwrap();
	assert_eq!(after.rows(Table::UTXO, &[]).unwrap().count(), 1);
	assert_eq!(
		after
			.get_bytes(Table::UTXO, &0u64.to_be_bytes())
			.unwrap()
			.unwrap(),
		vec![0xff; 1024]
	);
	assert_eq!(snapshot.rows(Table::UTXO, &[]).unwrap().count(), 2);
}

// Compact two spent siblings. Their parent hash must survive, and a rewind
// that needs the deleted leaves must fail without disturbing the third leaf.
#[test]
fn compaction_keeps_the_root_and_rejects_rewinds_into_deleted_data() {
	use mwc_crates::croaring::Bitmap;
	let dir = tempdir().unwrap();
	let store = ChainStore::new(0, dir.path().to_str().unwrap()).unwrap();
	let tx = store.batch_write().unwrap();
	for height in 1..=3 {
		append_block(&tx, height);
	}
	let mut tree = PMMRBackend::<Hash>::from_batch(&tx, Tree::Output).unwrap();
	let root = tree.get_from_file(2).unwrap();
	tree.remove(0).unwrap();
	tree.remove(1).unwrap();
	tree.check_compact_in_batch(3, &Bitmap::new()).unwrap();
	assert_eq!(tree.get_from_file(0).unwrap(), None);
	assert_eq!(tree.get_from_file(2).unwrap(), root);
	assert!(tree.rewind(1, &Bitmap::new()).is_err());
	assert_eq!(tree.unpruned_size().unwrap(), 4);
	assert!(tree.get_data(3).unwrap().is_some());
	// Missing data for an unspent leaf must still surface as an error.
	tx.remove(Table::OUTPUT_DATA, &3u64.to_be_bytes()).unwrap();
	assert!(tree.get_data(3).is_err());
}

// Hold the chain writer open while inserting a peer. The peer batch must
// see its own write immediately, while other readers see it only after commit.
// Aborting the chain batch and a later peer deletion must leave the peer intact.
#[test]
fn peer_writes_are_independent_of_the_chain_writer() {
	let dir = tempdir().unwrap();
	let root = dir.path().to_str().unwrap();
	let chain = ChainStore::new(0, root).unwrap();
	let table = "test_peers";
	let peers = PeerStore::new(0, root, &[table]).unwrap();
	let chain_batch = chain.batch_write().unwrap();
	let key = b"P:localhost";
	let batch = peers.batch_write().unwrap();
	batch.put_ser(table, key, &42u64).unwrap();
	assert_eq!(batch.get_ser::<u64>(table, key).unwrap(), Some(42));
	assert!(!peers.exists(table, key).unwrap());
	batch.commit().unwrap();
	drop(chain_batch);
	assert_eq!(peers.get_ser::<u64>(table, key).unwrap(), Some(42));
	let batch = peers.batch_write().unwrap();
	assert!(batch.delete(table, key).unwrap());
	drop(batch);
	assert!(peers.exists(table, key).unwrap());
}
