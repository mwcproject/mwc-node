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

#[path = "../../tests/common/pmmr.rs"]
mod test_pmmr;
use mwc_core::core::hash::Hash;
use mwc_core::core::pmmr;
use mwc_core::core::pmmr::segment::{SegmentError, SegmentProof};
use mwc_core::core::pmmr::ReadablePMMR;
use mwc_core::core::{OutputIdentifier, Segment, SegmentIdentifier, TxKernel};
use mwc_core::ser;
use mwc_crates::croaring::Bitmap;
use mwc_crates::secp::pedersen::RangeProof;
use std::convert::TryInto;
use test_pmmr::TestElem;

#[test]
fn segment_identifier_display_handles_invalid_values() {
	let valid = SegmentIdentifier { height: 3, idx: 1 }.to_string();
	assert_eq!(valid, "(h:3, idx:1 offset:8 size:8)");

	let invalid_height = SegmentIdentifier { height: 64, idx: 0 }.to_string();
	assert!(invalid_height.contains("h:64"));
	assert!(invalid_height.contains("idx:0"));
	assert!(invalid_height.contains("Invalid"));

	let invalid_offset = SegmentIdentifier { height: 63, idx: 2 }.to_string();
	assert!(invalid_offset.contains("h:63"));
	assert!(invalid_offset.contains("idx:2"));
	assert!(invalid_offset.contains("Invalid"));
}

#[test]
fn segment_pos_range_rejects_nonexistent_segment() {
	let empty = SegmentIdentifier { height: 0, idx: 0 };
	assert!(matches!(
		empty.segment_pos_range(0),
		Err(SegmentError::NonExistent)
	));

	// A size-8 MMR has five leaves, so the segment starting at leaf offset 8
	// is beyond the end and must not produce an inverted position range.
	let past_end = SegmentIdentifier { height: 2, idx: 2 };
	assert!(matches!(
		past_end.segment_pos_range(8),
		Err(SegmentError::NonExistent)
	));
}

#[test]
fn segment_pos_range_rejects_incomplete_mmr_size() {
	let id = SegmentIdentifier { height: 0, idx: 3 };
	assert!(matches!(
		id.segment_pos_range(5),
		Err(SegmentError::InvalidMMRSize {
			mmr_size: 5,
			next_height: 1
		})
	));
}

#[test]
fn segment_from_parts_rejects_malformed_parallel_vectors() {
	let id = SegmentIdentifier { height: 0, idx: 0 };
	let proof = {
		let mut backend = pmmr::VecBackend::new(0);
		let mut mmr = pmmr::PMMR::new(&mut backend);
		mmr.push(&TestElem([0, 0, 0, 1])).unwrap();
		let segment =
			Segment::<TestElem>::from_pmmr(id, &mmr.readonly_pmmr(), None, 1, usize::MAX).unwrap();
		segment.parts().5
	};

	assert!(matches!(
		Segment::<TestElem>::from_parts(
			id,
			vec![0],
			Vec::new(),
			Vec::new(),
			Vec::new(),
			proof.clone()
		),
		Err(SegmentError::GenericError(msg)) if msg.contains("hash position count")
	));
	assert!(matches!(
		Segment::<TestElem>::from_parts(
			id,
			vec![1, 1],
			vec![Hash::default(), Hash::default()],
			Vec::new(),
			Vec::new(),
			proof.clone()
		),
		Err(SegmentError::GenericError(msg)) if msg.contains("hash positions")
	));
	assert!(matches!(
		Segment::from_parts(
			id,
			Vec::new(),
			Vec::new(),
			vec![0, 1],
			vec![TestElem([0, 0, 0, 1])],
			proof.clone()
		),
		Err(SegmentError::GenericError(msg)) if msg.contains("leaf position count")
	));
	assert!(matches!(
		Segment::from_parts(
			id,
			Vec::new(),
			Vec::new(),
			vec![1, 1],
			vec![TestElem([0, 0, 0, 1]), TestElem([0, 0, 0, 2])],
			proof
		),
		Err(SegmentError::GenericError(msg)) if msg.contains("leaf positions")
	));
}

#[test]
fn segment_validate_rejects_unconsumed_leaves_and_trims_extra_hashes() {
	let id = SegmentIdentifier { height: 1, idx: 0 };
	let mut backend = pmmr::VecBackend::new(0);
	let mut mmr = pmmr::PMMR::new(&mut backend);
	mmr.push(&TestElem([0, 0, 0, 1])).unwrap();
	mmr.push(&TestElem([0, 0, 0, 2])).unwrap();
	let mmr = mmr.readonly_pmmr();
	let mmr_size = mmr.unpruned_size();
	let root = mmr.root().unwrap();

	let valid = Segment::<TestElem>::from_pmmr(id, &mmr, None, 1, usize::MAX).unwrap();
	valid.clone().validate(0, mmr_size, None, &root).unwrap();

	let (id, hash_pos, hashes, mut leaf_pos, mut leaf_data, proof) = valid.clone().parts();
	leaf_pos.push(3);
	leaf_data.push(TestElem([0, 0, 0, 3]));
	let extra_leaf = Segment::from_parts(id, hash_pos, hashes, leaf_pos, leaf_data, proof).unwrap();
	assert!(matches!(
		extra_leaf.validate(0, mmr_size, None, &root),
		Err(SegmentError::GenericError(msg)) if msg.contains("unconsumed leaf position")
	));

	let (id, mut hash_pos, mut hashes, leaf_pos, leaf_data, proof) = valid.parts();
	hash_pos.push(3);
	hashes.push(Hash::default());
	let extra_hash = Segment::from_parts(id, hash_pos, hashes, leaf_pos, leaf_data, proof).unwrap();
	let trimmed = extra_hash.validate(0, mmr_size, None, &root).unwrap();
	let (_, hash_pos, hashes, _, _, _) = trimmed.parts();
	assert!(hash_pos.is_empty());
	assert!(hashes.is_empty());

	let mut bitmap = Bitmap::new();
	bitmap.add_range(0..2);
	let valid = Segment::<TestElem>::from_pmmr(id, &mmr, Some(&bitmap), 1, usize::MAX).unwrap();
	let valid = valid.validate(0, mmr_size, Some(&bitmap), &root).unwrap();
	let (id, mut hash_pos, mut hashes, leaf_pos, leaf_data, proof) = valid.parts();
	hash_pos.push(0);
	hashes.push(Hash::default());
	let extra_hash = Segment::from_parts(id, hash_pos, hashes, leaf_pos, leaf_data, proof).unwrap();
	let trimmed = extra_hash
		.validate(0, mmr_size, Some(&bitmap), &root)
		.unwrap();
	let (_, hash_pos, hashes, _, _, _) = trimmed.parts();
	assert!(hash_pos.is_empty());
	assert!(hashes.is_empty());
}

#[test]
fn segment_from_pmmr_bitmap_requires_kept_leaf_data() {
	let id = SegmentIdentifier { height: 1, idx: 0 };
	let mut backend = pmmr::VecBackend::<TestElem>::new_hash_only(0);
	let mut mmr = pmmr::PMMR::new(&mut backend);
	mmr.push(&TestElem([0, 0, 0, 1])).unwrap();
	mmr.push(&TestElem([0, 0, 0, 2])).unwrap();

	let mut bitmap = Bitmap::new();
	bitmap.add(0);

	assert!(matches!(
		Segment::<TestElem>::from_pmmr(id, &mmr.readonly_pmmr(), Some(&bitmap), 16, usize::MAX),
		Err(SegmentError::MissingLeaf(0))
	));
}

#[test]
fn segment_from_pmmr_keeps_legacy_size_limit_boundary() {
	let leaf_size = 16;
	let id = SegmentIdentifier { height: 0, idx: 0 };
	let mut backend = pmmr::VecBackend::new(0);
	let mut mmr = pmmr::PMMR::new(&mut backend);
	mmr.push(&TestElem([0, 0, 0, 1])).unwrap();
	Segment::<TestElem>::from_pmmr(id, &mmr.readonly_pmmr(), None, leaf_size, 0).unwrap();

	let mut backend = pmmr::VecBackend::new(0);
	let mut mmr = pmmr::PMMR::new(&mut backend);
	mmr.push(&TestElem([0, 0, 0, 1])).unwrap();
	mmr.push(&TestElem([0, 0, 0, 2])).unwrap();

	assert!(matches!(
		Segment::<TestElem>::from_pmmr(
			SegmentIdentifier { height: 1, idx: 0 },
			&mmr.readonly_pmmr(),
			None,
			leaf_size,
			0
		),
		Err(SegmentError::SegmentSizeAboveLimit)
	));
}

#[test]
fn segment_from_pmmr_bitmap_applies_size_limit_after_pruning() {
	let id = SegmentIdentifier { height: 1, idx: 0 };
	let mut backend = pmmr::VecBackend::new(0);
	let mut mmr = pmmr::PMMR::new(&mut backend);
	mmr.push(&TestElem([0, 0, 0, 1])).unwrap();
	mmr.push(&TestElem([0, 0, 0, 2])).unwrap();
	let mmr = mmr.readonly_pmmr();
	let mmr_size = mmr.unpruned_size();
	let root = mmr.root().unwrap();
	let result_size_limit = 40;

	// The two physical leaves would require 48 bytes, but the
	// fully pruned result contains one 40-byte hash entry and must be accepted.
	let bitmap = Bitmap::new();
	let segment =
		Segment::<TestElem>::from_pmmr(id, &mmr, Some(&bitmap), 16, result_size_limit).unwrap();
	segment.validate(0, mmr_size, Some(&bitmap), &root).unwrap();

	// Retaining the leaf pair produces a 48-byte result and must still be rejected.
	let mut bitmap = Bitmap::new();
	bitmap.add(0);
	assert!(matches!(
		Segment::<TestElem>::from_pmmr(id, &mmr, Some(&bitmap), 16, result_size_limit),
		Err(SegmentError::SegmentSizeAboveLimit)
	));
}

#[test]
fn segment_from_pmmr_accepts_sparse_h10_result_at_twice_pibd_limit() {
	let id = SegmentIdentifier { height: 10, idx: 0 };
	let mut backend = pmmr::VecBackend::new(0);
	let mut mmr = pmmr::PMMR::new(&mut backend);
	for i in 0..(1 << 10) {
		mmr.push(&TestElem([i / 7, i / 5, i / 3, i])).unwrap();
	}
	let mmr = mmr.readonly_pmmr();
	let mmr_size = mmr.unpruned_size();
	let root = mmr.root().unwrap();

	// Match RangeProof PMMR accounting: 683 bytes per leaf plus its position.
	// A dense segment exceeds the 2x PIBD limit, while the sparse
	// resulting segment remains comfortably below it.
	let rangeproof_leaf_size = 683;
	let twice_pibd_limit = 2 * 256 * 1024;
	let mut bitmap = Bitmap::new();
	bitmap.add(511);

	let segment = Segment::<TestElem>::from_pmmr(
		id,
		&mmr,
		Some(&bitmap),
		rangeproof_leaf_size,
		twice_pibd_limit,
	)
	.unwrap();
	segment.validate(0, mmr_size, Some(&bitmap), &root).unwrap();
}

#[test]
fn prunable_builder_skips_empty_subtrees_and_stops_at_payload_limit() {
	use mwc_core::core::hash::DefaultHashable;
	use std::sync::atomic::{AtomicUsize, Ordering};

	// VecBackend calls as_elmt when reading the stored leaf data.
	static READS: AtomicUsize = AtomicUsize::new(0);

	#[derive(Clone, Debug)]
	struct CountedLeaf(TestElem);

	impl DefaultHashable for CountedLeaf {}

	impl ser::NetworkWriteable for CountedLeaf {
		fn write_network<W: ser::NetworkWriter>(&self, writer: &mut W) -> Result<(), ser::Error> {
			self.0.write_network(writer)
		}
	}

	impl ser::PMMRable for CountedLeaf {
		type E = TestElem;

		fn as_elmt(&self) -> Result<Self::E, ser::Error> {
			READS.fetch_add(1, Ordering::Relaxed);
			Ok(self.0)
		}
	}

	let id = SegmentIdentifier::new(10, 0);
	let mut backend = pmmr::VecBackend::new(0);
	let mut mmr = pmmr::PMMR::new(&mut backend);
	for i in 0..1024 {
		mmr.push(&CountedLeaf(TestElem([0, 0, 0, i]))).unwrap();
	}
	let source = mmr.readonly_pmmr();
	let mut bitmap = Bitmap::new();
	bitmap.add(511);
	READS.store(0, Ordering::Relaxed);
	let segment =
		Segment::<TestElem>::from_pmmr(id, &source, Some(&bitmap), 16, usize::MAX).unwrap();
	assert_eq!(READS.load(Ordering::Relaxed), 2);
	assert_eq!(segment.leaf_iter().count(), 2);
	assert_eq!(segment.hash_iter().count(), 9);
	segment
		.validate(
			0,
			source.unpruned_size(),
			Some(&bitmap),
			&source.root().unwrap(),
		)
		.unwrap();

	// With all leaves live, the second leaf exceeds a one-leaf budget.
	bitmap.add_range(0..1024);
	READS.store(0, Ordering::Relaxed);
	assert!(matches!(
		Segment::<TestElem>::from_pmmr(id, &source, Some(&bitmap), 16, 24),
		Err(SegmentError::SegmentSizeAboveLimit)
	));
	assert!(READS.load(Ordering::Relaxed) <= 2);
}

#[test]
fn segment_validate_accepts_large_sparse_bitmap_segment() {
	let id = SegmentIdentifier { height: 12, idx: 0 };
	let mut backend = pmmr::VecBackend::new(0);
	let mut mmr = pmmr::PMMR::new(&mut backend);
	for i in 0..(1 << 12) {
		mmr.push(&TestElem([i / 7, i / 5, i / 3, i])).unwrap();
	}
	let mmr = mmr.readonly_pmmr();
	let mmr_size = mmr.unpruned_size();
	let root = mmr.root().unwrap();

	let mut bitmap = Bitmap::new();
	bitmap.add(2_047);

	let segment = Segment::<TestElem>::from_pmmr(id, &mmr, Some(&bitmap), 16, usize::MAX).unwrap();
	let segment_root = segment.root(0, mmr_size, Some(&bitmap)).unwrap().unwrap();
	let (_first, last) = id.segment_pos_range(mmr_size).unwrap();
	assert_eq!(segment_root, mmr.get_hash(last).unwrap().unwrap());
	segment.validate(0, mmr_size, Some(&bitmap), &root).unwrap();
}

#[test]
fn segment_validate_accepts_sparse_bitmap_final_segment() {
	let id = SegmentIdentifier { height: 6, idx: 1 };
	let mut backend = pmmr::VecBackend::new(0);
	let mut mmr = pmmr::PMMR::new(&mut backend);
	for i in 0..70 {
		mmr.push(&TestElem([i / 7, i / 5, i / 3, i])).unwrap();
	}
	let mmr = mmr.readonly_pmmr();
	let mmr_size = mmr.unpruned_size();
	let root = mmr.root().unwrap();

	let mut bitmap = Bitmap::new();
	bitmap.add(68);

	let segment = Segment::<TestElem>::from_pmmr(id, &mmr, Some(&bitmap), 16, usize::MAX).unwrap();
	segment.validate(0, mmr_size, Some(&bitmap), &root).unwrap();
}

#[test]
fn segment_read_rejects_oversized_counts_before_allocation() {
	let oversized_count = ser::READ_VEC_SIZE_LIMIT + 1;

	let mut bytes = vec![0];
	bytes.extend_from_slice(&0u64.to_be_bytes());
	bytes.extend_from_slice(&oversized_count.to_be_bytes());
	match ser::deserialize_network_default::<Segment<TestElem>, _>(0, &mut &bytes[..], true) {
		Err(ser::Error::TooLargeReadErr(msg)) => {
			assert!(msg.contains("Segment::read_network n_hashes"), "{}", msg);
		}
		other => panic!("expected oversized n_hashes rejection, got {:?}", other),
	}

	let mut bytes = vec![0];
	bytes.extend_from_slice(&0u64.to_be_bytes());
	bytes.extend_from_slice(&0u64.to_be_bytes());
	bytes.extend_from_slice(&oversized_count.to_be_bytes());
	match ser::deserialize_network_default::<Segment<TestElem>, _>(0, &mut &bytes[..], true) {
		Err(ser::Error::TooLargeReadErr(msg)) => {
			assert!(msg.contains("Segment::read_network n_leaves"), "{}", msg);
		}
		other => panic!("expected oversized n_leaves rejection, got {:?}", other),
	}
}

#[test]
fn segment_read_checks_capacity_and_memory_before_reading_positions() {
	// Stop each input after the count. A size error instead of EOF proves the
	// decoder rejected the declaration before trying to read any positions.
	fn check<T: ser::NetworkReadable>() {
		for (height, count, reason) in [
			(1, 3u64, "segment capacity"),
			(17, ser::READ_VEC_SIZE_LIMIT, "decode budget"),
		] {
			let mut bytes = Vec::new();
			ser::serialize_network_default(0, &mut bytes, &SegmentIdentifier::new(height, 0), true)
				.unwrap();
			bytes.extend_from_slice(&0u64.to_be_bytes()); // No hashes.
			bytes.extend_from_slice(&count.to_be_bytes());
			assert!(matches!(
				ser::deserialize_network_default::<Segment<T>, _>(0, &mut &bytes[..], true),
				Err(ser::Error::TooLargeReadErr(msg)) if msg.contains(reason)
			));
		}
	}

	// Bitmap segments have a separate block/chunk decoder in mwc_chain.
	check::<Hash>();
	check::<OutputIdentifier>();
	check::<RangeProof>();
	check::<TxKernel>();
}

#[test]
fn segment_read_charges_hashes_and_leaves_to_one_budget() {
	// Each group fits alone. Together their data and positions exceed 1 MiB.
	let count = 16_384u64;
	let mut bytes = Vec::new();
	ser::serialize_network_default(0, &mut bytes, &SegmentIdentifier::new(15, 0), true).unwrap();
	bytes.extend_from_slice(&count.to_be_bytes());
	for pos in 1..=count {
		bytes.extend_from_slice(&pos.to_be_bytes());
	}
	bytes.resize(bytes.len() + count as usize * Hash::LEN, 0);
	bytes.extend_from_slice(&count.to_be_bytes());
	assert!(matches!(
		ser::deserialize_network_default::<Segment<Hash>, _>(0, &mut &bytes[..], true),
		Err(ser::Error::TooLargeReadErr(msg)) if msg.contains("decode budget")
	));
}

#[test]
fn segment_read_accepts_full_and_partial_segments() {
	// Three leaves give one full segment and a one-leaf tail at height one.
	let mut backend = pmmr::VecBackend::new(0);
	let mut mmr = pmmr::PMMR::new(&mut backend);
	for i in 0..3 {
		mmr.push(&TestElem([i; 4])).unwrap();
	}
	for idx in 0..2 {
		let id = SegmentIdentifier::new(1, idx);
		let segment =
			Segment::<TestElem>::from_pmmr(id, &mmr.readonly_pmmr(), None, 16, usize::MAX).unwrap();
		let mut bytes = Vec::new();
		ser::serialize_network_default(0, &mut bytes, &segment, true).unwrap();
		let decoded =
			ser::deserialize_network_default::<Segment<TestElem>, _>(0, &mut &bytes[..], true)
				.unwrap();
		assert_eq!(decoded, segment);
	}
}

#[test]
fn segment_proof_read_rejects_protocol_oversized_hash_count_before_allocation() {
	let protocol_limit = u64::from(u64::BITS) * 2 + 1;
	let mut bytes = Vec::new();
	bytes.extend_from_slice(&(protocol_limit + 1).to_be_bytes());
	match ser::deserialize_network_default::<SegmentProof, _>(0, &mut &bytes[..], true) {
		Err(ser::Error::TooLargeReadErr(msg)) => {
			assert!(
				msg.contains("SegmentProof::read_network n_hashes"),
				"{}",
				msg
			);
			assert!(msg.contains("protocol limit"), "{}", msg);
		}
		other => panic!(
			"expected oversized segment proof hash count rejection, got {:?}",
			other
		),
	}
}

#[test]
fn segment_proof_read_allows_protocol_hash_count_limit() {
	let protocol_limit = u64::from(u64::BITS) * 2 + 1;
	let mut bytes = Vec::new();
	bytes.extend_from_slice(&protocol_limit.to_be_bytes());
	for _ in 0..protocol_limit {
		bytes.extend_from_slice(Hash::default().as_ref());
	}

	let proof =
		ser::deserialize_network_default::<SegmentProof, _>(0, &mut &bytes[..], true).unwrap();

	assert_eq!(proof.size(), protocol_limit as usize);
}

#[test]
fn segment_validate_rejects_trailing_proof_hashes() {
	let id = SegmentIdentifier { height: 0, idx: 0 };
	let mut backend = pmmr::VecBackend::new(0);
	let mut mmr = pmmr::PMMR::new(&mut backend);
	mmr.push(&TestElem([0, 0, 0, 1])).unwrap();
	mmr.push(&TestElem([0, 0, 0, 2])).unwrap();
	let mmr = mmr.readonly_pmmr();
	let mmr_size = mmr.unpruned_size();
	let root = mmr.root().unwrap();

	let valid = Segment::<TestElem>::from_pmmr(id, &mmr, None, 1, usize::MAX).unwrap();
	valid.clone().validate(0, mmr_size, None, &root).unwrap();
	let (id, hash_pos, hashes, leaf_pos, leaf_data, proof) = valid.parts();

	let mut proof_bytes =
		ser::serialize_network_vec(0, &proof, ser::ProtocolVersion(1), true).unwrap();
	let proof_hashes = u64::from_be_bytes(proof_bytes[..8].try_into().unwrap());
	proof_bytes[..8].copy_from_slice(&proof_hashes.checked_add(1).unwrap().to_be_bytes());
	proof_bytes.extend_from_slice(Hash::default().as_ref());
	let proof = ser::deserialize_network_default::<SegmentProof, _>(0, &mut &proof_bytes[..], true)
		.unwrap();
	let segment = Segment::from_parts(id, hash_pos, hashes, leaf_pos, leaf_data, proof).unwrap();

	assert!(matches!(
		segment.validate(0, mmr_size, None, &root),
		Err(SegmentError::GenericError(msg)) if msg.contains("trailing hash")
	));
}

#[test]
fn segment_proof_reconstruct_root_rejects_incomplete_mmr_size() {
	let proof_bytes = 0u64.to_be_bytes();
	let proof = ser::deserialize_network_default::<SegmentProof, _>(0, &mut &proof_bytes[..], true)
		.unwrap();

	assert!(matches!(
		proof.reconstruct_root(0, 5, 3, 3, Hash::default(), 3),
		Err(SegmentError::InvalidMMRSize {
			mmr_size: 5,
			next_height: 1
		})
	));
}

fn test_unprunable_size(height: u8, n_leaves: u32) {
	let size = 1u64 << height;
	let n_segments = (n_leaves as u64 + size - 1) / size;

	// Build an MMR with n_leaves leaves
	let mut ba = pmmr::VecBackend::new(0);
	let mut mmr = pmmr::PMMR::new(&mut ba);
	for i in 0..n_leaves {
		mmr.push(&TestElem([i / 7, i / 5, i / 3, i])).unwrap();
	}
	let mmr = mmr.readonly_pmmr();
	let last_pos = mmr.unpruned_size();
	let root = mmr.root().unwrap();

	for idx in 0..n_segments {
		let id = SegmentIdentifier { height, idx };
		let segment = Segment::<TestElem>::from_pmmr(id, &mmr, None, 1, usize::MAX).unwrap();
		println!(
			"\n\n>>>>>>> N_LEAVES = {}, LAST_POS = {}, SEGMENT = {}:\n{:#?}",
			n_leaves, last_pos, idx, segment
		);
		if idx < n_segments - 1 || (n_leaves as u64) % size == 0 {
			// Check if the reconstructed subtree root matches with the hash stored in the mmr
			let subtree_root = segment.root(0, last_pos, None).unwrap().unwrap();
			let last =
				pmmr::insertion_to_pmmr_index((idx + 1) * size - 1).unwrap() + (height as u64);
			assert_eq!(subtree_root, mmr.get_hash(last).unwrap().unwrap());
			println!(" ROOT OK");
		}
		segment.validate(0, last_pos, None, &root).unwrap();
		println!(" PROOF OK");
	}
}

#[test]
fn unprunable_mmr() {
	for i in 1..=64 {
		test_unprunable_size(3, i);
	}
}

#[test]
fn unprunable_mmr_2618() {
	test_unprunable_size(10, 2618);
}

mod prunable_equivalence {
	use super::*;
	use mwc_crates::rand::{rngs::StdRng, RngExt, SeedableRng};

	type SegmentSource<'a> = pmmr::ReadonlyPMMR<'a, TestElem, pmmr::VecBackend<TestElem>>;
	const LEAF_SIZE: usize = 16;

	// Test-only reference for the previous copy, prune, compact and extract
	// algorithm. Return the payload charged before redundant hashes were trimmed.
	fn legacy_segment(
		source: &SegmentSource<'_>,
		id: SegmentIdentifier,
		bitmap: &Bitmap,
	) -> (Segment<TestElem>, usize) {
		let size = source.unpruned_size();
		let (first, last) = id.segment_pos_range(size).unwrap();
		let mut backend = pmmr::VecBackend::new(0);
		let mut copy = pmmr::PMMR::new(&mut backend);
		copy.update_index_offset(first);
		let mut prune = Vec::new();
		for pos in first..=last {
			if let Some(data) = source.get_data_from_file(pos).unwrap() {
				copy.push(&data).unwrap();
				let leaf = pmmr::pmmr_leaf_to_insertion_index(pos).unwrap() as u32;
				if !bitmap.contains(leaf) && !bitmap.contains(leaf ^ 1) && pos != size - 1 {
					prune.push(pos - first);
				}
			} else if pos - first >= copy.size() {
				if let Some(hash) = source.get_from_file(pos).unwrap() {
					copy.push_pruned_subtree(hash, pos - first).unwrap();
				}
			}
		}
		for pos in prune {
			assert!(copy.prune(pos).unwrap());
		}
		let copy_size = copy.size();
		backend.compact(true).unwrap();
		let copy = pmmr::ReadonlyPMMR::at(&backend, copy_size);
		let (mut hash_pos, mut hashes) = (Vec::new(), Vec::new());
		let (mut leaf_pos, mut data) = (Vec::new(), Vec::new());
		for pos in 0..copy_size {
			if let Some(leaf) = copy.get_data(pos).unwrap() {
				leaf_pos.push(first + pos);
				data.push(leaf);
			} else if let Some(hash) = copy.get_from_file(pos).unwrap() {
				hash_pos.push(first + pos);
				hashes.push(hash);
			}
		}
		let charged = data.len() * (LEAF_SIZE + 8) + hashes.len() * (32 + 8);

		// A fully compacted segment borrows its first available ancestor.
		// This hash was outside the payload accounting in the old builder.
		let branch = pmmr::family_branch(last, size).unwrap();
		let mut start = last;
		if data.is_empty() && hashes.is_empty() {
			for &(parent, _) in &branch {
				if let Some(hash) = source.get_from_file(parent).unwrap() {
					hash_pos.push(parent);
					hashes.push(hash);
					start = parent;
					break;
				}
			}
		}

		// Derive the proof independently using the public PMMR API.
		let mut proof = Vec::new();
		for &(parent, sibling) in &branch {
			if parent > start {
				proof.push(source.get_from_file(sibling).unwrap().unwrap());
			}
		}
		let peak = branch.last().map(|&(pos, _)| pos).unwrap_or(last);
		proof.extend(source.bag_the_rhs(peak).unwrap());
		for pos in pmmr::peaks(size).unwrap().into_iter().rev() {
			if pos < first {
				proof.push(source.get_peak_from_file(pos).unwrap().unwrap());
			}
		}
		let mut bytes = (proof.len() as u64).to_be_bytes().to_vec();
		for hash in proof {
			bytes.extend_from_slice(hash.as_ref());
		}
		let proof =
			ser::deserialize_network_default::<SegmentProof, _>(0, &mut &bytes[..], true).unwrap();
		let segment = Segment::from_parts(id, hash_pos, hashes, leaf_pos, data, proof).unwrap();
		// Validation performs the same trimming as the old builder.
		let segment = segment
			.validate(0, size, Some(bitmap), &source.root().unwrap())
			.unwrap();
		(segment, charged)
	}

	fn compare(source: &SegmentSource<'_>, bitmap: &Bitmap, id: SegmentIdentifier, case: &str) {
		let (expected, limit) = legacy_segment(source, id, bitmap);
		let build =
			|limit| Segment::<TestElem>::from_pmmr(id, source, Some(bitmap), LEAF_SIZE, limit);
		let actual = build(limit).unwrap_or_else(|e| panic!("{} {} at {}: {}", case, id, limit, e));
		let serialize = |segment: &Segment<TestElem>| {
			ser::serialize_network_vec(0, segment, ser::ProtocolVersion(1), true).unwrap()
		};
		assert_eq!(serialize(&actual), serialize(&expected), "{} {}", case, id);
		actual
			.validate(
				0,
				source.unpruned_size(),
				Some(bitmap),
				&source.root().unwrap(),
			)
			.unwrap();
		if limit > 0 {
			assert!(
				matches!(build(limit - 1), Err(SegmentError::SegmentSizeAboveLimit)),
				"{} {} should reject limit {}",
				case,
				id,
				limit - 1
			);
		}
	}

	#[test]
	fn matches_legacy_across_fill_ratios_and_compaction_states() {
		// Three smaller peaks follow the first 128 leaves, ending on an unpaired leaf.
		const N: u32 = 141;
		let mut rng = StdRng::seed_from_u64(0x51_47_4d_54);
		let mut backend = pmmr::VecBackend::new(0);
		let mut full = pmmr::PMMR::new(&mut backend);
		for _ in 0..N {
			full.push(&TestElem(rng.random())).unwrap();
		}
		let full = full.readonly_pmmr();

		for fill in [0, 2, 20, 50, 90, 100] {
			let mut bitmap = Bitmap::new();
			for i in 0..N {
				if rng.random_range(0..100) < fill {
					bitmap.add(i);
				}
			}

			// Replace empty eight-leaf subtrees by their root alone, so even
			// get_data_from_file cannot recover the compacted leaves.
			let mut compact_backend = pmmr::VecBackend::new(0);
			let mut compact = pmmr::PMMR::new(&mut compact_backend);
			for first in (0..N).step_by(8) {
				let end = (first + 8).min(N);
				if end - first == 8 && bitmap.range_cardinality(first..end) == 0 {
					let pos = pmmr::insertion_to_pmmr_index(u64::from(end - 1)).unwrap() + 3;
					compact
						.push_pruned_subtree(full.get_from_file(pos).unwrap().unwrap(), pos)
						.unwrap();
				} else {
					for i in first..end {
						let pos = pmmr::insertion_to_pmmr_index(u64::from(i)).unwrap();
						compact.push(&full.get_data(pos).unwrap().unwrap()).unwrap();
					}
				}
			}
			let compact = compact.readonly_pmmr();
			assert_eq!(compact.root().unwrap(), full.root().unwrap());
			for (source, state) in [(&full, "full"), (&compact, "compact")] {
				let case = format!("fill={}%, source={}", fill, state);
				for height in [0, 2, 3, 5, 7, 8] {
					for idx in 0..u64::from(N).div_ceil(1 << height) {
						compare(source, &bitmap, SegmentIdentifier { height, idx }, &case);
					}
				}
			}
		}
	}
}
