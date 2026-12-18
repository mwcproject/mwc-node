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

use mwc_chain::store::ChainStateStore;
use mwc_chain::types::{CommitPos, KernelPos};
use mwc_core::global;
use mwc_crates::secp::constants::PEDERSEN_COMMITMENT_SIZE;
use mwc_crates::secp::pedersen::Commitment;
use mwc_crates::tempfile::TempDir;
use mwc_store::{Error, Table};
use mwc_util::secp_static;

fn setup_test() -> (TempDir, ChainStateStore) {
	mwc_util::init_test_logger().unwrap();
	global::set_local_chain_type(global::ChainTypes::AutomatedTesting);
	let dir = TempDir::new().unwrap();
	let store = ChainStateStore::new(0, dir.path().to_str().unwrap()).unwrap();
	(dir, store)
}

#[test]
fn test_store_kernel_idx() -> Result<(), Error> {
	let (_dir, store) = setup_test();
	let excess = secp_static::commit_to_zero_value();
	let batch = store.batch_write()?;
	assert_eq!(batch.get_latest_nrd_kernel(&excess)?, None);

	// Crossing a byte boundary must preserve numeric order. Only the height
	// belongs in the value, since the position is already in the key.
	let first = CommitPos {
		pos: 255,
		height: 7,
	};
	let latest = CommitPos {
		pos: 256,
		height: 9,
	};
	batch.save_nrd_kernel(&excess, first)?;
	assert_eq!(batch.get_latest_nrd_kernel(&excess)?, Some(first));
	batch.save_nrd_kernel(&excess, latest)?;
	let key = [excess.as_ref(), &latest.pos.to_be_bytes()].concat();
	assert_eq!(
		batch.db.get_bytes(Table::NRD, &key)?,
		Some(latest.height.to_be_bytes().to_vec())
	);

	// Reject earlier and duplicate positions without overwriting either height.
	for pos in [first.pos, latest.pos] {
		assert!(matches!(
			batch.save_nrd_kernel(&excess, CommitPos { pos, height: 10 }),
			Err(Error::OtherErr(msg)) if msg == "pos must be increasing"
		));
	}
	assert_eq!(batch.get_latest_nrd_kernel(&excess)?, Some(latest));
	batch.commit()?;
	assert_eq!(
		store.batch_read()?.get_latest_nrd_kernel(&excess)?,
		Some(latest)
	);
	Ok(())
}

#[test]
fn test_store_kernel_idx_rollback() -> Result<(), Error> {
	let (_dir, store) = setup_test();
	let excess = secp_static::commit_to_zero_value();
	let first = CommitPos { pos: 1, height: 1 };
	let next = CommitPos { pos: 4, height: 2 };
	let mut batch = store.batch_write()?;
	batch.save_nrd_kernel(&excess, first)?;

	// A dropped child must leave the parent's latest occurrence unchanged.
	{
		let child = batch.child()?;
		child.save_nrd_kernel(&excess, next)?;
		assert_eq!(child.get_latest_nrd_kernel(&excess)?, Some(next));
	}
	assert_eq!(batch.get_latest_nrd_kernel(&excess)?, Some(first));
	batch.commit()?;

	// A child commit remains reversible until the outer batch commits.
	{
		let mut parent = store.batch_write()?;
		let child = parent.child()?;
		child.rewind_nrd_kernel(&excess, 0)?;
		child.commit()?;
		assert_eq!(parent.get_latest_nrd_kernel(&excess)?, None);
	}
	assert_eq!(
		store.batch_read()?.get_latest_nrd_kernel(&excess)?,
		Some(first)
	);
	Ok(())
}

#[test]
fn test_store_kernel_idx_rewind() -> Result<(), Error> {
	let (_dir, store) = setup_test();
	let excess = secp_static::commit_to_zero_value();
	let batch = store.batch_write()?;
	let first = CommitPos { pos: 1, height: 1 };
	let second = CommitPos { pos: 4, height: 3 };
	batch.save_nrd_kernel(&excess, first)?;
	batch.save_nrd_kernel(&excess, second)?;
	batch.save_nrd_kernel(&excess, CommitPos { pos: 8, height: 5 })?;

	// Rewind to the previous PMMR size, keeping the boundary itself.
	batch.rewind_nrd_kernel(&excess, first.pos)?;
	assert_eq!(batch.get_latest_nrd_kernel(&excess)?, Some(first));
	batch.rewind_nrd_kernel(&excess, 2)?;
	assert_eq!(batch.get_latest_nrd_kernel(&excess)?, Some(first));

	// Reapply on another branch and then rewind past its earliest occurrence.
	batch.save_nrd_kernel(&excess, second)?;
	assert_eq!(batch.get_latest_nrd_kernel(&excess)?, Some(second));
	batch.rewind_nrd_kernel(&excess, 0)?;
	batch.rewind_nrd_kernel(&excess, 0)?;
	assert_eq!(batch.get_latest_nrd_kernel(&excess)?, None);
	Ok(())
}

#[test]
fn test_store_kernel_idx_multiple_commits() -> Result<(), Error> {
	let (_dir, store) = setup_test();
	// These synthetic keys share all but the last byte. A lookup between
	// them must ignore the preceding excess returned by the MDBX cursor.
	let excess = |last| {
		let mut key = [0; PEDERSEN_COMMITMENT_SIZE];
		key[PEDERSEN_COMMITMENT_SIZE - 1] = last;
		Commitment(key)
	};
	let batch = store.batch_write()?;
	let first = CommitPos { pos: 1, height: 1 };
	let second = CommitPos { pos: 2, height: 2 };
	batch.save_nrd_kernel(&excess(1), first)?;
	batch.save_nrd_kernel(&excess(3), second)?;
	for missing in [0, 2, 4] {
		assert_eq!(batch.get_latest_nrd_kernel(&excess(missing))?, None);
		batch.rewind_nrd_kernel(&excess(missing), 0)?;
	}
	assert_eq!(batch.get_latest_nrd_kernel(&excess(1))?, Some(first));
	batch.rewind_nrd_kernel(&excess(1), 0)?;
	assert_eq!(batch.get_latest_nrd_kernel(&excess(1))?, None);
	assert_eq!(batch.get_latest_nrd_kernel(&excess(3))?, Some(second));
	Ok(())
}

#[test]
fn test_store_kernel_idx_corrupt_entry() -> Result<(), Error> {
	let (_dir, store) = setup_test();
	let excess = secp_static::commit_to_zero_value();
	let batch = store.batch_write()?;

	// A truncated position or height must fail the lookup. Treating it as
	// missing would allow validation to skip the relative height check.
	let key = [excess.as_ref(), &1u64.to_be_bytes()].concat();
	let short_key = &key[..key.len() - 1];
	batch.db.set(Table::NRD, short_key, &1u64)?;
	assert!(matches!(
		batch.get_latest_nrd_kernel(&excess),
		Err(Error::SerErr(_))
	));
	batch.db.delete(Table::NRD, short_key)?;
	batch.db.put_bytes(Table::NRD, &key, &[1])?;
	assert!(matches!(
		batch.get_latest_nrd_kernel(&excess),
		Err(Error::SerErr(_))
	));
	Ok(())
}

#[test]
fn test_store_kernel_idx_clear() -> Result<(), Error> {
	let (_dir, store) = setup_test();
	let excess = secp_static::commit_to_zero_value();
	// Populate all three indexes with the same commitment. The two kernel
	// tables also share the exact composite key for the second occurrence.
	let batch = store.batch_write()?;
	let output = CommitPos { pos: 1, height: 1 };
	let kernel = KernelPos { pos: 2, height: 2 };
	batch.save_output_pos_height(&excess, output)?;
	batch.save_kernel_pos(&excess, kernel)?;
	batch.save_nrd_kernel(&excess, output)?;
	batch.save_nrd_kernel(&excess, CommitPos { pos: 2, height: 2 })?;
	batch.commit()?;

	// Clearing NRD must leave both other indexes intact after commit.
	let batch = store.batch_write()?;
	assert!(batch.db.has_entries(Table::NRD)?);
	batch.clear_nrd_kernel_index()?;
	batch.commit()?;
	let read = store.batch_read()?;
	assert!(!read.db.has_entries(Table::NRD)?);
	assert_eq!(read.get_output_pos_height(&excess)?, Some(output));
	assert_eq!(
		read.kernel_pos_iter(&excess)?.next().transpose()?,
		Some(kernel)
	);
	Ok(())
}
