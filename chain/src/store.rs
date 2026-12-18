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

//! Implements storage primitives required by the chain

use crate::types::{CommitPos, KernelPos, SpentCommitmentRecord, SpentOutput, Tip};
use mwc_core::consensus::{self, HeaderDifficultyInfo};
use mwc_core::core::hash::{Hash, Hashed};
use mwc_core::core::{Block, BlockHeader, BlockSums, Inputs};
use mwc_core::pow::Difficulty;
use mwc_core::ser;
use mwc_core::ser::{DBReadable, DBWriteable};
use mwc_crates::croaring::Bitmap;
use mwc_crates::log::debug;
use mwc_crates::secp::pedersen::Commitment;
pub use mwc_store::Table;
use mwc_store::{option_to_not_found, to_key, Error};
use std::convert::{TryFrom, TryInto};
use std::sync::Arc;

const HEAD_KEY: &[u8] = b"H";
const TAIL_KEY: &[u8] = b"T";
const HEADER_HEAD_KEY: &[u8] = b"G";

// Flags and named metadata may share the same name in the metadata table.
const BOOL_FLAG_PREFIX: u8 = b'F';
const METADATA_PREFIX: u8 = b'm';
/// Set from the initial PIBD body reset until validation and indexing complete.
pub(crate) const PIBD_IN_PROGRESS: &str = "pibd_in_progress";
const KERNEL_POS_INDEX_COMPLETE: &str = "kernel_pos_index_complete";
/// Boolean flag for output_pos index completeness.
const OUTPUT_POS_INDEX_COMPLETE: &str = "output_pos_index_complete";
/// Boolean flag that the spent commitment index contains a complete baseline
/// for canonical body blocks within one cut-through horizon of the head.
/// Subsequent validation may add records for locally processed forks.
const SPENT_COMMITMENT_RECORD_INDEX_COMPLETE: &str = "spent_commitment_record_index_complete";

/// Kernel positions and NRD entries share the same key layout in separate
/// tables. Big-endian positions sort numerically within each commitment.
fn commit_pos_key(commit: &Commitment, pos: u64) -> Vec<u8> {
	[commit.as_ref(), &pos.to_be_bytes()].concat()
}

/// Compare a trusted stored block with a candidate after normalizing legacy
/// inputs to the same commitment-only representation used by v3 peers.
pub(crate) fn blocks_equal_as_v3(
	context_id: u32,
	stored: &Block,
	candidate: &Block,
) -> Result<bool, ser::Error> {
	if stored.header != candidate.header || stored.coinbase_opening != candidate.coinbase_opening {
		return Ok(false);
	}

	Ok(ser::serialize_db(context_id, &stored.body)?
		== ser::serialize_db(context_id, &candidate.body)?)
}

/// Reads and updates block data, chain tips and indexes in the MDBX chain store.
pub struct ChainStateStore {
	pub(crate) db: mwc_store::ChainStore,
}

impl ChainStateStore {
	/// Create new chain store
	pub fn new(context_id: u32, db_root: &str) -> Result<Self, Error> {
		let db = mwc_store::ChainStore::new(context_id, db_root)?;
		crate::validation::reset(context_id);
		Ok(Self { db })
	}

	/// The current chain head.
	pub fn head(&self) -> Result<Tip, Error> {
		option_to_not_found(self.db.get(Table::STATE, HEAD_KEY), || "HEAD".to_owned())
	}

	/// The current header head (may differ from chain head).
	pub fn header_head(&self) -> Result<Tip, Error> {
		option_to_not_found(self.db.get(Table::META, HEADER_HEAD_KEY), || {
			"HEADER_HEAD".to_owned()
		})
	}

	/// The current chain "tail" (earliest block in the store).
	pub fn tail(&self) -> Result<Tip, Error> {
		option_to_not_found(self.db.get(Table::STATE, TAIL_KEY), || "TAIL".to_owned())
	}

	/// Header of the block at the head of the block chain (not the same thing as header_head).
	pub fn head_header(&self) -> Result<BlockHeader, Error> {
		self.get_block_header(&self.head()?.last_block_h)
	}

	/// Get full block.
	pub fn get_block(&self, h: &Hash) -> Result<Block, Error> {
		option_to_not_found(self.db.get(Table::BLOCKS, h.as_bytes()), || {
			format!("BLOCK: {}", h)
		})
	}

	/// Does this full block exist?
	pub fn block_exists(&self, h: &Hash) -> Result<bool, Error> {
		self.db.exists(Table::BLOCKS, h.as_bytes())
	}

	/// Get block_sums for the block hash.
	pub fn get_block_sums(&self, h: &Hash) -> Result<BlockSums, Error> {
		option_to_not_found(self.db.get(Table::SUMS, h.as_bytes()), || {
			format!("Block sums for block: {}", h)
		})
	}

	/// Get previous header.
	pub fn get_previous_header(&self, header: &BlockHeader) -> Result<BlockHeader, Error> {
		self.get_block_header(&header.prev_hash)
	}

	/// Get block header.
	pub fn get_block_header(&self, h: &Hash) -> Result<BlockHeader, Error> {
		option_to_not_found(self.db.get(Table::HEADERS, h.as_bytes()), || {
			format!("BLOCK HEADER: {}", h)
		})
	}

	/// Get PMMR pos for the given output commitment.
	pub fn get_output_pos(&self, commit: &Commitment) -> Result<u64, Error> {
		match self.get_output_pos_height(commit)? {
			Some(pos) => pos
				.pos
				.checked_sub(1)
				.ok_or_else(|| Error::DataOverflow(format!("get_output_pos pos.pos={}", pos.pos))),
			None => Err(Error::NotFoundErr(format!(
				"Output position for: {:?}",
				commit
			))),
		}
	}

	/// Get PMMR pos and block height for the given output commitment.
	pub fn get_output_pos_height(&self, commit: &Commitment) -> Result<Option<CommitPos>, Error> {
		self.db.get(Table::OUTPUT_POS, commit.as_ref())
	}

	/// Builds a new batch for read only access with this store.
	pub fn batch_read(&self) -> Result<Batch<'_>, Error> {
		Ok(Batch {
			db: self.db.batch_read()?,
		})
	}

	/// Builds a new batch for write access to be used with this store.
	pub fn batch_write(&self) -> Result<Batch<'_>, Error> {
		Ok(Batch {
			db: self.db.batch_write()?,
		})
	}

	/// Context id assigned to this store
	pub fn get_context_id(&self) -> u32 {
		self.db.get_context_id()
	}
}

/// An atomic batch in which all changes can be committed all at once or
/// discarded on error.
pub struct Batch<'a> {
	/// The underlying db instance.
	pub db: mwc_store::ChainBatch<'a>,
}

impl<'a> Batch<'a> {
	fn ignore_not_found(result: Result<(), Error>) -> Result<(), Error> {
		match result {
			Ok(()) => Ok(()),
			Err(e) if e.store_error_is_not_found() => Ok(()),
			Err(e) => Err(e),
		}
	}

	/// Context id assigned to this store batch.
	pub fn get_context_id(&self) -> u32 {
		self.db.get_context_id()
	}

	/// Normal body operations must not use a partially downloaded txhashset.
	pub(crate) fn check_body_ready(&self) -> Result<(), crate::Error> {
		if self.get_bool_flag(PIBD_IN_PROGRESS)? {
			return Err(crate::Error::ChainInSyncing(
				"PIBD import in progress".into(),
			));
		}
		Ok(())
	}

	/// The head.
	pub fn head(&self) -> Result<Tip, Error> {
		option_to_not_found(self.db.get(Table::STATE, HEAD_KEY), || "HEAD".to_owned())
	}

	/// The tail.
	pub fn tail(&self) -> Result<Tip, Error> {
		option_to_not_found(self.db.get(Table::STATE, TAIL_KEY), || "TAIL".to_owned())
	}

	/// The current header head (may differ from chain head).
	pub fn header_head(&self) -> Result<Tip, Error> {
		option_to_not_found(self.db.get(Table::META, HEADER_HEAD_KEY), || {
			"HEADER_HEAD".to_owned()
		})
	}

	/// Header of the block at the head of the block chain (not the same thing as header_head).
	pub fn head_header(&self) -> Result<BlockHeader, Error> {
		self.get_block_header(&self.head()?.last_block_h)
	}

	/// Save body head to db.
	pub fn save_body_head(&self, t: &Tip) -> Result<(), Error> {
		self.db.set(Table::STATE, HEAD_KEY, t)
	}

	/// Save body "tail" to db.
	pub fn save_body_tail(&self, t: &Tip) -> Result<(), Error> {
		self.db.set(Table::STATE, TAIL_KEY, t)
	}

	/// Delete body "tail" from db.
	pub fn delete_body_tail(&self) -> Result<(), Error> {
		self.db.remove(Table::STATE, TAIL_KEY).map(|_| ())
	}

	/// Save header head to db.
	pub fn save_header_head(&self, t: &Tip) -> Result<(), Error> {
		self.db.set(Table::META, HEADER_HEAD_KEY, t)
	}

	/// get block
	pub fn get_block(&self, h: &Hash) -> Result<Block, Error> {
		option_to_not_found(self.db.get(Table::BLOCKS, h.as_bytes()), || {
			format!("Block with hash: {}", h)
		})
	}

	/// Does the block exist?
	pub fn block_exists(&self, h: &Hash) -> Result<bool, Error> {
		self.db.exists(Table::BLOCKS, h.as_bytes())
	}

	/// Whether any persisted block-header records exist.
	pub(crate) fn has_any_block_headers(&self) -> Result<bool, Error> {
		self.db.has_entries(Table::HEADERS)
	}

	/// Whether any persisted full-block records exist.
	pub(crate) fn has_any_full_blocks(&self) -> Result<bool, Error> {
		self.db.has_entries(Table::BLOCKS)
	}

	/// Check for existing indexes or block metadata before creating genesis.
	pub(crate) fn has_any_auxiliary_chain_state(&self) -> Result<bool, Error> {
		for table in [
			Table::OUTPUT_POS,
			Table::KERNEL_POS,
			Table::NRD,
			Table::SUMS,
			Table::SPENT,
			Table::SPENT_COMMITMENTS,
		] {
			if self.db.has_entries(table)? {
				return Ok(true);
			}
		}

		// Even an incomplete index indicates prior chain use.
		for flag in [
			KERNEL_POS_INDEX_COMPLETE,
			OUTPUT_POS_INDEX_COMPLETE,
			SPENT_COMMITMENT_RECORD_INDEX_COMPLETE,
		] {
			if self
				.db
				.exists(Table::STATE, &to_key(BOOL_FLAG_PREFIX, flag))?
			{
				return Ok(true);
			}
		}

		Ok(false)
	}

	/// Save the block to the db.
	/// Note: the block header is not saved to the db here, assumes this has already been done.
	/// This is a low-level persistence primitive: it does not validate PoW or the
	/// body, so production callers must perform consensus validation first. It
	/// enforces exact identity with the separately stored complete header and
	/// preserves any canonical full body already stored under the block hash.
	pub fn save_block(&self, b: &Block) -> Result<(), Error> {
		let block_hash = b.hash(self.get_context_id())?;
		let stored_header = self.get_block_header(&block_hash)?;
		if stored_header != b.header {
			return Err(Error::OtherErr(format!(
				"refusing to save full block {} with a header that differs from the separately stored header",
				block_hash
			)));
		}

		match self.get_block(&block_hash) {
			Ok(existing) if blocks_equal_as_v3(self.get_context_id(), &existing, b)? => {
				// Preserve the validated body that first claimed this header. This is
				// also the idempotent path for equivalent v2/v3 input encodings.
				return Ok(());
			}
			Ok(_) => {
				return Err(Error::OtherErr(format!(
					"refusing to overwrite full block {} with a different body for the same header",
					block_hash
				)));
			}
			Err(e) if e.store_error_is_not_found() => {}
			Err(e) => return Err(e),
		}

		debug!("save_block: {} at {}", block_hash, b.header.height);
		self.db.set(Table::BLOCKS, block_hash.as_bytes(), b)
	}

	/// Maintain the exact outputs spent by each full block so `output_pos` can be
	/// restored during rewind. Each PMMR position remains paired with the
	/// commitment authenticated at that position during block validation; callers
	/// must not reconstruct this association from block input order.
	pub fn save_spent_index(&self, h: &Hash, spent: &[SpentOutput]) -> Result<(), Error> {
		self.db.set(Table::SPENT, h.as_bytes(), &spent.to_vec())
	}

	/// Record that `spent` was consumed by a retained full block.
	///
	/// This feeds the replay-protection index in `Table::SPENT_COMMITMENTS`.
	/// The index contains commitments spent by retained block bodies only. Normal
	/// nodes delete older full blocks during compaction, and delete these entries
	/// at the same time, so callers must not treat this as all historical spends.
	pub fn save_spent_commitments(
		&self,
		spent: &Commitment,
		record: SpentCommitmentRecord,
	) -> Result<(), Error> {
		let records = self.db.get(Table::SPENT_COMMITMENTS, spent.as_ref())?;
		let mut spent_list = records.unwrap_or_default();

		if !Self::append_spent_commitment(&mut spent_list, record)? {
			return Ok(());
		}
		self.db
			.set(Table::SPENT_COMMITMENTS, spent.as_ref(), &spent_list)
	}

	fn append_spent_commitment(
		spent_list: &mut Vec<SpentCommitmentRecord>,
		record: SpentCommitmentRecord,
	) -> Result<bool, Error> {
		if let Some(existing) = spent_list
			.iter()
			.find(|existing| existing.spending_block.hash == record.spending_block.hash)
		{
			if existing == &record {
				return Ok(false);
			}
			return Err(Error::OtherErr(format!(
				"conflicting spent commitment records for spending block {}: existing {:?}, new {:?}",
				record.spending_block.hash, existing, record
			)));
		}
		let spent_count = u64::try_from(spent_list.len()).map_err(|_| {
			Error::DataOverflow(format!(
				"spent commitment list length does not fit u64: {}",
				spent_list.len()
			))
		})?;
		if spent_count >= ser::READ_VEC_SIZE_LIMIT {
			return Err(ser::Error::TooLargeWriteErr(format!(
				"spent commitment list length exceeds {} entries",
				ser::READ_VEC_SIZE_LIMIT
			))
			.into());
		}
		spent_list.push(record);
		Ok(true)
	}

	/// Return retained-block spends recorded for `spent`.
	///
	/// `None` means no retained indexed block is known to have spent this
	/// commitment. It is only safe to interpret this as a replay-check miss after
	/// `is_spent_commitment_record_index_complete()` has returned true.
	pub fn get_spent_commitments(
		&self,
		spent: &Commitment,
	) -> Result<Option<Vec<SpentCommitmentRecord>>, Error> {
		self.db.get(Table::SPENT_COMMITMENTS, spent.as_ref())
	}

	/// DB flag representing a complete kernel excess index.
	/// Default to false if flag not present.
	pub fn is_kernel_pos_index_complete(&self) -> Result<bool, Error> {
		self.get_bool_flag(KERNEL_POS_INDEX_COMPLETE)
	}

	/// Set DB flag representing a complete kernel excess index.
	pub fn set_kernel_pos_index_complete(&self, complete: bool) -> Result<(), Error> {
		self.set_bool_flag(KERNEL_POS_INDEX_COMPLETE, complete)
	}

	/// DB flag representing a complete output_pos index.
	/// Default to false if flag not present.
	pub fn is_output_pos_index_complete(&self) -> Result<bool, Error> {
		self.get_bool_flag(OUTPUT_POS_INDEX_COMPLETE)
	}

	/// Set DB flag representing a complete output_pos index.
	pub fn set_output_pos_index_complete(&self, complete: bool) -> Result<(), Error> {
		self.set_bool_flag(OUTPUT_POS_INDEX_COMPLETE, complete)
	}

	/// The index contains validated spent positions for all retained bodies.
	pub fn is_spent_commitment_record_index_complete(&self) -> Result<bool, Error> {
		self.get_bool_flag(SPENT_COMMITMENT_RECORD_INDEX_COMPLETE)
	}

	/// Set the exact spent-occurrence index completeness flag.
	pub fn set_spent_commitment_record_index_complete(&self, complete: bool) -> Result<(), Error> {
		self.set_bool_flag(SPENT_COMMITMENT_RECORD_INDEX_COMPLETE, complete)
	}

	// Body flags are cleared with the PMMRs. Migration flags survive a body reset.
	fn flag_table(flag: &str) -> Table {
		match flag {
			PIBD_IN_PROGRESS
			| KERNEL_POS_INDEX_COMPLETE
			| OUTPUT_POS_INDEX_COMPLETE
			| SPENT_COMMITMENT_RECORD_INDEX_COMPLETE => Table::STATE,
			_ => Table::META,
		}
	}

	/// Read a named DB boolean flag.
	/// Default to false if flag not present.
	pub fn get_bool_flag(&self, flag: &str) -> Result<bool, Error> {
		let value: Option<BoolFlag> = self
			.db
			.get(Self::flag_table(flag), &to_key(BOOL_FLAG_PREFIX, flag))?;
		match value {
			None => Ok(false),
			Some(x) => Ok(x.into()),
		}
	}

	/// Set a named DB boolean flag.
	pub fn set_bool_flag(&self, flag: &str, value: bool) -> Result<(), Error> {
		self.db.set(
			Self::flag_table(flag),
			&to_key(BOOL_FLAG_PREFIX, flag),
			&BoolFlag(value),
		)?;
		Ok(())
	}

	/// Delete a named DB boolean flag.
	pub fn delete_bool_flag(&self, flag: &str) -> Result<(), Error> {
		if self
			.db
			.remove(Self::flag_table(flag), &to_key(BOOL_FLAG_PREFIX, flag))?
		{
			Ok(())
		} else {
			Err(Error::NotFoundErr(flag.into()))
		}
	}

	/// Read a database record by metadata key.
	pub fn get_metadata<T: DBReadable>(&self, key: &str) -> Result<Option<T>, Error> {
		self.db.get(Table::META, &to_key(METADATA_PREFIX, key))
	}
	/// Save metadata atomically with the changes it describes.
	pub fn set_metadata<T: DBWriteable>(&self, key: &str, value: &T) -> Result<(), Error> {
		self.db
			.set(Table::META, &to_key(METADATA_PREFIX, key), value)
	}

	/// Remove discarded headers, including stored forks.
	pub(crate) fn clear_header_data_except_genesis(&self, genesis: &Hash) -> Result<(), Error> {
		let header = self.get_block_header(genesis)?;
		self.db.clear(Table::HEADERS)?;
		self.save_block_header(&header)
	}

	/// Delete a full block. Does not delete any record associated with a block
	/// header. Verify the full-block key and complete header before trusting its
	/// inputs to remove secondary spent-commitment entries.
	pub fn delete_block(&self, bh: &Hash) -> Result<(), Error> {
		let block = self.get_block(bh)?;
		self.delete_block_with_body(bh, block)
	}

	/// Delete a full block if its canonical record still exists.
	///
	/// Returns `false` only when the initial full-block lookup is missing. Once
	/// the block has been loaded, all subsequent errors (including a missing
	/// separately stored header) are propagated as persisted-state failures.
	pub fn delete_block_if_exists(&self, bh: &Hash) -> Result<bool, Error> {
		let block = match self.get_block(bh) {
			Ok(block) => block,
			Err(e) if e.store_error_is_not_found() => return Ok(false),
			Err(e) => return Err(e),
		};
		self.delete_block_with_body(bh, block)?;
		Ok(true)
	}

	fn delete_block_with_body(&self, bh: &Hash, block: Block) -> Result<(), Error> {
		let block_hash = block.hash(self.get_context_id())?;
		if block_hash != *bh {
			return Err(Error::OtherErr(format!(
				"refusing to delete full block loaded from key {} with computed hash {}",
				bh, block_hash
			)));
		}
		let stored_header = self.get_block_header(bh)?;
		if block.header != stored_header {
			return Err(Error::OtherErr(format!(
				"refusing to delete full block {} with a header that differs from the separately stored header",
				bh
			)));
		}
		let inputs = block.inputs();
		match inputs {
			// Missing records are acceptable during idempotent cleanup.
			Inputs::CommitOnly(inputs) => {
				for input in inputs {
					Self::ignore_not_found(self.delete_spent_commitments(&input.commitment(), bh))?;
				}
			}
			Inputs::FeaturesAndCommit(inputs) => {
				for input in inputs {
					Self::ignore_not_found(self.delete_spent_commitments(&input.commitment(), bh))?;
				}
			}
		}

		self.db.delete(Table::BLOCKS, bh.as_bytes())?;

		self.db.remove(Table::SUMS, bh.as_bytes())?;
		self.db.remove(Table::SPENT, bh.as_bytes())?;

		Ok(())
	}

	/// Delete a block header.
	pub fn delete_block_header(&self, h: &Hash) -> Result<(), Error> {
		self.db.delete(Table::HEADERS, h.as_bytes())
	}

	/// Save a header unless an identical header is already stored.
	pub fn save_block_header(&self, header: &BlockHeader) -> Result<(), Error> {
		let hash = header.hash(self.get_context_id())?;
		// Defense in depth for local persistence. This is not a cryptographic
		// collision check: normal PoW validation is what binds the complete header
		// to this proof-derived key.
		match self.get_block_header(&hash) {
			Ok(stored) if stored != *header => Err(Error::OtherErr(format!(
				"refusing to overwrite header key {} with a different complete header",
				hash
			))),
			Ok(_) => Ok(()),
			Err(e) if e.store_error_is_not_found() => {
				self.db.set(Table::HEADERS, hash.as_bytes(), header)
			}
			Err(e) => Err(e),
		}
	}

	/// Save output_pos and block height to index.
	pub fn save_output_pos_height(&self, commit: &Commitment, pos: CommitPos) -> Result<(), Error> {
		self.db.set(Table::OUTPUT_POS, commit.as_ref(), &pos)
	}

	/// Save kernel_pos and block height to index.
	pub fn save_kernel_pos(&self, excess: &Commitment, pos: KernelPos) -> Result<(), Error> {
		self.db
			.set(Table::KERNEL_POS, &commit_pos_key(excess, pos.pos), &pos)
	}

	/// Delete a kernel_pos index entry.
	pub fn delete_kernel_pos(&self, excess: &Commitment, pos: u64) -> Result<(), Error> {
		self.db
			.delete(Table::KERNEL_POS, &commit_pos_key(excess, pos))
	}

	/// Read positions for one excess in ascending PMMR order. The cursor
	/// starts at this commitment and stops when it reaches the next one.
	pub fn kernel_pos_iter(
		&self,
		excess: &Commitment,
	) -> Result<impl Iterator<Item = Result<KernelPos, Error>> + '_, Error> {
		let context_id = self.get_context_id();
		let excess = *excess;
		Ok(self
			.db
			.rows(Table::KERNEL_POS, excess.as_ref())?
			.take_while(move |row| {
				row.as_ref()
					.map_or(true, |(key, _)| key.starts_with(excess.as_ref()))
			})
			.map(move |row| {
				let (_, bytes) = row?;
				Ok(ser::deserialize_db(context_id, &bytes)?)
			}))
	}

	/// Clear the full kernel_pos index.
	pub fn clear_kernel_pos_index(&self) -> Result<(), Error> {
		self.db.clear(Table::KERNEL_POS)
	}

	/// Clear up to `limit` full kernel_pos index entries.
	pub fn clear_kernel_pos_index_chunk(&self, limit: usize) -> Result<usize, Error> {
		self.db.clear_chunk(Table::KERNEL_POS, limit)
	}

	/// Seek to the last NRD occurrence for this excess. If there is no match,
	/// the cursor can land on the preceding excess, so check the prefix.
	pub fn get_latest_nrd_kernel(&self, excess: &Commitment) -> Result<Option<CommitPos>, Error> {
		let upper = commit_pos_key(excess, u64::MAX);
		let Some((key, value)) = self.db.row_at_or_before(Table::NRD, &upper)? else {
			return Ok(None);
		};
		let Some(position) = key.strip_prefix(excess.as_ref()) else {
			return Ok(None);
		};
		let position = position
			.try_into()
			.map_err(|_| ser::Error::CorruptedData("Invalid NRD kernel position key".into()))?;
		let pos = u64::from_be_bytes(position);
		let height = ser::deserialize_db(self.get_context_id(), &value)?;
		Ok(Some(CommitPos { pos, height }))
	}

	/// Append an NRD occurrence in increasing PMMR order for this excess.
	pub fn save_nrd_kernel(&self, excess: &Commitment, pos: CommitPos) -> Result<(), Error> {
		if self
			.get_latest_nrd_kernel(excess)?
			.is_some_and(|prev| pos.pos <= prev.pos)
		{
			return Err(Error::OtherErr("pos must be increasing".into()));
		}
		self.db
			.set(Table::NRD, &commit_pos_key(excess, pos.pos), &pos.height)
	}

	/// Keep occurrences through the previous header's kernel PMMR size.
	pub fn rewind_nrd_kernel(&self, excess: &Commitment, rewind_pos: u64) -> Result<(), Error> {
		while let Some(latest) = self.get_latest_nrd_kernel(excess)? {
			if latest.pos <= rewind_pos {
				break;
			}
			self.db
				.delete(Table::NRD, &commit_pos_key(excess, latest.pos))?;
		}
		Ok(())
	}

	/// Clear recent NRD history before rebuilding it from the kernel PMMR.
	pub fn clear_nrd_kernel_index(&self) -> Result<(), Error> {
		self.db.clear(Table::NRD)
	}

	/// Clear up to `limit` retained spent commitment replay index entries.
	pub fn clear_spent_commitment_index_chunk(&self, limit: usize) -> Result<usize, Error> {
		self.db.clear_chunk(Table::SPENT_COMMITMENTS, limit)
	}

	/// Delete the output_pos index entry for a spent output.
	pub fn delete_output_pos_height(&self, commit: &Commitment) -> Result<(), Error> {
		self.db.delete(Table::OUTPUT_POS, commit.as_ref())
	}

	/// Delete the retained-block spend record for `spent` in block `hash`.
	///
	/// Called when a retained full block is deleted during compaction or cleanup.
	/// This keeps the replay index scoped to locally retained full block bodies.
	pub fn delete_spent_commitments(&self, spent: &Commitment, hash: &Hash) -> Result<(), Error> {
		let records = self.get_spent_commitments(spent)?.unwrap_or_default();
		let filtered_list: Vec<SpentCommitmentRecord> = records
			.into_iter()
			.filter(|record| record.spending_block.hash != *hash)
			.collect();

		if !filtered_list.is_empty() {
			self.db
				.set(Table::SPENT_COMMITMENTS, spent.as_ref(), &filtered_list)?;
		} else {
			self.db.delete(Table::SPENT_COMMITMENTS, spent.as_ref())?;
		}

		Ok(())
	}

	/// Iterate over raw commitment keys and their output positions.
	pub fn output_pos_iter(
		&self,
	) -> Result<impl Iterator<Item = Result<(Vec<u8>, CommitPos), Error>> + '_, Error> {
		let context_id = self.get_context_id();
		Ok(self.db.rows(Table::OUTPUT_POS, &[])?.map(move |row| {
			let (key, bytes) = row?;
			Ok((key, ser::deserialize_db(context_id, &bytes)?))
		}))
	}

	/// Get output_pos from index.
	pub fn get_output_pos(&self, commit: &Commitment) -> Result<u64, Error> {
		match self.get_output_pos_height(commit)? {
			Some(pos) => pos
				.pos
				.checked_sub(1)
				.ok_or_else(|| Error::DataOverflow(format!("get_output_pos pos.pos={}", pos.pos))),
			None => Err(Error::NotFoundErr(format!(
				"Output position for: {:?}",
				commit
			))),
		}
	}

	/// Get output_pos and block height from index.
	pub fn get_output_pos_height(&self, commit: &Commitment) -> Result<Option<CommitPos>, Error> {
		self.db.get(Table::OUTPUT_POS, commit.as_ref())
	}

	/// Get the previous header.
	pub fn get_previous_header(&self, header: &BlockHeader) -> Result<BlockHeader, Error> {
		self.get_block_header(&header.prev_hash)
	}

	/// Get block header.
	pub fn get_block_header(&self, h: &Hash) -> Result<BlockHeader, Error> {
		option_to_not_found(self.db.get(Table::HEADERS, h.as_bytes()), || {
			format!("BLOCK HEADER: {}", h)
		})
	}

	/// Save block_sums for the block.
	pub fn save_block_sums(&self, h: &Hash, sums: BlockSums) -> Result<(), Error> {
		self.db.set(Table::SUMS, h.as_bytes(), &sums)
	}

	/// Get block_sums for the block.
	pub fn get_block_sums(&self, h: &Hash) -> Result<BlockSums, Error> {
		option_to_not_found(self.db.get(Table::SUMS, h.as_bytes()), || {
			format!("Block sums for block: {}", h)
		})
	}

	/// Get the block input bitmap based on our spent index.
	pub fn get_block_input_bitmap(&self, bh: &Hash) -> Result<Bitmap, Error> {
		let spent = self.get_spent_index(bh)?;
		let mut bitmap = Bitmap::new();
		for spent_output in spent {
			let pos = spent_output.position.pos.try_into().map_err(|e| {
				Error::OtherErr(format!(
					"Invalid commit pos, spent index value {:?}, {}",
					spent_output, e
				))
			})?;
			bitmap.add(pos);
		}
		Ok(bitmap)
	}
	/// Get the exact commitment-to-occurrence index for the specified block.
	/// If we rewind the block, the positions are used to unspend its inputs.
	pub fn get_spent_index(&self, bh: &Hash) -> Result<Vec<SpentOutput>, Error> {
		option_to_not_found(self.db.get(Table::SPENT, bh.as_bytes()), || {
			format!("spent index: {}", bh)
		})
	}

	/// Commits this batch. If it's a child batch, it will be merged with the
	/// parent, otherwise the batch is written to db.
	pub fn commit(self) -> Result<(), Error> {
		self.db.commit()
	}

	/// Creates a child of this batch. It will be merged with its parent on
	/// commit, abandoned otherwise.
	pub fn child(&mut self) -> Result<Batch<'_>, Error> {
		Ok(Batch {
			db: self.db.child()?,
		})
	}

	/// Iterator over all full blocks in the db.
	pub fn blocks_iter(&self) -> Result<impl Iterator<Item = Result<Block, Error>> + '_, Error> {
		let context_id = self.get_context_id();
		Ok(self.db.rows(Table::BLOCKS, &[])?.map(move |row| {
			let (raw_key, bytes) = row?;
			let block: Block = ser::deserialize_db(context_id, &bytes)?;
			let block_hash = block.hash(context_id)?;
			if raw_key != block_hash.as_bytes() {
				return Err(Error::OtherErr(format!(
					"full block {} is stored under noncanonical key {:?}",
					block_hash, raw_key
				)));
			}
			Ok(block)
		}))
	}
}

/// An iterator on blocks, from latest to earliest, specialized to return
/// information pertaining to block difficulty calculation (timestamp and
/// previous difficulties). Mostly used by the consensus next difficulty
/// calculation.
pub struct DifficultyIter<'a> {
	start: Hash,
	store: Option<Arc<ChainStateStore>>,
	batch: Option<&'a Batch<'a>>,

	// maintain state for both the "next" header in this iteration
	// and its previous header in the chain ("next next" in the iteration)
	// so we effectively read-ahead as we iterate through the chain back
	// toward the genesis block (while maintaining current state)
	header: Option<BlockHeader>,
	prev_header: Option<BlockHeader>,
	prev_header_hash: Option<Hash>,
}

impl<'a> DifficultyIter<'a> {
	/// Build a new iterator using the provided chain store and starting from
	/// the provided block hash.
	pub fn new<'b>(start: Hash, store: Arc<ChainStateStore>) -> DifficultyIter<'b> {
		DifficultyIter {
			start,
			store: Some(store),
			batch: None,
			header: None,
			prev_header: None,
			prev_header_hash: None,
		}
	}

	/// Build a new iterator using the provided chain store batch and starting from
	/// the provided block hash.
	pub fn from_batch(start: Hash, batch: &'a Batch<'a>) -> DifficultyIter<'a> {
		DifficultyIter {
			start,
			store: None,
			batch: Some(batch),
			header: None,
			prev_header: None,
			prev_header_hash: None,
		}
	}
}

impl<'a> Iterator for DifficultyIter<'a> {
	type Item = Result<HeaderDifficultyInfo, consensus::Error>;

	fn next(&mut self) -> Option<Self::Item> {
		// Get both header and previous_header if this is the initial iteration.
		// Otherwise move prev_header to header and get the next prev_header.
		let mut read_error: Option<mwc_store::Error> = None;

		let (cur_header, cur_header_hash) = if self.header.is_none() {
			if let Some(ref batch) = self.batch {
				(
					batch
						.get_block_header(&self.start)
						.map_err(|e| read_error = Some(e))
						.ok(),
					Some(self.start),
				)
			} else if let Some(ref store) = self.store {
				(
					store
						.get_block_header(&self.start)
						.map_err(|e| read_error = Some(e))
						.ok(),
					Some(self.start),
				)
			} else {
				(None, None)
			}
		} else {
			(self.prev_header.clone(), self.prev_header_hash)
		};

		self.header = cur_header;
		if self.header.is_none() {
			if let Some(err) = read_error {
				return Some(Err(mwc_core::consensus::Error::HeaderIO(err.to_string())));
			}
		}

		// If we have a header we can do this iteration.
		// Otherwise we are done.
		if let Some(header) = self.header.clone() {
			if header.height == 0 {
				// Genesis has no previous header; avoid masking any storage error as an
				// expected missing previous header.
				self.prev_header = None;
			} else if let Some(ref batch) = self.batch {
				self.prev_header = batch
					.get_previous_header(&header)
					.map_err(|e| read_error = Some(e))
					.ok();
			} else if let Some(ref store) = self.store {
				self.prev_header = store
					.get_previous_header(&header)
					.map_err(|e| read_error = Some(e))
					.ok();
			} else {
				self.prev_header = None;
			}

			self.prev_header_hash = Some(header.prev_hash);

			let prev_difficulty = match &self.prev_header {
				Some(h) => h.total_difficulty().clone(),
				None => {
					if header.height == 0 {
						Difficulty::zero()
					} else {
						// Note, Not enough history data can be triggered by data storage failure or data corruption.
						match read_error {
							Some(err) => {
								return Some(Err(mwc_core::consensus::Error::HeaderIO(
									err.to_string(),
								)));
							}
							None => return Some(Err(mwc_core::consensus::Error::HistoryTooShort)),
						}
					}
				}
			};

			let difficulty = match header.total_difficulty() - prev_difficulty {
				Ok(diff) => diff,
				Err(e) => {
					return Some(Err(consensus::Error::DataOverflow(format!(
						"DifficultyIter::next, {}",
						e.to_string()
					))));
				}
			};

			let scaling = header.pow.secondary_scaling;
			let timestamp = match u64::try_from(header.timestamp.timestamp()) {
				Ok(timestamp) => timestamp,
				Err(_) => {
					return Some(Err(consensus::Error::DataOverflow(format!(
						"DifficultyIter::next, timestamp={}",
						header.timestamp.timestamp()
					))));
				}
			};

			Some(Ok(HeaderDifficultyInfo::new(
				header.height,
				cur_header_hash,
				timestamp,
				difficulty,
				scaling,
				header.pow.is_secondary(),
			)))
		} else {
			match read_error {
				Some(err) => Some(Err(mwc_core::consensus::Error::HeaderIO(err.to_string()))),
				None => None,
			}
		}
	}
}

#[derive(Debug)]
struct BoolFlag(bool);

impl From<BoolFlag> for bool {
	fn from(b: BoolFlag) -> Self {
		b.0
	}
}

impl DBReadable for BoolFlag {
	fn read_db<R: ser::DBReader>(reader: &mut R) -> Result<Self, ser::Error> {
		let x = reader.read_u8()?;
		match x {
			0 => Ok(BoolFlag(false)),
			1 => Ok(BoolFlag(true)),
			_ => Err(ser::Error::CorruptedData(format!(
				"Invalid boolean flag value {}",
				x
			))),
		}
	}
}

impl DBWriteable for BoolFlag {
	fn write_db<W: ser::DBWriter>(&self, writer: &mut W) -> Result<(), ser::Error> {
		writer.write_u8(self.0.into())?;
		Ok(())
	}
}

#[cfg(test)]
mod tests {
	use super::*;
	use mwc_core::core::{CommitWrapper, Input, OutputFeatures};
	use mwc_core::global;
	use mwc_core::ser::ProtocolVersion;
	use mwc_crates::secp::{ContextFlag, Secp256k1};
	use std::fs;

	fn test_header(height: u64, previous: Hash) -> BlockHeader {
		let mut header = BlockHeader::default(0);
		header.height = height;
		header.prev_hash = previous;
		header.timestamp =
			mwc_crates::chrono::DateTime::from_timestamp(100 + height as i64, 0).unwrap();
		*header.pow.proof.nonces.last_mut().unwrap() = height;
		header
	}

	// The same header has the same storage layout on its own and inside
	// a block. Database versions must stay out of the wire representation.
	#[test]
	fn block_record_version_is_checked_by_lookups_and_iteration() {
		global::set_local_chain_type(global::ChainTypes::AutomatedTesting);
		let dir = mwc_crates::tempfile::tempdir().unwrap();
		let store = ChainStateStore::new(0, dir.path().to_str().unwrap()).unwrap();
		let batch = store.batch_write().unwrap();
		let mut block = Block::default(0);
		block.header = test_header(1, Hash::default());
		let hash = block.hash(0).unwrap();
		batch.save_block_header(&block.header).unwrap();
		batch.save_block(&block).unwrap();
		let mut bytes = batch
			.db
			.get_bytes(Table::BLOCKS, hash.as_bytes())
			.unwrap()
			.unwrap();
		let header = batch
			.db
			.get_bytes(Table::HEADERS, hash.as_bytes())
			.unwrap()
			.unwrap();
		let body = ser::serialize_db(0, &block.body).unwrap();
		assert_eq!(bytes[0], 1);
		assert_eq!(header[0], 1);
		assert_eq!(body[0], 1);
		assert_eq!(&bytes[1..], [header.as_slice(), body.as_slice()].concat());
		assert_eq!(
			ser::serialize_network_vec(0, &block, ProtocolVersion(3), true).unwrap(),
			[&header[1..], &body[1..]].concat()
		);
		assert_eq!(batch.get_block(&hash).unwrap().header, block.header);

		// Corrupt each version in turn. Both lookups and scans must reach
		// the corresponding reader and reject the unsupported layout.
		for offset in [0, 1, 1 + header.len()] {
			bytes[offset] = 2;
			batch
				.db
				.put_bytes(Table::BLOCKS, hash.as_bytes(), &bytes)
				.unwrap();
			for result in [
				batch.get_block(&hash),
				batch.blocks_iter().unwrap().next().unwrap(),
			] {
				assert!(matches!(result,
					Err(Error::SerErr(ser::Error::UnexpectedData { expected, received }))
						if expected == [1] && received == [2]
				));
			}
			bytes[offset] = 1;
		}
	}

	// The list stores its count once. Each position checks its own version.
	// An empty list stores only a zero count.
	#[test]
	fn list_elements_validate_their_own_versions() {
		let positions = vec![
			CommitPos { pos: 11, height: 5 },
			CommitPos { pos: 15, height: 6 },
		];
		let mut bytes = ser::serialize_db(0, &positions).unwrap();
		let first = ser::serialize_db(0, &positions[0]).unwrap();
		assert_eq!(first.len(), 1 + 2 * 8);
		assert_eq!(&bytes[..8], &2u64.to_be_bytes());
		let second = 8 + first.len();
		assert_eq!(&bytes[8..second], first.as_slice());
		assert_eq!(bytes[second], 1);
		assert_eq!(
			ser::deserialize_db::<Vec<CommitPos>>(0, &bytes).unwrap(),
			positions
		);
		// A whole missing position must be detected just like a partial one.
		assert!(ser::deserialize_db::<Vec<CommitPos>>(0, &bytes[..second]).is_err());
		bytes[second] = 2;
		assert!(matches!(
			ser::deserialize_db::<Vec<CommitPos>>(0, &bytes),
			Err(ser::Error::UnexpectedData { .. })
		));
		let empty = ser::serialize_db(0, &Vec::<SpentOutput>::new()).unwrap();
		assert_eq!(empty, 0u64.to_be_bytes());
		assert!(ser::deserialize_db::<Vec<SpentOutput>>(0, &empty)
			.unwrap()
			.is_empty());
		assert!(ser::deserialize_db::<Vec<SpentOutput>>(0, &[]).is_err());
		assert_eq!(ser::serialize_db(0, &BoolFlag(true)).unwrap(), [1]);
		assert_eq!(ser::serialize_db(0, &42u64).unwrap(), 42u64.to_be_bytes());
	}

	#[test]
	fn header_insertion_is_idempotent_and_preserves_wire_and_json() {
		global::set_local_chain_type(global::ChainTypes::AutomatedTesting);
		let dir = mwc_crates::tempfile::TempDir::new().unwrap();
		let parent = test_header(0, mwc_core::core::hash::ZERO_HASH);
		let header = test_header(1, parent.hash(0).unwrap());
		let child = test_header(2, header.hash(0).unwrap());
		let hash = header.hash(0).unwrap();
		let child_hash = child.hash(0).unwrap();
		let store = ChainStateStore::new(0, dir.path().to_str().unwrap()).unwrap();
		{
			let batch = store.batch_write().unwrap();
			batch.save_block_header(&parent).unwrap();
			batch.save_block_header(&header).unwrap();
			batch.save_block_header(&header).unwrap();
			batch.save_block_header(&child).unwrap();
			batch.commit().unwrap();
		}
		drop(store);
		let store = ChainStateStore::new(0, dir.path().to_str().unwrap()).unwrap();
		{
			let batch = store.batch_write().unwrap();
			batch.save_block_header(&header).unwrap();
			batch.commit().unwrap();
		}
		let stored = store.get_block_header(&hash).unwrap();
		assert_eq!(stored, header);
		for version in [
			ProtocolVersion(1),
			ProtocolVersion(2),
			ProtocolVersion(3),
			ProtocolVersion::local(),
		] {
			assert_eq!(
				ser::serialize_network_vec(0, &stored, version, true).unwrap(),
				ser::serialize_network_vec(0, &header, version, true).unwrap()
			);
		}
		let json = mwc_crates::serde_json::to_value(&stored).unwrap();
		assert_eq!(json, mwc_crates::serde_json::to_value(&header).unwrap());

		let uncommitted = test_header(3, child_hash);
		{
			let batch = store.batch_write().unwrap();
			batch.save_block_header(&uncommitted).unwrap();
		}
		assert!(store
			.get_block_header(&uncommitted.hash(0).unwrap())
			.unwrap_err()
			.store_error_is_not_found());
		let batch = store.batch_write().unwrap();
		batch.delete_block_header(&hash).unwrap();
		batch.commit().unwrap();
		assert!(store
			.get_block_header(&hash)
			.unwrap_err()
			.store_error_is_not_found());
	}

	// Save a header and a flag under the same name in a child batch. The
	// outer commit must expose both values. Deleting the flag restores its
	// default value of false.
	#[test]
	fn named_metadata_and_flags_commit_with_the_outer_batch() {
		global::set_local_chain_type(global::ChainTypes::AutomatedTesting);
		let dir = mwc_crates::tempfile::tempdir().unwrap();
		let store = ChainStateStore::new(0, dir.path().to_str().unwrap()).unwrap();
		let header = test_header(1, Hash::default());
		let mut tx = store.batch_write().unwrap();
		assert!(!tx.get_bool_flag("upgrade").unwrap());
		assert_eq!(tx.get_metadata::<BlockHeader>("upgrade").unwrap(), None);
		{
			let child = tx.child().unwrap();
			child.set_metadata("upgrade", &header).unwrap();
			child.set_bool_flag("upgrade", true).unwrap();
			child.commit().unwrap();
		}
		assert_eq!(
			tx.get_metadata::<BlockHeader>("upgrade").unwrap(),
			Some(header.clone())
		);
		assert!(!store
			.batch_read()
			.unwrap()
			.get_bool_flag("upgrade")
			.unwrap());
		tx.commit().unwrap();
		let tx = store.batch_write().unwrap();
		assert!(tx.get_bool_flag("upgrade").unwrap());
		assert_eq!(
			tx.get_metadata::<BlockHeader>("upgrade").unwrap(),
			Some(header)
		);
		tx.delete_bool_flag("upgrade").unwrap();
		tx.commit().unwrap();
		assert!(!store
			.batch_read()
			.unwrap()
			.get_bool_flag("upgrade")
			.unwrap());
	}
	fn read_bool_flag(bytes: &[u8]) -> Result<BoolFlag, ser::Error> {
		ser::deserialize_db(0, bytes)
	}

	#[test]
	fn block_writes_require_exact_separately_stored_header() {
		global::set_local_chain_type(global::ChainTypes::AutomatedTesting);
		let chain_dir = "target/block_writes_require_exact_separately_stored_header";
		let _ = fs::remove_dir_all(chain_dir);
		let store = ChainStateStore::new(0, chain_dir).unwrap();

		let mut expected_block = Block::default(0);
		expected_block.header.height = 1;
		expected_block.header.pow.proof.nonces[0] = 1;
		let expected_hash = expected_block.hash(0).unwrap();
		let mut altered_block = expected_block.clone();
		altered_block.header.height = 3;
		assert_eq!(altered_block.hash(0).unwrap(), expected_hash);
		assert_ne!(altered_block.header, expected_block.header);

		let batch = store.batch_write().unwrap();
		batch.save_block_header(&expected_block.header).unwrap();
		batch.save_block(&expected_block).unwrap();
		match batch.save_block(&altered_block).unwrap_err() {
			Error::OtherErr(msg) => assert!(msg.contains("separately stored header"), "{}", msg),
			other => panic!("expected full-block header mismatch, got {:?}", other),
		}
		match batch.save_block_header(&altered_block.header).unwrap_err() {
			Error::OtherErr(msg) => assert!(msg.contains("different complete header"), "{}", msg),
			other => panic!(
				"expected stored-header overwrite rejection, got {:?}",
				other
			),
		}
		assert_eq!(
			batch.get_block_header(&expected_hash).unwrap(),
			expected_block.header
		);

		// The delete path also consumes body data to clean secondary indexes, so
		// model raw corruption and require the same complete-header invariant.
		batch
			.db
			.set(Table::BLOCKS, expected_hash.as_bytes(), &altered_block)
			.unwrap();
		match batch.delete_block(&expected_hash).unwrap_err() {
			Error::OtherErr(msg) => assert!(msg.contains("separately stored header"), "{}", msg),
			other => panic!("expected delete header mismatch, got {:?}", other),
		}

		drop(batch);
		drop(store);
		let _ = fs::remove_dir_all(chain_dir);
	}

	#[test]
	fn block_writes_preserve_existing_canonical_body() {
		global::set_local_chain_type(global::ChainTypes::AutomatedTesting);
		let chain_dir = format!(
			"target/block_writes_preserve_existing_canonical_body_{}",
			std::process::id()
		);
		let _ = fs::remove_dir_all(&chain_dir);
		let store = ChainStateStore::new(0, &chain_dir).unwrap();
		let secp = Secp256k1::with_caps(ContextFlag::Commit).unwrap();

		let stored_commit = secp.commit_value(1).unwrap();
		let conflicting_commit = secp.commit_value(2).unwrap();
		let mut stored = Block::default(0);
		stored.header.height = 1;
		stored.header.pow.proof.nonces[0] = 1;
		stored.body.inputs = Inputs::CommitOnly(vec![CommitWrapper::from(stored_commit)]);

		// Feature-bearing legacy inputs and commitment-only v3 inputs are the
		// same canonical database body and must remain idempotent.
		let mut equivalent = stored.clone();
		equivalent.body.inputs =
			Inputs::FeaturesAndCommit(vec![Input::new(OutputFeatures::Plain, stored_commit)]);
		assert!(blocks_equal_as_v3(0, &stored, &equivalent).unwrap());

		let mut conflicting = stored.clone();
		conflicting.body.inputs = Inputs::CommitOnly(vec![CommitWrapper::from(conflicting_commit)]);
		assert_eq!(stored.hash(0).unwrap(), conflicting.hash(0).unwrap());
		assert!(!blocks_equal_as_v3(0, &stored, &conflicting).unwrap());

		let block_hash = stored.hash(0).unwrap();
		let batch = store.batch_write().unwrap();
		batch.save_block_header(&stored.header).unwrap();
		batch.save_block(&stored).unwrap();
		batch.save_block(&equivalent).unwrap();
		match batch.save_block(&conflicting).unwrap_err() {
			Error::OtherErr(msg) => assert!(msg.contains("different body"), "{}", msg),
			other => panic!("expected full-block overwrite rejection, got {:?}", other),
		}

		let persisted = batch.get_block(&block_hash).unwrap();
		assert!(blocks_equal_as_v3(0, &persisted, &stored).unwrap());
		assert!(!blocks_equal_as_v3(0, &persisted, &conflicting).unwrap());

		drop(batch);
		drop(store);
		let _ = fs::remove_dir_all(&chain_dir);
	}

	#[test]
	fn delete_block_if_exists_only_ignores_an_initially_missing_block() {
		global::set_local_chain_type(global::ChainTypes::AutomatedTesting);
		let chain_dir = format!(
			"target/delete_block_if_exists_only_ignores_missing_block_{}",
			std::process::id()
		);
		let _ = fs::remove_dir_all(&chain_dir);
		let store = ChainStateStore::new(0, &chain_dir).unwrap();

		let mut block = Block::default(0);
		block.header.height = 1;
		block.header.pow.proof.nonces[0] = 1;
		let block_hash = block.hash(0).unwrap();

		{
			let batch = store.batch_write().unwrap();
			assert!(!batch.delete_block_if_exists(&block_hash).unwrap());
			batch.save_block_header(&block.header).unwrap();
			batch.save_block(&block).unwrap();
			batch.commit().unwrap();
		}

		{
			let batch = store.batch_write().unwrap();
			batch.delete_block_header(&block_hash).unwrap();
			batch.commit().unwrap();
		}

		{
			let batch = store.batch_write().unwrap();
			assert!(batch.block_exists(&block_hash).unwrap());
			match batch.delete_block_if_exists(&block_hash).unwrap_err() {
				Error::NotFoundErr(msg) => assert!(msg.contains("BLOCK HEADER"), "{}", msg),
				other => panic!("expected missing-header error, got {:?}", other),
			}
		}

		assert!(store.block_exists(&block_hash).unwrap());
		drop(store);
		let _ = fs::remove_dir_all(&chain_dir);
	}

	#[test]
	fn delete_block_removes_only_its_spent_commitment_occurrence_record() {
		global::set_local_chain_type(global::ChainTypes::AutomatedTesting);
		let chain_dir = format!(
			"target/delete_block_removes_only_its_spent_record_{}",
			std::process::id()
		);
		let _ = fs::remove_dir_all(&chain_dir);
		let store = ChainStateStore::new(0, &chain_dir).unwrap();
		let secp = Secp256k1::with_caps(ContextFlag::Commit).unwrap();
		let commitment = secp.commit_value(11).unwrap();
		let mut block = Block::default(0);
		block.header.height = 2;
		block.header.pow.proof.nonces[0] = 1;
		block.body.inputs =
			Inputs::FeaturesAndCommit(vec![Input::new(OutputFeatures::Plain, commitment)]);
		let block_hash = block.hash(0).unwrap();
		let other_hash = Hash::from_vec(&[8; Hash::LEN]);
		let block_record = SpentCommitmentRecord {
			spending_block: crate::types::HashHeight {
				hash: block_hash,
				height: 2,
			},
			spent_output: CommitPos { pos: 1, height: 0 },
		};
		let other_record = SpentCommitmentRecord {
			spending_block: crate::types::HashHeight {
				hash: other_hash,
				height: 2,
			},
			spent_output: CommitPos { pos: 1, height: 0 },
		};

		{
			let batch = store.batch_write().unwrap();
			batch.save_block_header(&block.header).unwrap();
			batch.save_block(&block).unwrap();
			batch
				.save_spent_index(
					&block_hash,
					&[SpentOutput {
						commitment,
						position: block_record.spent_output,
					}],
				)
				.unwrap();
			batch
				.save_spent_commitments(&commitment, block_record)
				.unwrap();
			batch
				.save_spent_commitments(&commitment, other_record)
				.unwrap();
			batch.commit().unwrap();
		}

		{
			let batch = store.batch_write().unwrap();
			batch.delete_block(&block_hash).unwrap();
			batch.commit().unwrap();
		}
		let batch = store.batch_read().unwrap();
		assert_eq!(
			batch.get_spent_commitments(&commitment).unwrap(),
			Some(vec![other_record])
		);
		assert!(batch.get_spent_index(&block_hash).is_err());

		drop(batch);
		drop(store);
		let _ = fs::remove_dir_all(&chain_dir);
	}

	#[test]
	fn blocks_iter_rejects_noncanonical_full_block_keys() {
		global::set_local_chain_type(global::ChainTypes::AutomatedTesting);

		for malformed_key_kind in ["wrong_hash", "extra_suffix"] {
			let chain_dir = format!(
				"target/blocks_iter_rejects_{}_{}",
				malformed_key_kind,
				std::process::id()
			);
			let _ = fs::remove_dir_all(&chain_dir);
			let store = ChainStateStore::new(0, &chain_dir).unwrap();

			let mut block = Block::default(0);
			block.header.height = 1;
			block.header.pow.proof.nonces[0] = 1;
			let block_hash = block.hash(0).unwrap();
			let mut malformed_key = block_hash.to_vec();
			match malformed_key_kind {
				"wrong_hash" => malformed_key[0] ^= 1,
				"extra_suffix" => malformed_key.push(0),
				_ => unreachable!(),
			}

			{
				let batch = store.batch_write().unwrap();
				batch.db.set(Table::BLOCKS, &malformed_key, &block).unwrap();
				batch.commit().unwrap();
			}

			{
				let batch = store.batch_read().unwrap();
				let err = batch
					.blocks_iter()
					.unwrap()
					.next()
					.expect("malformed full-block record must be scanned")
					.unwrap_err();
				match err {
					Error::OtherErr(msg) => {
						assert!(msg.contains("noncanonical key"), "{}", msg)
					}
					other => panic!("expected noncanonical-key error, got {:?}", other),
				}
				assert!(batch.db.exists(Table::BLOCKS, &malformed_key).unwrap());
			}

			drop(store);
			let _ = fs::remove_dir_all(&chain_dir);
		}
	}

	#[test]
	fn bool_flag_rejects_noncanonical_values() {
		assert!(!bool::from(read_bool_flag(&[0]).unwrap()));
		assert!(bool::from(read_bool_flag(&[1]).unwrap()));

		for value in [2u8, 3u8, u8::MAX] {
			match read_bool_flag(&[value]) {
				Err(ser::Error::CorruptedData(msg)) => {
					assert!(msg.contains("Invalid boolean flag value"), "{}", msg);
				}
				other => panic!(
					"expected noncanonical boolean flag rejection, got {:?}",
					other
				),
			}
		}
	}

	#[test]
	fn kernel_pos_iter_filters_excess_and_orders_by_pos() {
		global::set_local_chain_type(global::ChainTypes::AutomatedTesting);
		let chain_dir = "target/kernel_pos_iter_filters_excess_and_orders_by_pos";
		let _ = fs::remove_dir_all(chain_dir);
		let store = ChainStateStore::new(0, chain_dir).unwrap();
		let excess = Commitment::from_vec(vec![1; 33]).unwrap();
		let other_excess = Commitment::from_vec(vec![2; 33]).unwrap();

		{
			let batch = store.batch_write().unwrap();
			batch
				.save_kernel_pos(&excess, KernelPos { pos: 9, height: 4 })
				.unwrap();
			batch
				.save_kernel_pos(&other_excess, KernelPos { pos: 1, height: 1 })
				.unwrap();
			batch
				.save_kernel_pos(&excess, KernelPos { pos: 3, height: 2 })
				.unwrap();
			batch.set_kernel_pos_index_complete(true).unwrap();
			batch.commit().unwrap();
		}

		{
			let batch = store.batch_read().unwrap();
			assert!(batch.is_kernel_pos_index_complete().unwrap());
			let positions = batch
				.kernel_pos_iter(&excess)
				.unwrap()
				.collect::<Result<Vec<_>, _>>()
				.unwrap();
			assert_eq!(
				positions,
				vec![
					KernelPos { pos: 3, height: 2 },
					KernelPos { pos: 9, height: 4 },
				]
			);
		}

		{
			let batch = store.batch_write().unwrap();
			batch.delete_kernel_pos(&excess, 3).unwrap();
			batch.commit().unwrap();
		}

		let batch = store.batch_read().unwrap();
		let positions = batch
			.kernel_pos_iter(&excess)
			.unwrap()
			.collect::<Result<Vec<_>, _>>()
			.unwrap();
		assert_eq!(positions, vec![KernelPos { pos: 9, height: 4 }]);
		drop(batch);
		drop(store);
		let _ = fs::remove_dir_all(chain_dir);
	}

	#[test]
	fn clear_kernel_pos_index_chunk_deletes_bounded_batches() {
		global::set_local_chain_type(global::ChainTypes::AutomatedTesting);
		let chain_dir = "target/clear_kernel_pos_index_chunk_deletes_bounded_batches";
		let _ = fs::remove_dir_all(chain_dir);
		let store = ChainStateStore::new(0, chain_dir).unwrap();
		let excess = Commitment::from_vec(vec![3; 33]).unwrap();
		let other_excess = Commitment::from_vec(vec![4; 33]).unwrap();

		{
			let batch = store.batch_write().unwrap();
			batch
				.save_kernel_pos(&excess, KernelPos { pos: 1, height: 1 })
				.unwrap();
			batch
				.save_kernel_pos(&excess, KernelPos { pos: 3, height: 2 })
				.unwrap();
			batch
				.save_kernel_pos(&other_excess, KernelPos { pos: 5, height: 3 })
				.unwrap();
			batch.commit().unwrap();
		}

		{
			let batch = store.batch_write().unwrap();
			assert_eq!(batch.clear_kernel_pos_index_chunk(2).unwrap(), 2);
			batch.commit().unwrap();
		}

		{
			let batch = store.batch_read().unwrap();
			let remaining = batch
				.kernel_pos_iter(&excess)
				.unwrap()
				.chain(batch.kernel_pos_iter(&other_excess).unwrap())
				.collect::<Result<Vec<_>, _>>()
				.unwrap();
			assert_eq!(remaining.len(), 1);
		}

		{
			let batch = store.batch_write().unwrap();
			assert_eq!(batch.clear_kernel_pos_index_chunk(2).unwrap(), 1);
			batch.commit().unwrap();
		}

		{
			let batch = store.batch_read().unwrap();
			let remaining = batch
				.kernel_pos_iter(&excess)
				.unwrap()
				.chain(batch.kernel_pos_iter(&other_excess).unwrap())
				.collect::<Result<Vec<_>, _>>()
				.unwrap();
			assert!(remaining.is_empty());
		}

		drop(store);
		let _ = fs::remove_dir_all(chain_dir);
	}

	#[test]
	fn spent_commitment_record_index_complete_flag_defaults_false_and_roundtrips() {
		global::set_local_chain_type(global::ChainTypes::AutomatedTesting);
		let chain_dir = "target/spent_commitment_record_index_complete_flag_roundtrips";
		let _ = fs::remove_dir_all(chain_dir);
		let store = ChainStateStore::new(0, chain_dir).unwrap();

		{
			let batch = store.batch_read().unwrap();
			assert!(!batch.is_spent_commitment_record_index_complete().unwrap());
		}

		{
			let batch = store.batch_write().unwrap();
			batch
				.set_spent_commitment_record_index_complete(true)
				.unwrap();
			batch.commit().unwrap();
		}

		{
			let batch = store.batch_read().unwrap();
			assert!(batch.is_spent_commitment_record_index_complete().unwrap());
		}

		{
			let batch = store.batch_write().unwrap();
			batch
				.set_spent_commitment_record_index_complete(false)
				.unwrap();
			batch.commit().unwrap();
		}

		{
			let batch = store.batch_read().unwrap();
			assert!(!batch.is_spent_commitment_record_index_complete().unwrap());
		}

		drop(store);
		let _ = fs::remove_dir_all(chain_dir);
	}

	#[test]
	fn clear_spent_commitment_index_chunk_deletes_bounded_batches() {
		global::set_local_chain_type(global::ChainTypes::AutomatedTesting);
		let chain_dir = "target/clear_spent_commitment_index_chunk_deletes_bounded_batches";
		let _ = fs::remove_dir_all(chain_dir);
		let store = ChainStateStore::new(0, chain_dir).unwrap();
		let first_commit = Commitment::from_vec(vec![5; 33]).unwrap();
		let second_commit = Commitment::from_vec(vec![6; 33]).unwrap();

		{
			let batch = store.batch_write().unwrap();
			batch
				.save_spent_commitments(&first_commit, test_spent_record(1))
				.unwrap();
			batch
				.save_spent_commitments(&second_commit, test_spent_record(2))
				.unwrap();
			batch.commit().unwrap();
		}

		{
			let batch = store.batch_write().unwrap();
			assert_eq!(batch.clear_spent_commitment_index_chunk(1).unwrap(), 1);
			batch.commit().unwrap();
		}

		{
			let batch = store.batch_write().unwrap();
			assert_eq!(batch.clear_spent_commitment_index_chunk(10).unwrap(), 1);
			batch.commit().unwrap();
		}

		{
			let batch = store.batch_read().unwrap();
			assert!(batch
				.get_spent_commitments(&first_commit)
				.unwrap()
				.is_none());
			assert!(batch
				.get_spent_commitments(&second_commit)
				.unwrap()
				.is_none());
		}

		drop(store);
		let _ = fs::remove_dir_all(chain_dir);
	}

	#[test]
	fn block_input_bitmap_propagates_corrupt_spent_index() {
		global::set_local_chain_type(global::ChainTypes::AutomatedTesting);
		let chain_dir = "target/block_input_bitmap_propagates_corrupt_spent_index";
		let _ = fs::remove_dir_all(chain_dir);
		let store = ChainStateStore::new(0, chain_dir).unwrap();
		let block_hash = Hash::from_vec(&[43; Hash::LEN]);

		{
			// Leave only the version and one byte of the first commitment.
			// The reader must reject this truncated spent output.
			let batch = store.batch_write().unwrap();
			batch
				.db
				.put_bytes(Table::SPENT, block_hash.as_bytes(), &[1, 0])
				.unwrap();
			batch.commit().unwrap();
		}

		let batch = store.batch_read().unwrap();
		let err = batch.get_block_input_bitmap(&block_hash).unwrap_err();
		assert!(!err.store_error_is_not_found(), "{:?}", err);
		drop(batch);
		drop(store);
		let _ = fs::remove_dir_all(chain_dir);
	}

	fn test_spent_record(height: u64) -> SpentCommitmentRecord {
		SpentCommitmentRecord {
			spending_block: crate::types::HashHeight {
				hash: Hash::from_vec(&height.to_le_bytes()),
				height,
			},
			spent_output: CommitPos {
				pos: height.saturating_mul(2).saturating_add(1),
				height,
			},
		}
	}

	#[test]
	fn spent_commitment_append_rejects_unreadable_list_growth() {
		let max_spent_list: Vec<SpentCommitmentRecord> = (0..ser::READ_VEC_SIZE_LIMIT)
			.map(test_spent_record)
			.collect();
		let mut duplicate_list = max_spent_list.clone();
		let mut overflow_list = max_spent_list;

		assert!(
			!Batch::append_spent_commitment(&mut duplicate_list, test_spent_record(0)).unwrap()
		);
		assert_eq!(duplicate_list.len(), ser::READ_VEC_SIZE_LIMIT as usize);

		let err = Batch::append_spent_commitment(
			&mut overflow_list,
			test_spent_record(ser::READ_VEC_SIZE_LIMIT),
		)
		.unwrap_err();
		match err {
			Error::SerErr(ser::Error::TooLargeWriteErr(msg)) => {
				assert!(msg.contains("spent commitment list length"), "{}", msg);
			}
			other => panic!("expected TooLargeWriteErr, got {:?}", other),
		}
		assert_eq!(overflow_list.len(), ser::READ_VEC_SIZE_LIMIT as usize);
	}

	#[test]
	fn spent_commitment_append_rejects_conflicting_record_for_same_block() {
		let original = test_spent_record(7);
		let mut conflicting = original;
		conflicting.spent_output.pos = conflicting.spent_output.pos.saturating_add(2);
		let mut records = vec![original];

		let err = Batch::append_spent_commitment(&mut records, conflicting).unwrap_err();
		assert!(matches!(
			err,
			Error::OtherErr(msg) if msg.contains("conflicting spent commitment records")
		));
		assert_eq!(records, vec![original]);
	}
}
