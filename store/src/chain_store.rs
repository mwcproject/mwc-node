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
//! Chain tables and transaction-scoped access to indexes, PMMRs and bitmaps.

use crate::mdbx::{open_database, Error};
use libmdbx::{Database, NoWriteMap, Transaction, TransactionKind, WriteFlags, RO, RW};
use mwc_core::ser::{self, DBReadable, DBWriteable};
use std::{path::Path, sync::Arc};

// Initial schema version
const SCHEMA_VERSION: u32 = 1;

/// A named MDBX table.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub struct Table {
	name: &'static str,
}

impl Table {
	const fn new(name: &'static str) -> Self {
		Self { name }
	}

	/// Global metadata, including the schema version.
	pub const META: Self = Self::new("metadata");
	/// Block headers by hash.
	pub const HEADERS: Self = Self::new("block_headers");
	/// Header PMMR hashes.
	pub const HEADER_HASHES: Self = Self::new("header_hashes");
	/// Header PMMR leaves.
	pub const HEADER_DATA: Self = Self::new("header_data");

	/// Body head, tail, PMMR sizes and PIBD progress.
	pub const STATE: Self = Self::new("chain_state");
	/// Full blocks by hash.
	pub const BLOCKS: Self = Self::new("blocks");
	/// Block sums by hash.
	pub const SUMS: Self = Self::new("block_sums");
	/// Spent outputs by block.
	pub const SPENT: Self = Self::new("block_spent");
	/// Output positions by commitment.
	pub const OUTPUT_POS: Self = Self::new("output_pos");
	/// Kernel positions by excess.
	pub const KERNEL_POS: Self = Self::new("kernel_pos");
	/// Spending history by commitment.
	pub const SPENT_COMMITMENTS: Self = Self::new("spent_commitments");
	/// Recent NRD kernel heights by excess and PMMR position.
	pub const NRD: Self = Self::new("nrd_kernel");
	/// Output PMMR hashes.
	pub const OUTPUT_HASHES: Self = Self::new("output_hashes");
	/// Output PMMR leaves.
	pub const OUTPUT_DATA: Self = Self::new("output_data");
	/// Rangeproof PMMR hashes.
	pub const PROOF_HASHES: Self = Self::new("rangeproof_hashes");
	/// Rangeproof PMMR leaves.
	pub const PROOF_DATA: Self = Self::new("rangeproof_data");
	/// Kernel PMMR hashes.
	pub const KERNEL_HASHES: Self = Self::new("kernel_hashes");
	/// Kernel PMMR leaves.
	pub const KERNEL_DATA: Self = Self::new("kernel_data");
	/// Unspent output bitmap.
	pub const UTXO: Self = Self::new("utxo_bitmap");
	/// Pruned output subtrees.
	pub const OUTPUT_PRUNE: Self = Self::new("output_prune");
	/// Pruned rangeproof subtrees.
	pub const PROOF_PRUNE: Self = Self::new("rangeproof_prune");

	const HEADER_TABLES: &'static [Self] = &[Self::HEADERS, Self::HEADER_HASHES, Self::HEADER_DATA];
	const BODY_TABLES: &'static [Self] = &[
		Self::STATE,
		Self::BLOCKS,
		Self::SUMS,
		Self::SPENT,
		Self::OUTPUT_POS,
		Self::KERNEL_POS,
		Self::SPENT_COMMITMENTS,
		Self::NRD,
		Self::OUTPUT_HASHES,
		Self::OUTPUT_DATA,
		Self::PROOF_HASHES,
		Self::PROOF_DATA,
		Self::KERNEL_HASHES,
		Self::KERNEL_DATA,
		Self::UTXO,
		Self::OUTPUT_PRUNE,
		Self::PROOF_PRUNE,
	];
}

/// Chain database. Clones share the MDBX environment.
#[derive(Clone)]
pub struct ChainStore {
	db: Arc<Database<NoWriteMap>>,
	context_id: u32,
}

type ChainTransaction<'a, K> = Transaction<'a, K, NoWriteMap>;
enum Access<'a> {
	Read(ChainTransaction<'a, RO>),
	Write(ChainTransaction<'a, RW>),
}

impl ChainStore {
	/// Chain database directory under the node's configured data root.
	pub const DIR_NAME: &'static str = "chain_mdbx";

	/// Open the chain tables, including the header and body PMMRs.
	pub fn new(context_id: u32, root: &str) -> Result<Self, Error> {
		let db = open_database(&Path::new(root).join(Self::DIR_NAME), 64)?;
		let tx = db.begin_rw_txn()?;
		let meta = tx.create_table(Some(Table::META.name), Default::default())?;
		match tx.get::<Vec<u8>>(&meta, b"schema_version")? {
			None => {
				for table in Table::HEADER_TABLES.iter().chain(Table::BODY_TABLES) {
					tx.create_table(Some(table.name), Default::default())?;
				}
				tx.put(
					&meta,
					b"schema_version",
					SCHEMA_VERSION.to_be_bytes(),
					WriteFlags::UPSERT,
				)?;
			}
			Some(v) if v == SCHEMA_VERSION.to_be_bytes() => (),
			Some(_) => {
				return Err(Error::OtherErr(
					"unsupported chain schema version, resync with a fresh chain_mdbx directory"
						.into(),
				))
			}
		}
		tx.commit()?;
		Ok(Self {
			db: Arc::new(db),
			context_id,
		})
	}
	/// Network context used by the MWC codec.
	pub fn get_context_id(&self) -> u32 {
		self.context_id
	}
	fn batch<'a>(&'a self, access: Access<'a>) -> ChainBatch<'a> {
		ChainBatch {
			bitmap_cache: Default::default(),
			store: self,
			access,
		}
	}
	/// Read a consistent committed snapshot.
	pub fn batch_read(&self) -> Result<ChainBatch<'_>, Error> {
		Ok(self.batch(Access::Read(self.db.begin_ro_txn()?)))
	}
	/// Acquire the single writer.
	pub fn batch_write(&self) -> Result<ChainBatch<'_>, Error> {
		Ok(self.batch(Access::Write(self.db.begin_rw_txn()?)))
	}
	/// Read a record from a committed snapshot of the named table.
	pub fn get<T: DBReadable>(&self, table: Table, key: &[u8]) -> Result<Option<T>, Error> {
		self.batch_read()?.get(table, key)
	}
	/// Check for a committed key in the named table.
	pub fn exists(&self, table: Table, key: &[u8]) -> Result<bool, Error> {
		self.batch_read()?.exists(table, key)
	}
}

/// A snapshot of the chain, including all four PMMRs.
pub struct ChainBatch<'a> {
	store: &'a ChainStore,
	bitmap_cache: crate::bitmap::Chunks,
	access: Access<'a>,
}

impl<'a> ChainBatch<'a> {
	fn writer(&self) -> Result<&ChainTransaction<'a, RW>, Error> {
		match &self.access {
			Access::Write(tx) => Ok(tx),
			_ => Err(Error::BatchTypeError("read-only transaction".into())),
		}
	}
	/// Clear the body, preserving the header chain and global metadata.
	pub fn clear_body(&self) -> Result<(), Error> {
		self.bitmap_cache.clear();
		for &table in Table::BODY_TABLES {
			self.clear(table)?;
		}
		Ok(())
	}
	/// Network context of this transaction.
	pub fn get_context_id(&self) -> u32 {
		self.store.context_id
	}
	/// Start a nested transaction. Only the outer commit publishes its changes.
	pub fn child(&mut self) -> Result<ChainBatch<'_>, Error> {
		self.bitmap_cache.flush(self)?;
		let Access::Write(tx) = &mut self.access else {
			return Err(Error::BatchTypeError("read-only parent".into()));
		};
		Ok(ChainBatch {
			bitmap_cache: Default::default(),
			store: self.store,
			access: Access::Write(tx.begin_nested_txn()?),
		})
	}
	/// Uncommitted transactions abort on drop.
	pub fn commit(self) -> Result<(), Error> {
		self.bitmap_cache.flush(&self)?;
		let Access::Write(tx) = self.access else {
			return Err(Error::BatchTypeError("read-only commit".into()));
		};
		tx.commit()?;
		Ok(())
	}

	pub(crate) fn bit(&self, table: Table, index: u64) -> Result<bool, Error> {
		self.bitmap_cache.bit(self, table, index)
	}

	pub(crate) fn bitmap_snapshot(
		&self,
		table: Table,
		end: u64,
	) -> Result<crate::bitmap::Snapshot, Error> {
		self.bitmap_cache.snapshot(self, table, end)
	}

	pub(crate) fn set_bit(&self, table: Table, index: u64, value: bool) -> Result<(), Error> {
		self.writer()?;
		self.bitmap_cache.set_bit(self, table, index, value)
	}

	pub(crate) fn set_indices(
		&self,
		table: Table,
		from: u64,
		end: u64,
	) -> Result<impl Iterator<Item = u64> + use<>, Error> {
		self.bitmap_cache.set_indices(self, table, from, end)
	}

	pub(crate) fn count_bits(&self, table: Table, end: u64) -> Result<u64, Error> {
		self.bitmap_cache.count_bits(self, table, end)
	}

	pub(crate) fn truncate_bits(&self, table: Table, end: u64) -> Result<(), Error> {
		self.bitmap_cache.truncate_bits(self, table, end)
	}

	/// Get bytes from a named table.
	pub fn get_bytes(&self, t: Table, k: &[u8]) -> Result<Option<Vec<u8>>, Error> {
		let name = Some(t.name);
		Ok(match &self.access {
			Access::Read(tx) => tx.get(&tx.open_table(name)?, k)?,
			Access::Write(tx) => tx.get(&tx.open_table(name)?, k)?,
		})
	}
	/// Check for a key without copying or decoding its value.
	pub fn exists(&self, table: Table, key: &[u8]) -> Result<bool, Error> {
		let name = Some(table.name);
		Ok(match &self.access {
			Access::Read(tx) => tx.get::<()>(&tx.open_table(name)?, key)?,
			Access::Write(tx) => tx.get::<()>(&tx.open_table(name)?, key)?,
		}
		.is_some())
	}
	/// Check whether the table contains any records in this transaction.
	pub fn has_entries(&self, table: Table) -> Result<bool, Error> {
		Ok(self.entry_count(table)? != 0)
	}
	/// Read the table's record count from MDBX without scanning its keys.
	pub fn entry_count(&self, table: Table) -> Result<u64, Error> {
		let name = Some(table.name);
		let stat = match &self.access {
			Access::Read(tx) => tx.table_stat(&tx.open_table(name)?)?,
			Access::Write(tx) => tx.table_stat(&tx.open_table(name)?)?,
		};
		Ok(stat.entries() as u64)
	}
	/// Upsert a raw value.
	pub fn put_bytes(&self, t: Table, k: &[u8], v: &[u8]) -> Result<(), Error> {
		let tx = self.writer()?;
		tx.put(&tx.open_table(Some(t.name))?, k, v, WriteFlags::UPSERT)?;
		Ok(())
	}
	/// Strictly decode a typed value.
	pub fn get<T: DBReadable>(&self, t: Table, k: &[u8]) -> Result<Option<T>, Error> {
		self.get_bytes(t, k)?
			.map(|bytes| ser::deserialize_db(self.get_context_id(), &bytes))
			.transpose()
			.map_err(Error::from)
	}
	/// Serialize an object in full database format.
	pub fn set<T: DBWriteable>(&self, t: Table, k: &[u8], v: &T) -> Result<(), Error> {
		self.put_bytes(t, k, &ser::serialize_db(self.get_context_id(), v)?)
	}
	/// Delete a row. Returns whether it was present.
	pub fn remove(&self, t: Table, k: &[u8]) -> Result<bool, Error> {
		let tx = self.writer()?;
		Ok(tx.del(&tx.open_table(Some(t.name))?, k, None)?)
	}
	/// Delete a required record, reporting a missing key as an error.
	pub fn delete(&self, table: Table, key: &[u8]) -> Result<(), Error> {
		if self.remove(table, key)? {
			Ok(())
		} else {
			Err(Error::NotFoundErr(table.name.into()))
		}
	}
	/// Clear a table in this transaction.
	pub fn clear(&self, t: Table) -> Result<(), Error> {
		let tx = self.writer()?;
		tx.clear_table(&tx.open_table(Some(t.name))?)?;
		Ok(())
	}
	/// Remove up to `limit` rows from the start of a table during an index rebuild.
	pub fn clear_chunk(&self, table: Table, limit: usize) -> Result<usize, Error> {
		let tx = self.writer()?;
		let mut cursor = tx.cursor(&tx.open_table(Some(table.name))?)?;
		let mut deleted = 0;
		while deleted < limit && cursor.first::<(), ()>()?.is_some() {
			cursor.del(WriteFlags::empty())?;
			deleted += 1;
		}
		Ok(deleted)
	}
	/// Delete the suffix starting at an inclusive big-endian position.
	pub fn truncate(&self, t: Table, from: u64) -> Result<(), Error> {
		let tx = self.writer()?;
		let mut cursor = tx.cursor(&tx.open_table(Some(t.name))?)?;
		while let Some((key, _)) = cursor.last::<Vec<u8>, ()>()? {
			if key.as_slice() < &from.to_be_bytes()[..] {
				break;
			}
			cursor.del(WriteFlags::empty())?;
		}
		Ok(())
	}
	/// Return the row with the largest key less than or equal to `key`.
	pub fn row_at_or_before(
		&self,
		table: Table,
		key: &[u8],
	) -> Result<Option<(Vec<u8>, Vec<u8>)>, Error> {
		let name = Some(table.name);
		Ok(match &self.access {
			Access::Read(tx) => tx.cursor(&tx.open_table(name)?)?.set_upperbound(key)?,
			Access::Write(tx) => tx.cursor(&tx.open_table(name)?)?.set_upperbound(key)?,
		})
	}

	/// Ordered cursor starting at an inclusive lower bound.
	pub fn rows(
		&self,
		t: Table,
		from: &[u8],
	) -> Result<impl Iterator<Item = Result<(Vec<u8>, Vec<u8>), Error>> + use<'_, 'a>, Error> {
		match &self.access {
			Access::Read(tx) => Self::table_rows(tx, t, from),
			Access::Write(tx) => Self::table_rows(tx, t, from),
		}
	}

	fn table_rows<'tx>(
		tx: &'tx ChainTransaction<'_, impl TransactionKind>,
		table: Table,
		from: &[u8],
	) -> Result<Box<dyn Iterator<Item = Result<(Vec<u8>, Vec<u8>), Error>> + 'tx>, Error> {
		let cursor = tx.cursor(&tx.open_table(Some(table.name))?)?;
		let rows = if from.is_empty() {
			cursor.into_iter_start()
		} else {
			cursor.into_iter_from(from)
		};
		Ok(Box::new(rows.map(|row| row.map_err(Error::from))))
	}
}
