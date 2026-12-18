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
//! Peer database with an independent MDBX writer.

use crate::mdbx::{open_database, Error};
use libmdbx::{Database, NoWriteMap, Transaction, TransactionKind, WriteFlags, RW};
use mwc_core::ser::{self, DBReadable, DBWriteable};
use std::path::Path;

/// Peer records are independent of the chain and its PMMRs.
pub struct PeerStore {
	db: Database<NoWriteMap>,
	context_id: u32,
}

impl PeerStore {
	/// Open the peer environment and create any missing tables.
	pub fn new(context_id: u32, root: &str, tables: &[&str]) -> Result<Self, Error> {
		let db = open_database(&Path::new(root).join("peers_mdbx"), 4)?;
		let tx = db.begin_rw_txn()?;
		for &table in tables {
			tx.create_table(Some(table), Default::default())?;
		}
		tx.commit()?;
		Ok(Self { db, context_id })
	}

	/// Network context used by the peer codec.
	pub fn get_context_id(&self) -> u32 {
		self.context_id
	}

	/// Read a record from a committed snapshot of the named table.
	pub fn get_ser<T: DBReadable>(&self, table: &str, key: &[u8]) -> Result<Option<T>, Error> {
		self.read(&self.db.begin_ro_txn()?, table, key)
	}

	fn read<T: DBReadable>(
		&self,
		tx: &Transaction<'_, impl TransactionKind, NoWriteMap>,
		table: &str,
		key: &[u8],
	) -> Result<Option<T>, Error> {
		tx.get::<Vec<u8>>(&tx.open_table(Some(table))?, key)?
			.map(|bytes| ser::deserialize_db(self.context_id, &bytes))
			.transpose()
			.map_err(Error::from)
	}

	/// Check for a key in the named table without decoding its value.
	pub fn exists(&self, table: &str, key: &[u8]) -> Result<bool, Error> {
		let tx = self.db.begin_ro_txn()?;
		Ok(tx.get::<()>(&tx.open_table(Some(table))?, key)?.is_some())
	}

	/// Visit one snapshot, reporting malformed rows separately from database errors.
	pub fn for_each<T: DBReadable>(
		&self,
		table: &str,
		prefix: &[u8],
		mut f: impl FnMut(Vec<u8>, Result<T, ser::Error>),
	) -> Result<(), Error> {
		let tx = self.db.begin_ro_txn()?;
		let cursor = tx.cursor(&tx.open_table(Some(table))?)?;
		for row in cursor.into_iter_from::<Vec<u8>, Vec<u8>>(prefix) {
			let (key, value) = row?;
			if !key.starts_with(prefix) {
				break;
			}
			f(key, ser::deserialize_db(self.context_id, &value));
		}
		Ok(())
	}

	/// Start an atomic update across the peer database.
	pub fn batch_write(&self) -> Result<PeerBatch<'_>, Error> {
		Ok(PeerBatch {
			store: self,
			tx: self.db.begin_rw_txn()?,
		})
	}
}

/// A peer write transaction. Uncommitted changes abort on drop.
pub struct PeerBatch<'a> {
	store: &'a PeerStore,
	tx: Transaction<'a, RW, NoWriteMap>,
}

impl PeerBatch<'_> {
	/// Read a record including changes in this batch.
	pub fn get_ser<T: DBReadable>(&self, table: &str, key: &[u8]) -> Result<Option<T>, Error> {
		self.store.read(&self.tx, table, key)
	}

	/// Encode and save a record in the named table.
	pub fn put_ser<T: DBWriteable>(&self, table: &str, key: &[u8], value: &T) -> Result<(), Error> {
		self.put(
			table,
			key,
			&ser::serialize_db(self.store.context_id, value)?,
		)
	}

	/// Save an encoded record in the named table.
	pub fn put(&self, table: &str, key: &[u8], value: &[u8]) -> Result<(), Error> {
		self.tx.put(
			&self.tx.open_table(Some(table))?,
			key,
			value,
			WriteFlags::UPSERT,
		)?;
		Ok(())
	}

	/// Delete a record from the named table, returning whether it existed.
	pub fn delete(&self, table: &str, key: &[u8]) -> Result<bool, Error> {
		Ok(self.tx.del(&self.tx.open_table(Some(table))?, key, None)?)
	}

	/// Commit the peer changes.
	pub fn commit(self) -> Result<(), Error> {
		self.tx.commit()?;
		Ok(())
	}
}

#[cfg(test)]
mod tests {
	use super::*;

	// Write the same key to two tables in one batch. Each read and scan must
	// use its requested table, and deleting one copy must leave the other intact.
	#[test]
	fn peer_operations_use_the_selected_table() {
		let dir = mwc_crates::tempfile::tempdir().unwrap();
		let store = PeerStore::new(0, dir.path().to_str().unwrap(), &["first", "second"]).unwrap();
		let key = b"P:localhost";
		let batch = store.batch_write().unwrap();
		batch.put_ser("first", key, &1u64).unwrap();
		batch.put_ser("second", key, &2u64).unwrap();
		assert_eq!(batch.get_ser::<u64>("first", key).unwrap(), Some(1));
		assert_eq!(batch.get_ser::<u64>("second", key).unwrap(), Some(2));
		batch.commit().unwrap();

		assert_eq!(store.get_ser::<u64>("second", key).unwrap(), Some(2));
		let mut values = Vec::new();
		store
			.for_each::<u64>("second", b"P:", |_, value| values.push(value.unwrap()))
			.unwrap();
		assert_eq!(values, vec![2]);

		let batch = store.batch_write().unwrap();
		assert!(batch.delete("second", key).unwrap());
		batch.commit().unwrap();
		assert!(!store.exists("second", key).unwrap());
		assert_eq!(store.get_ser::<u64>("first", key).unwrap(), Some(1));
	}
}
