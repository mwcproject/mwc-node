// Copyright 2026 The MWC Developers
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

//! Packed bitmaps indexed by ordinal (UTXOs) or PMMR position (prune roots).
use crate::{ChainBatch, Error, Table};
use mwc_crates::parking_lot::Mutex;
use std::collections::BTreeMap;

const BYTES: usize = 1024;
const BITS: u64 = BYTES as u64 * 8;

struct Chunk {
	bits: Box<[u8; BYTES]>,
	dirty: bool,
}

pub(crate) struct Snapshot(Vec<u8>);

impl Snapshot {
	pub(crate) fn bit(&self, index: u64) -> Result<bool, Error> {
		let byte = usize::try_from(index / 8)
			.ok()
			.and_then(|i| self.0.get(i))
			.ok_or_else(|| Error::DataOverflow(format!("bitmap position {index}")))?;
		Ok(byte & (0x80 >> (index % 8)) != 0)
	}
}

/// Cache per batch, keyed by logical bitmap table and chunk index.
/// The batch selects the physical table name for its entire lifetime.
#[derive(Default)]
pub(crate) struct Chunks {
	chunks: Mutex<BTreeMap<(Table, u64), Chunk>>,
}

impl Chunks {
	pub(crate) fn clear(&self) {
		self.chunks.lock().clear();
	}

	// Dirty chunks belong to one transaction. Flush before nesting so a
	// child sees its parent's changes and a child abort restores them.
	pub(crate) fn flush(&self, batch: &ChainBatch<'_>) -> Result<(), Error> {
		let mut cache = self.chunks.lock();
		for (&(table, index), chunk) in cache.iter().filter(|(_, v)| v.dirty) {
			batch.put_bytes(table, &index.to_be_bytes(), chunk.bits.as_slice())?;
		}
		cache.clear();
		Ok(())
	}

	fn with_chunk<R>(
		&self,
		batch: &ChainBatch<'_>,
		t: Table,
		index: u64,
		f: impl FnOnce(&mut Chunk) -> R,
	) -> Result<R, Error> {
		let mut cache = self.chunks.lock();
		let chunk = match cache.entry((t, index)) {
			std::collections::btree_map::Entry::Occupied(e) => e.into_mut(),
			std::collections::btree_map::Entry::Vacant(e) => {
				let bits = match batch.get_bytes(t, &index.to_be_bytes())? {
					Some(v) => v
						.into_boxed_slice()
						.try_into()
						.map_err(|_| Error::OtherErr(format!("invalid {t:?} chunk {index}")))?,
					None => Box::new([0; BYTES]),
				};
				e.insert(Chunk { bits, dirty: false })
			}
		};
		Ok(f(chunk))
	}

	pub(crate) fn bit(&self, batch: &ChainBatch<'_>, t: Table, i: u64) -> Result<bool, Error> {
		self.with_chunk(batch, t, i / BITS, |c| {
			c.bits[(i % BITS / 8) as usize] & (0x80 >> (i % 8)) != 0
		})
	}

	pub(crate) fn set_bit(
		&self,
		batch: &ChainBatch<'_>,
		t: Table,
		i: u64,
		value: bool,
	) -> Result<(), Error> {
		self.with_chunk(batch, t, i / BITS, |c| {
			let byte = &mut c.bits[(i % BITS / 8) as usize];
			let mask = 0x80 >> (i % 8);
			if value {
				*byte |= mask
			} else {
				*byte &= !mask
			}
			c.dirty = true;
		})
	}

	// Copy through the cache so uncommitted changes in this batch are included.
	fn packed_bytes(
		&self,
		batch: &ChainBatch<'_>,
		t: Table,
		from: u64,
		end: u64,
	) -> Result<Vec<u8>, Error> {
		let mut bytes = Vec::new();
		if from < end {
			let chunks = from / BITS..end.div_ceil(BITS);
			let len = usize::try_from(chunks.end - chunks.start)
				.ok()
				.and_then(|n| n.checked_mul(BYTES))
				.ok_or_else(|| Error::DataOverflow("bitmap length".into()))?;
			bytes
				.try_reserve_exact(len)
				.map_err(|e| Error::OtherErr(format!("Unable to allocate {t:?} bitmap: {e}")))?;
			for index in chunks {
				self.with_chunk(batch, t, index, |c| {
					bytes.extend_from_slice(c.bits.as_slice())
				})?;
			}
		}
		Ok(bytes)
	}

	pub(crate) fn snapshot(
		&self,
		batch: &ChainBatch<'_>,
		t: Table,
		end: u64,
	) -> Result<Snapshot, Error> {
		Ok(Snapshot(self.packed_bytes(batch, t, 0, end)?))
	}

	// An iterator can outlive the temporary read transaction of a committed
	// handle. Snapshot packed bytes, never a u64 for every live output.
	pub(crate) fn set_indices(
		&self,
		batch: &ChainBatch<'_>,
		t: Table,
		from: u64,
		end: u64,
	) -> Result<impl Iterator<Item = u64> + use<>, Error> {
		let bytes = self.packed_bytes(batch, t, from, end)?;
		let base = from / BITS * BITS;
		Ok(bytes
			.into_iter()
			.enumerate()
			.flat_map(move |(i, mut byte)| {
				std::iter::from_fn(move || {
					if byte == 0 {
						return None;
					}
					let offset = byte.leading_zeros();
					byte &= !(0x80 >> offset);
					Some(base + i as u64 * 8 + u64::from(offset))
				})
			})
			.filter(move |i| *i >= from && *i < end))
	}

	pub(crate) fn count_bits(
		&self,
		batch: &ChainBatch<'_>,
		t: Table,
		end: u64,
	) -> Result<u64, Error> {
		let mut total = 0;
		for index in 0..end.div_ceil(BITS) {
			let n = (end - index * BITS).min(BITS) as usize;
			self.with_chunk(batch, t, index, |c| {
				total += c.bits[..n / 8]
					.iter()
					.map(|b| u64::from(b.count_ones()))
					.sum::<u64>();
				if n % 8 != 0 {
					total += u64::from((c.bits[n / 8] >> (8 - n % 8)).count_ones());
				}
			})?;
		}
		Ok(total)
	}

	// Remove whole chunks beyond the new length. Keep the partial chunk even
	// when clearing its unused bits leaves it entirely zero.
	pub(crate) fn truncate_bits(
		&self,
		batch: &ChainBatch<'_>,
		t: Table,
		end: u64,
	) -> Result<(), Error> {
		let limit = end.div_ceil(BITS);
		self.chunks
			.lock()
			.retain(|&(table, i), _| table != t || i < limit);
		batch.truncate(t, limit)?;
		if end % BITS != 0 {
			self.with_chunk(batch, t, end / BITS, |c| {
				let idx = (end % BITS / 8) as usize;
				c.bits[idx] &= !(0xff >> (end % 8));
				c.bits[idx + 1..].fill(0);
				c.dirty = true;
			})?;
		}
		Ok(())
	}
}

#[cfg(test)]
mod tests {
	use super::{BITS, BYTES};
	use crate::{ChainStore, Table};
	use mwc_crates::tempfile::tempdir;

	#[test]
	fn snapshot_includes_dirty_chunks_and_is_stable_across_edits() {
		let dir = tempdir().unwrap();
		let store = ChainStore::new(0, dir.path().to_str().unwrap()).unwrap();
		let tx = store.batch_write().unwrap();
		tx.set_bit(Table::UTXO, 7, true).unwrap();
		tx.set_bit(Table::UTXO, 8, true).unwrap();
		tx.commit().unwrap();

		let tx = store.batch_write().unwrap();
		tx.set_bit(Table::UTXO, 7, false).unwrap();
		tx.set_bit(Table::UTXO, BITS - 1, true).unwrap();
		tx.set_bit(Table::UTXO, BITS, true).unwrap();
		let bits = tx.bitmap_snapshot(Table::UTXO, BITS + 1).unwrap();
		tx.set_bit(Table::UTXO, BITS, false).unwrap();
		assert!(!bits.bit(7).unwrap());
		for i in [8, BITS - 1, BITS] {
			assert!(bits.bit(i).unwrap());
		}
		assert!(!tx.bit(Table::UTXO, BITS).unwrap());
	}

	// Shrink a million-bit bitmap to 100 clear bits. After commit, chunk 0
	// must still exist with all bits clear and all 122 trailing chunks gone.
	#[test]
	fn truncation_removes_only_chunks_beyond_the_new_length() {
		let dir = tempdir().unwrap();
		let store = ChainStore::new(0, dir.path().to_str().unwrap()).unwrap();
		let table = Table::UTXO;
		let tx = store.batch_write().unwrap();
		// Populate all 123 chunks, leaving the first 100 bits clear.
		for bit in (100..1_000_000).step_by(BITS as usize) {
			tx.set_bit(table, bit, true).unwrap();
		}
		tx.set_bit(table, 999_999, true).unwrap();
		tx.commit().unwrap();

		let tx = store.batch_write().unwrap();
		assert_eq!(tx.rows(table, &[]).unwrap().count(), 123);
		// A dirty cached tail must not be written back after truncation.
		tx.set_bit(table, 999_999, false).unwrap();
		tx.truncate_bits(table, 100).unwrap();
		tx.commit().unwrap();

		let read = store.batch_read().unwrap();
		let mut rows = read.rows(table, &[]).unwrap();
		let (key, bits) = rows.next().expect("chunk 0 must be retained").unwrap();
		assert_eq!(key, 0u64.to_be_bytes());
		assert_eq!(bits, vec![0; BYTES]);
		assert!(rows.next().is_none());
	}
}
