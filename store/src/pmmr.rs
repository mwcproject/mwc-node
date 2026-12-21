// Copyright 2019 The Grin Developers
// Copyright 2024 The MWC Developers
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

//! PMMR storage keyed by logical positions. A mutable view always borrows
//! its caller's transaction. The header overlay is used only to evaluate a
//! body fork without modifying the selected header chain.
use crate::{bitmap::Snapshot, ChainBatch, ChainStore, Table};
use mwc_core::core::hash::Hash;
use mwc_core::core::pmmr::{self, Backend, Error};
use mwc_core::ser::{DBReadable, DBWriteable, PMMRable};
use mwc_crates::croaring::Bitmap;
use std::collections::BTreeMap;
use std::marker::PhantomData;

/// Each tree has a distinct pair of hash and data tables.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tree {
	/// Selected header chain.
	Header,
	/// Output identifiers.
	Output,
	/// Rangeproofs, paired with the output at the same position.
	RangeProof,
	/// Full kernel history.
	Kernel,
}
impl Tree {
	fn tables(self) -> (Table, Table, Option<Table>) {
		match self {
			Self::Header => (Table::HEADER_HASHES, Table::HEADER_DATA, None),
			Self::Output => (
				Table::OUTPUT_HASHES,
				Table::OUTPUT_DATA,
				Some(Table::OUTPUT_PRUNE),
			),
			Self::RangeProof => (
				Table::PROOF_HASHES,
				Table::PROOF_DATA,
				Some(Table::PROOF_PRUNE),
			),
			Self::Kernel => (Table::KERNEL_HASHES, Table::KERNEL_DATA, None),
		}
	}
	fn size_key(self) -> (Table, &'static [u8]) {
		match self {
			Self::Header => (Table::META, b"header_size"),
			Self::Output => (Table::STATE, b"output_size"),
			Self::RangeProof => (Table::STATE, b"rangeproof_size"),
			Self::Kernel => (Table::STATE, b"kernel_size"),
		}
	}
}
enum Source<'a> {
	Committed(ChainStore),
	Scoped(&'a ChainBatch<'a>),
	Validation {
		tx: &'a ChainBatch<'a>,
		utxos: Snapshot,
		pruned: Snapshot,
	},
}
struct Overlay<E> {
	hashes: BTreeMap<u64, Hash>,
	data: BTreeMap<u64, E>,
}
/// A tree in a committed store or a caller-owned MDBX transaction.
pub struct PMMRBackend<'a, T: PMMRable> {
	source: Source<'a>,
	tree: Tree,
	size: Option<u64>,
	overlay: Option<Overlay<T::E>>,
	_type: PhantomData<fn() -> T>,
}

impl<'a, T: PMMRable> PMMRBackend<'a, T> {
	/// A read-only handle used between transactions.
	pub fn new(store: ChainStore, tree: Tree) -> Self {
		Self {
			source: Source::Committed(store),
			tree,
			size: None,
			overlay: None,
			_type: PhantomData,
		}
	}
	/// Bind tree access to the transaction used for indexes and heads.
	pub fn from_batch(batch: &'a ChainBatch<'a>, tree: Tree) -> Result<Self, Error> {
		let (t, k) = tree.size_key();
		let size = batch.get(t, k)?.unwrap_or(0);
		Ok(Self {
			source: Source::Scoped(batch),
			tree,
			size: Some(size),
			overlay: None,
			_type: PhantomData,
		})
	}
	/// A transient header fork for contextual validation of block bodies.
	pub fn temporary_headers(batch: &'a ChainBatch<'a>) -> Result<Self, Error> {
		let mut view = Self::from_batch(batch, Tree::Header)?;
		view.overlay = Some(Overlay {
			hashes: BTreeMap::new(),
			data: BTreeMap::new(),
		});
		Ok(view)
	}
	fn read<R>(&self, f: impl FnOnce(&ChainBatch<'_>) -> Result<R, Error>) -> Result<R, Error> {
		match &self.source {
			Source::Scoped(tx) | Source::Validation { tx, .. } => f(tx),
			Source::Committed(s) => f(&s.batch_read()?),
		}
	}
	fn tx(&self) -> Result<&ChainBatch<'a>, Error> {
		match &self.source {
			Source::Scoped(tx) => Ok(tx),
			_ => Err(Error::InvalidState("PMMR write outside transaction".into())),
		}
	}
	/// Number of logical nodes, including compacted descendants.
	pub fn unpruned_size(&self) -> Result<u64, Error> {
		self.read(|tx| self.read_unpruned_size(tx))
	}
	fn read_unpruned_size(&self, tx: &ChainBatch<'_>) -> Result<u64, Error> {
		if let Some(n) = self.size {
			return Ok(n);
		}
		let (t, k) = self.tree.size_key();
		Ok(tx.get(t, k)?.unwrap_or(0))
	}
	fn resize_in_batch(&mut self, n: u64) -> Result<(), Error> {
		if self.size == Some(n) {
			return Ok(());
		}
		if self.overlay.is_none() {
			let (t, k) = self.tree.size_key();
			self.tx()?.set(t, k, &n)?;
		}
		self.size = Some(n);
		Ok(())
	}
	fn write_hashes_in_batch(&mut self, start: u64, hashes: &[Hash]) -> Result<(), Error> {
		let end = start
			.checked_add(hashes.len() as u64)
			.ok_or_else(|| Error::DataOverflow("PMMR append".into()))?;
		for (pos, h) in (start..end).zip(hashes) {
			if let Some(o) = &mut self.overlay {
				o.hashes.insert(pos, *h);
			} else {
				self.tx()?
					.set(self.tree.tables().0, &pos.to_be_bytes(), h)?;
			}
		}
		self.resize_in_batch(end)
	}
	fn ordinal(pos: u64) -> Result<u64, Error> {
		pmmr::pmmr_leaf_to_insertion_index(pos)
			.ok_or_else(|| Error::InvalidState(format!("not a leaf: {pos}")))
	}
	fn live(&self, tx: &ChainBatch<'_>, pos: u64) -> Result<bool, Error> {
		if self.tree.tables().2.is_none() || !pmmr::is_leaf(pos) {
			return Ok(true);
		}
		let index = Self::ordinal(pos)?;
		if let Source::Validation { utxos, .. } = &self.source {
			return Ok(utxos.bit(index)?);
		}
		Ok(tx.bit(Table::UTXO, index)?)
	}
	fn pruned(&self, tx: &ChainBatch<'_>, table: Table, pos: u64) -> Result<bool, Error> {
		if let Source::Validation { pruned, .. } = &self.source {
			return Ok(pruned.bit(pos)?);
		}
		Ok(tx.bit(table, pos)?)
	}
	fn compacted(&self, tx: &ChainBatch<'_>, mut pos: u64) -> Result<bool, Error> {
		let Some(table) = self.tree.tables().2 else {
			return Ok(false);
		};
		let size = self.read_unpruned_size(tx)?;
		while pos < size {
			pos = pmmr::family(pos)?.0;
			if pos < size && self.pruned(tx, table, pos)? {
				return Ok(true);
			}
		}
		Ok(false)
	}
	// Read the size, membership and entry through one transaction, even for
	// a long-lived handle used outside a chain extension.
	fn read_hash(&self, pos: u64, include_spent: bool) -> Result<Option<Hash>, Error> {
		self.read(|tx| {
			if pos >= self.read_unpruned_size(tx)? || (!include_spent && !self.live(tx, pos)?) {
				return Ok(None);
			}
			if let Some(hash) = self.overlay.as_ref().and_then(|o| o.hashes.get(&pos)) {
				return Ok(Some(*hash));
			}
			let hash = tx.get(self.tree.tables().0, &pos.to_be_bytes())?;
			if hash.is_none() && !self.compacted(tx, pos)? {
				return Err(Error::DataCorruption(format!(
					"missing {:?} hash at {pos}",
					self.tree
				)));
			}
			Ok(hash)
		})
	}

	fn read_data(&self, pos: u64, include_spent: bool) -> Result<Option<T::E>, Error>
	where
		T::E: Clone + DBReadable,
	{
		if !pmmr::is_leaf(pos) {
			return Ok(None);
		}
		self.read(|tx| {
			if pos >= self.read_unpruned_size(tx)? || (!include_spent && !self.live(tx, pos)?) {
				return Ok(None);
			}
			if let Some(e) = self.overlay.as_ref().and_then(|o| o.data.get(&pos)) {
				return Ok(Some(e.clone()));
			}
			let (_, data, prune) = self.tree.tables();
			if let Some(e) = tx.get(data, &pos.to_be_bytes())? {
				return Ok(Some(e));
			}
			if let Some(t) = prune {
				if !self.live(tx, pos)? && (self.pruned(tx, t, pos)? || self.compacted(tx, pos)?) {
					return Ok(None);
				}
			}
			Err(Error::DataCorruption(format!(
				"missing {:?} data at {pos}",
				self.tree
			)))
		})
	}
	/// Check that an earlier view is still retained and return the current size.
	pub fn check_rewind_in_batch(&self, n: u64) -> Result<u64, Error> {
		let old = self.unpruned_size()?;
		if n > old || !pmmr::is_leaf(n) {
			return Err(Error::InvalidState(format!(
				"invalid rewind from {old} to {n}"
			)));
		}
		if n < old {
			if let Some(prune) = self.tree.tables().2 {
				if self.tx()?.set_indices(prune, n, old)?.next().is_some() {
					return Err(Error::InvalidState(
						"rewind would discard retained compacted-subtree root".into(),
					));
				}
			}
		}
		Ok(old)
	}

	/// Delete descendants of fully spent subtrees while preserving their roots.
	/// Positions in the rewind set are one-based, unlike database keys.
	pub fn check_compact_in_batch(&mut self, cutoff: u64, rewind: &Bitmap) -> Result<(), Error> {
		let (hashes, data, prune) = self.tree.tables();
		let prune = prune.ok_or_else(|| Error::InvalidState("non-prunable tree".into()))?;
		let size = self.unpruned_size()?;
		if cutoff > size {
			return Err(Error::InvalidState("invalid compaction boundary".into()));
		}
		let tx = self.tx()?;
		let mut start = 0;
		// Walk the gaps between existing pruned subtrees. The packed snapshot
		// stays stable while adjacent roots are merged in the transaction.
		let roots = tx.set_indices(prune, 0, size)?;
		for root in roots.chain(std::iter::once(size)) {
			let range = if root == size {
				size..size
			} else {
				pmmr::bintree_range(root)?
			};
			if range.start < start {
				return Err(Error::DataCorruption("overlapping pruned roots".into()));
			}
			let gap = start..range.start.min(cutoff);
			start = range.end;
			for pos in gap.filter(|&p| pmmr::is_leaf(p)) {
				let pos1 = u32::try_from(pos + 1)
					.map_err(|_| Error::DataOverflow("rewind position".into()))?;
				if rewind.contains(pos1) || self.live(tx, pos)? {
					continue;
				}
				let mut node = pos;
				loop {
					let (parent, sibling) = pmmr::family(node)?;
					if parent >= size || !tx.bit(prune, sibling)? {
						break;
					}
					if tx.get_bytes(hashes, &parent.to_be_bytes())?.is_none() {
						return Err(Error::DataCorruption(format!(
							"missing parent hash at {parent}"
						)));
					}
					for child in [node, sibling] {
						if !tx.remove(hashes, &child.to_be_bytes())? {
							return Err(Error::DataCorruption(format!(
								"missing compacted hash at {child}"
							)));
						}
						if pmmr::is_leaf(child) {
							tx.remove(data, &child.to_be_bytes())?;
						}
					}
					tx.set_bit(prune, sibling, false)?;
					node = parent;
				}
				tx.set_bit(prune, node, true)?;
			}
		}
		Ok(())
	}
}
impl<T: PMMRable> Backend<T> for PMMRBackend<'_, T>
where
	T::E: Clone + DBReadable + DBWriteable,
{
	fn get_context_id(&self) -> u32 {
		match &self.source {
			Source::Scoped(tx) | Source::Validation { tx, .. } => tx.get_context_id(),
			Source::Committed(s) => s.get_context_id(),
		}
	}
	fn validation_view(&self) -> Result<Option<Self>, Error> {
		let (Source::Scoped(tx), Some(prune)) = (&self.source, self.tree.tables().2) else {
			return Ok(None);
		};
		let size = self.read_unpruned_size(tx)?;
		Ok(Some(Self {
			source: Source::Validation {
				tx,
				utxos: tx.bitmap_snapshot(Table::UTXO, pmmr::n_leaves(size)?)?,
				pruned: tx.bitmap_snapshot(prune, size)?,
			},
			tree: self.tree,
			size: Some(size),
			overlay: None,
			_type: PhantomData,
		}))
	}
	fn append(&mut self, data: &T, hashes: &[Hash]) -> Result<(), Error> {
		let pos = self.unpruned_size()?;
		let idx = Self::ordinal(pos)?;
		if hashes.is_empty() {
			return Err(Error::InvalidState("missing leaf hash".into()));
		}
		let e = data.as_elmt()?;
		if let Some(o) = &mut self.overlay {
			o.data.insert(pos, e);
		} else {
			let tx = self.tx()?;
			tx.set(self.tree.tables().1, &pos.to_be_bytes(), &e)?;
			if self.tree == Tree::Output {
				tx.set_bit(Table::UTXO, idx, true)?
			}
		}
		self.write_hashes_in_batch(pos, hashes)
	}
	fn append_pruned_subtree(&mut self, h: Hash, pos: u64) -> Result<(), Error> {
		self.append_pruned_subtree_hashes(h, pos, &[])
	}
	fn append_pruned_subtree_hashes(
		&mut self,
		h: Hash,
		pos: u64,
		parents: &[Hash],
	) -> Result<(), Error> {
		let (t, _, prune) = self.tree.tables();
		let prune = prune.ok_or_else(|| Error::InvalidState("non-prunable tree".into()))?;
		let range = pmmr::bintree_range(pos)?;
		if range.start != self.unpruned_size()? {
			return Err(Error::InvalidState("non-contiguous pruned subtree".into()));
		}
		let tx = self.tx()?;
		tx.set(t, &pos.to_be_bytes(), &h)?;
		tx.set_bit(prune, pos, true)?;
		self.write_hashes_in_batch(range.end, parents)
	}
	fn append_hash(&mut self, h: Hash) -> Result<(), Error> {
		self.write_hashes_in_batch(self.unpruned_size()?, &[h])
	}
	fn rewind(&mut self, n: u64, restore: &Bitmap) -> Result<(), Error> {
		let old = self.check_rewind_in_batch(n)?;
		if let Some(o) = &mut self.overlay {
			o.hashes.split_off(&n);
			o.data.split_off(&n);
		} else {
			let tx = self.tx()?;
			let (hashes, data, _) = self.tree.tables();
			if n < old {
				tx.truncate(hashes, n)?;
				tx.truncate(data, n)?;
				if self.tree == Tree::Output {
					tx.truncate_bits(Table::UTXO, pmmr::n_leaves(n)?)?;
				}
			}
			if self.tree == Tree::Output {
				for p in restore.iter() {
					let pos = u64::from(p)
						.checked_sub(1)
						.ok_or_else(|| Error::InvalidState("zero rewind position".into()))?;
					if pos < n {
						tx.set_bit(Table::UTXO, Self::ordinal(pos)?, true)?;
					}
				}
			}
		}
		self.resize_in_batch(n)
	}
	fn get_from_file(&self, pos: u64) -> Result<Option<Hash>, Error> {
		self.read_hash(pos, true)
	}
	fn get_peak_from_file(&self, pos: u64) -> Result<Option<Hash>, Error> {
		self.read_hash(pos, true)
	}
	fn is_compacted(&self, pos: u64) -> Result<bool, Error> {
		self.read(|tx| self.compacted(tx, pos))
	}
	fn get_data_from_file(&self, pos: u64) -> Result<Option<T::E>, Error> {
		self.read_data(pos, true)
	}
	fn get_data(&self, pos: u64) -> Result<Option<T::E>, Error> {
		self.read_data(pos, false)
	}
	fn get_hash(&self, pos: u64) -> Result<Option<Hash>, Error> {
		self.read_hash(pos, false)
	}
	fn leaf_idx_iter(
		&self,
		from: u64,
	) -> Result<Box<dyn Iterator<Item = Result<u64, Error>> + '_>, Error> {
		self.read(
			|tx| -> Result<Box<dyn Iterator<Item = Result<u64, Error>>>, Error> {
				let end = pmmr::n_leaves(self.read_unpruned_size(tx)?)?;
				if self.tree.tables().2.is_none() {
					return Ok(Box::new((from..end).map(Ok)));
				}
				Ok(Box::new(tx.set_indices(Table::UTXO, from, end)?.map(Ok)))
			},
		)
	}
	fn leaf_pos_iter(&self) -> Result<Box<dyn Iterator<Item = Result<u64, Error>> + '_>, Error> {
		self.leaf_pos_iter_from(0)
	}
	fn leaf_pos_iter_from(
		&self,
		from: u64,
	) -> Result<Box<dyn Iterator<Item = Result<u64, Error>> + '_>, Error> {
		let idx = pmmr::n_leaves(from)?;
		Ok(Box::new(
			self.leaf_idx_iter(idx)?
				.map(|v| pmmr::insertion_to_pmmr_index(v?)),
		))
	}
	fn n_unpruned_leaves(&self) -> Result<u64, Error> {
		self.n_unpruned_leaves_to_index(u64::MAX)
	}
	fn n_unpruned_leaves_to_index(&self, end: u64) -> Result<u64, Error> {
		self.read(|tx| {
			let n = end.min(pmmr::n_leaves(self.read_unpruned_size(tx)?)?);
			if self.tree.tables().2.is_none() {
				return Ok(n);
			}
			Ok(tx.count_bits(Table::UTXO, n)?)
		})
	}
	fn remove(&mut self, pos: u64) -> Result<bool, Error> {
		if self.tree != Tree::Output {
			return Err(Error::InvalidState(
				"only the output tree owns UTXO membership".into(),
			));
		}
		let idx = Self::ordinal(pos)?;
		let tx = self.tx()?;
		if !tx.bit(Table::UTXO, idx)? {
			return Ok(false);
		}
		tx.set_bit(Table::UTXO, idx, false)?;
		Ok(true)
	}
	fn dump_stats(&self) {}
}
