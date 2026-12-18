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

//! Lightweight readonly view into kernel MMR for convenience.

use crate::error::Error;
use mwc_core::core::pmmr::{ReadablePMMR, ReadonlyPMMR, RewindablePMMR};
use mwc_core::core::{BlockHeader, TxKernel};
use mwc_store::pmmr::PMMRBackend;

use super::ensure_complete_pmmr_size;

/// Rewindable (but readonly) view of the kernel set (based on kernel MMR).
pub struct RewindableKernelView<'a> {
	pmmr: RewindablePMMR<'a, TxKernel, PMMRBackend<'a, TxKernel>>,
	header: BlockHeader,
}

impl<'a> RewindableKernelView<'a> {
	/// Build a new readonly kernel view.
	pub fn new_in_batch(
		pmmr: RewindablePMMR<'a, TxKernel, PMMRBackend<'a, TxKernel>>,
		header: BlockHeader,
	) -> RewindableKernelView<'a> {
		RewindableKernelView { pmmr, header }
	}

	/// Rewind this readonly view to a previous block.
	/// We accomplish this in a readonly way because we can rewind the PMMR
	/// via last_pos, without rewinding the underlying backend files.
	pub fn rewind_in_batch(&mut self, header: &BlockHeader) -> Result<(), Error> {
		ensure_complete_pmmr_size(header.kernel_mmr_size)?;
		self.pmmr
			.rewind(header.kernel_mmr_size)
			.map_err(|e| Error::TxHashSetErr(e.to_string()))?;

		// Update our header to reflect the one we rewound to.
		self.header = header.clone();

		Ok(())
	}

	/// Special handling to make sure the whole kernel set matches each of its
	/// roots in each block header, without truncation. We go back header by
	/// header, rewind and check each root. This fixes a potential weakness in
	/// fast sync where a reorg past the horizon could allow a whole rewrite of
	/// the kernel set.
	pub fn validate_root_in_batch(&self) -> Result<(), Error> {
		let root = self.readonly_pmmr_in_batch().root()?;
		if root != self.header.kernel_root {
			return Err(Error::InvalidTxHashSet(format!(
				"Kernel root at {} does not match",
				self.header.height
			)));
		}
		Ok(())
	}

	/// Readonly view of our internal data.
	pub fn readonly_pmmr_in_batch(
		&'_ self,
	) -> ReadonlyPMMR<'_, TxKernel, PMMRBackend<'a, TxKernel>> {
		self.pmmr.as_readonly()
	}
}
