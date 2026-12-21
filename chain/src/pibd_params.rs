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

//! Set of static definitions for all parameters related to PIBD and Desegmentation
//! Note these are for experimentation via compilation, not meant to be exposed as
//! configuration parameters anywhere

use mwc_crates::log::{debug, warn};
use mwc_crates::num_cpus;
use mwc_crates::parking_lot::RecursiveRwLock;
use mwc_crates::secp::constants::{MAX_PROOF_SIZE, PEDERSEN_COMMITMENT_SIZE};
use mwc_crates::sysinfo::{MemoryRefreshKind, RefreshKind, System};
use std::cmp;
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Segment heights for Header Hashes. Note, this number is needs to be the same for all network
pub const PIBD_MESSAGE_SIZE_LIMIT: usize = 256 * 1024; // Let's use 256k messages max. I think we should be good to handle that

/// An output segment carries one feature byte and the commitment per leaf.
pub(crate) const OUTPUT_LEAF_SIZE: usize = 1 + PEDERSEN_COMMITMENT_SIZE;

/// Budget a u64 length and the maximum proof size for each rangeproof leaf.
pub(crate) const RANGEPROOF_LEAF_SIZE: usize = 8 + MAX_PROOF_SIZE;

// Here are series for different available resources. Mem and CPU thresholds are allways the same.
const HEADERS_HASH_BUFFER_LEN: [usize; 4] = [10, 20, 30, 60];

const HEADERS_BUFFER_LEN: [usize; 4] = [50, 100, 250, 400];
const BITMAPS_BUFFER_LEN: [usize; 4] = [10, 20, 30, 40];

// segment size are from around 30-40 kB. Then double for every level
const SEGMENTS_BUFFER_LEN: [usize; 4] = [40, 60, 80, 120];

// One block can be up to 1.5Mb in size. We still need some to run the node
const BLOCKS_BUFFER_LEN: [usize; 4] = [15, 50, 125, 250];

const SEGMENTS_REQUEST_LIMIT: [usize; 4] = [20, 30, 40, 40];

/// Maximum active requests for one PIBD header batch or state segment.
pub const MAX_PIBD_REQUESTS_PER_TASK: usize = 3;

/// How long the state sync should wait after requesting a segment from a peer before
/// deciding the segment isn't going to arrive. The syncer will then re-request the segment
pub const SYNC_REQUESTS_TIMEOUT_SECS: u32 = 30;

struct SysMemoryInfo {
	available_memory_mb: u64,
	update_time: Instant,
}

impl SysMemoryInfo {
	fn update() -> Self {
		let sys = System::new_with_specifics(
			RefreshKind::nothing().with_memory(MemoryRefreshKind::nothing().with_ram()),
		);
		let available_memory_mb = match sys {
			Ok(sys) => sys.available_memory() / 1024 / 1024,
			Err(e) => {
				warn!(
					"Unable to query system memory, using minimum PIBD buffers: {}",
					e
				);
				0
			}
		};
		debug!("System Available Memory: {} mb", available_memory_mb);
		SysMemoryInfo {
			available_memory_mb,
			update_time: Instant::now(),
		}
	}
}

/// Pibd Sync related params. Note, most of settings are dynamic calculated to match available resources.
pub struct PibdParams {
	cpu_num: usize,
	sys_memory_info: Arc<RecursiveRwLock<SysMemoryInfo>>,
}

impl PibdParams {
	/// Create new PibdParams instance. Expected one instance for at least whole sync session.
	pub fn new() -> Self {
		let num_cores = num_cpus::get();
		let mem_info = SysMemoryInfo::update();
		let res = PibdParams {
			cpu_num: num_cores,
			sys_memory_info: Arc::new(RecursiveRwLock::new(mem_info)),
		};
		debug!(
			"PibdParams config: cpu_num={}, available_memory_mb={}",
			res.cpu_num,
			res.sys_memory_info.read().available_memory_mb
		);
		res
	}

	/// Use a fixed CPU count so capacity tests need not fill the host's largest buffers.
	#[cfg(feature = "test-support")]
	pub fn with_cpu_count_for_test(cpu_num: usize) -> Self {
		let mut params = Self::new();
		params.cpu_num = cpu_num;
		params
	}

	/// Buffer size for header hashes
	pub fn get_headers_hash_buffer_len(&self) -> usize {
		Self::calc_mem_adequate_val2(
			&HEADERS_HASH_BUFFER_LEN,
			self.get_available_memory_mb(),
			self.cpu_num,
		)
		.expect("PIBD memory parameter values must not be empty")
	}

	/// Buffer size for headers
	pub fn get_headers_buffer_len(&self) -> usize {
		Self::calc_mem_adequate_val2(
			&HEADERS_BUFFER_LEN,
			self.get_available_memory_mb(),
			self.cpu_num,
		)
		.expect("PIBD memory parameter values must not be empty")
	}

	/// Buffer size for output bitmaps
	pub fn get_bitmaps_buffer_len(&self) -> usize {
		Self::calc_mem_adequate_val2(
			&BITMAPS_BUFFER_LEN,
			self.get_available_memory_mb(),
			self.cpu_num,
		)
		.expect("PIBD memory parameter values must not be empty")
	}

	/// Buffer size for outputs
	pub fn get_segments_buffer_len(&self) -> usize {
		Self::calc_mem_adequate_val2(
			&SEGMENTS_BUFFER_LEN,
			self.get_available_memory_mb(),
			self.cpu_num,
		)
		.expect("PIBD memory parameter values must not be empty")
	}

	/// Resource-based capacity for buffered and requested blocks.
	pub fn get_blocks_buffer_size(&self) -> usize {
		Self::calc_mem_adequate_val2(
			&BLOCKS_BUFFER_LEN,
			self.get_available_memory_mb(),
			self.cpu_num,
		)
		.expect("PIBD memory parameter values must not be empty")
	}

	/// Number of simultaneous requests for blocks we should make per available peer.
	pub fn get_blocks_request_per_peer(&self) -> usize {
		self.cpu_num.saturating_mul(2).min(8)
	}

	/// Maximum body-sync tasks, including unanswered requests and buffered blocks.
	pub fn get_blocks_request_limit(&self) -> usize {
		self.get_blocks_buffer_size() / 2
	}

	/// Number of simultaneous requests for segments we should make per available peer. Note this is currently
	/// divisible by 3 to try and evenly spread requests amount the 3 main MMRs (Bitmap segments
	/// will always be requested first)
	pub fn get_segments_request_per_peer(&self) -> usize {
		self.cpu_num.saturating_mul(2).min(8)
	}

	/// Maximum number of simultaneous requests. Please note, the data will be processed in a single thread, so
	/// don't overload much
	pub fn get_segments_requests_limit(&self) -> usize {
		Self::calc_mem_adequate_val2(
			&SEGMENTS_REQUEST_LIMIT,
			self.get_available_memory_mb(),
			self.cpu_num,
		)
		.expect("PIBD memory parameter values must not be empty")
	}

	fn get_available_memory_mb(&self) -> u64 {
		let mut sys_memory_info = self.sys_memory_info.write();
		if sys_memory_info.update_time.elapsed() > Duration::from_secs(2) {
			*sys_memory_info = SysMemoryInfo::update();
		}
		sys_memory_info.available_memory_mb
	}

	fn calc_mem_adequate_val2<T: Clone>(
		vals: &[T],
		available_memory_mb: u64,
		num_cores: usize,
	) -> Result<T, &'static str> {
		if vals.is_empty() {
			return Err("PIBD memory parameter values must not be empty");
		}

		let max_idx = vals.len() - 1;
		let idx = if available_memory_mb < 500 || num_cores <= 1 {
			0
		} else if available_memory_mb < 1000 || num_cores <= 2 {
			cmp::min(1, max_idx)
		} else if available_memory_mb < 2000 {
			cmp::min(2, max_idx)
		} else {
			debug_assert!(vals.len() <= 4); // it is not true, add more ifs for memory checking
			cmp::min(3, max_idx)
		};

		Ok(vals[idx].clone())
	}
}

#[cfg(test)]
mod tests {
	use super::PibdParams;
	use mwc_crates::num_cpus;
	use mwc_crates::sysinfo::{MemoryRefreshKind, RefreshKind, System};

	#[test]
	fn calc_mem_adequate_val2_rejects_empty_values() {
		let vals: [usize; 0] = [];
		assert!(PibdParams::calc_mem_adequate_val2(&vals, 2000, 4).is_err());
	}

	#[test]
	fn single_core_uses_the_smallest_resource_limits() {
		let mut params = PibdParams::new();
		params.cpu_num = 1;
		assert_eq!(params.get_blocks_request_limit(), 7);
		assert_eq!(params.get_segments_requests_limit(), 20);
	}

	#[test]
	fn check_sys_info() {
		// Please note that we use "new_all" to ensure that all lists of
		// CPUs and processes are filled!
		let mut sys = System::new_with_specifics(
			RefreshKind::nothing().with_memory(MemoryRefreshKind::nothing().with_ram()),
		)
		.unwrap();

		sys.refresh_memory_specifics(MemoryRefreshKind::nothing().with_ram());

		println!("=> system:");
		// RAM and swap information:
		println!("total memory: {} mb", sys.total_memory() / 1024 / 1024);
		println!("used memory : {} mb", sys.used_memory() / 1024 / 1024);
		println!("free memory : {} mb", sys.free_memory() / 1024 / 1024);
		println!(
			"available memory : {} mb",
			sys.available_memory() / 1024 / 1024
		);
		//println!("total swap  : {} bytes", sys.total_swap());
		//println!("used swap   : {} bytes", sys.used_swap());
		//println!("free swap   : {} bytes", sys.free_swap());

		let num_cores = num_cpus::get();
		println!("CPU Cores   : {} cores", num_cores);
	}
}
