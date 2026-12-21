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

//! Base types that the block chain pipeline requires.

use mwc_crates::bitflags::bitflags;
use mwc_crates::serde::{self, Deserialize, Serialize};

use crate::error::Error;
use mwc_core::core::hash::{Hash, Hashed, ZERO_HASH};
use mwc_core::core::{Block, BlockHeader};
use mwc_core::global;
use mwc_core::pow::Difficulty;
use mwc_core::ser::{self, DBReadable, DBReader, DBWriteable, DBWriter};
use mwc_crates::log::{debug, error, info};
use mwc_crates::parking_lot::RecursiveRwLock;
use mwc_crates::secp::pedersen::Commitment;
use mwc_crates::secp::Secp256k1;
use std::collections::HashSet;
use std::convert::TryFrom;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

bitflags! {
	/// Options for block validation
	#[derive(Debug, Clone, Copy, PartialEq, Eq)]
	pub struct Options: u32 {
		/// No flags
		const NONE = 0b0000_0000;
		/// Test-only bypass of Proof of Work and difficulty validation.
		/// Available only in unit tests or explicit `test-support` builds.
		#[cfg(any(test, feature = "test-support"))]
		const SKIP_POW = 0b0000_0001;
		/// Block validation on a block we mined ourselves
		const MINE = 0b0000_0100;
	}
}

/// Which chain heads an explicit reset may change.
#[derive(Debug, Clone, Copy)]
pub enum ChainHeadReset {
	/// Reset body state while preserving the selected header chain.
	Body,
	/// Truncate headers while preserving body state and rechecking the selected tip.
	Headers {
		/// Header head observed when choosing the target.
		expected_head: Hash,
	},
	/// Reset both body state and the selected header chain.
	Both,
}

/// State to discard when rebuilding a PIBD session from genesis.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PibdResetMode {
	/// Rebuild body state while retaining the validated header chain.
	Body,
	/// Rebuild both heads and remove all non-genesis headers and bodies.
	Both,
}

/// We receive 512 headers from a peer in a batch. Let's use it for planning.
pub const HEADERS_PER_BATCH: u32 = 512;
/// Distance from the tip used to decide whether to display download status.
pub const SYNC_STATUS_TIP_DISTANCE: u64 = 10;
pub(crate) const SYNC_STATUS_UPDATE_INTERVAL_MS: u64 = 200;

/// Helper for sync phases that can produce progress faster than the UI can use.
/// Using throttle to minimize unneeded updates
pub(crate) struct SyncStatusUpdateThrottle {
	start: Instant,
	next_update_ms: AtomicU64,
}

impl SyncStatusUpdateThrottle {
	pub(crate) fn new() -> SyncStatusUpdateThrottle {
		SyncStatusUpdateThrottle {
			start: Instant::now(),
			next_update_ms: AtomicU64::new(SYNC_STATUS_UPDATE_INTERVAL_MS),
		}
	}

	pub(crate) fn should_update(&self, force: bool) -> bool {
		if force {
			return true;
		}

		let elapsed_ms = u64::try_from(self.start.elapsed().as_millis()).unwrap_or(u64::MAX);
		let mut next_update_ms = self.next_update_ms.load(Ordering::Relaxed);
		loop {
			if elapsed_ms < next_update_ms {
				return false;
			}

			match self.next_update_ms.compare_exchange_weak(
				next_update_ms,
				elapsed_ms.saturating_add(SYNC_STATUS_UPDATE_INTERVAL_MS),
				Ordering::Relaxed,
				Ordering::Relaxed,
			) {
				Ok(_) => return true,
				Err(current) => next_update_ms = current,
			}
		}
	}
}

/// Progress steps for txhashset state validation before full rangeproof and
/// kernel signature checks take over.
pub const TXHASHSET_STATE_VALIDATION_STEPS: u64 = 4;

/// The txhashset state validation sub-stage currently running.
#[derive(Debug, Clone, Copy, PartialEq, Deserialize, Serialize)]
#[serde(crate = "serde")]
pub enum TxHashsetStateValidationStage {
	/// Rewinding the writeable txhashset extension to the PIBD archive header.
	Rewind,
	/// Validating internal MMR hashes and sums.
	ValidateMmrs,
	/// Validating MMR roots against the archive header.
	ValidateRoots,
	/// Validating MMR sizes against the archive header.
	ValidateSizes,
	/// Validating the txhashset kernel sums.
	ValidateKernelSums,
	/// Checking the header chain and kernel boundaries before the inclusion rules.
	ValidateKernelHeaders,
	/// Mapping output positions to block heights before indexing unspent outputs.
	MapOutputHeights,
}

impl TxHashsetStateValidationStage {
	/// Stable status name for API consumers.
	pub fn api_name(self) -> &'static str {
		match self {
			TxHashsetStateValidationStage::ValidateKernelHeaders => "validate_kernel_headers",
			TxHashsetStateValidationStage::Rewind => "rewind",
			TxHashsetStateValidationStage::ValidateMmrs => "validate_mmrs",
			TxHashsetStateValidationStage::ValidateRoots => "validate_roots",
			TxHashsetStateValidationStage::ValidateSizes => "validate_sizes",
			TxHashsetStateValidationStage::ValidateKernelSums => "validate_kernel_sums",
			TxHashsetStateValidationStage::MapOutputHeights => "map_output_heights",
		}
	}

	/// Human-readable label for local status displays.
	pub fn display_name(self) -> &'static str {
		match self {
			TxHashsetStateValidationStage::ValidateKernelHeaders => "Checking kernel boundaries",
			TxHashsetStateValidationStage::Rewind => "writeable rewind",
			TxHashsetStateValidationStage::ValidateMmrs => "MMR validation",
			TxHashsetStateValidationStage::ValidateRoots => "root validation",
			TxHashsetStateValidationStage::ValidateSizes => "size validation",
			TxHashsetStateValidationStage::ValidateKernelSums => "kernel sums",
			TxHashsetStateValidationStage::MapOutputHeights => "Mapping output heights",
		}
	}

	/// Unit name used by status displays for the progress counters.
	pub fn progress_unit(self) -> &'static str {
		match self {
			TxHashsetStateValidationStage::ValidateKernelHeaders
			| TxHashsetStateValidationStage::MapOutputHeights => "headers",
			TxHashsetStateValidationStage::ValidateMmrs => "nodes",
			TxHashsetStateValidationStage::Rewind => "blocks",
			TxHashsetStateValidationStage::ValidateKernelSums => "commitments",
			_ => "steps",
		}
	}
}

/// Various status sync can be in, whether it's fast sync or archival.
#[derive(Debug, Clone, Copy, PartialEq, Deserialize, Serialize)]
#[serde(crate = "serde")]
pub enum SyncStatus {
	/// Initial State (we do not yet know if we are/should be syncing)
	Initial,
	/// Not syncing
	NoSync,
	/// Waiting for enough suitable peers to continue synchronization.
	AwaitingPeers,
	/// Downloading block header hashes
	HeaderHashSync {
		/// total number of blocks
		completed_blocks: usize,
		/// total number of leaves required by archive header
		total_blocks: usize,
	},
	/// Downloading block headers below archive height
	HeaderSync {
		/// Header height when this download started.
		#[serde(default)]
		start_height: u64,
		/// current sync head
		current_height: u64,
		/// Height of the selected PIBD checkpoint.
		target_height: u64,
	},
	/// Performing PIBD reconstruction of txhashset
	/// If PIBD syncer determines there's not enough
	/// PIBD peers to continue, then move on to TxHashsetDownload state
	TxHashsetPibd {
		/// total number of recieved segments
		recieved_segments: usize,
		/// total number of segments required
		total_segments: usize,
	},
	/// Validating kernels history
	ValidatingKernelsHistory {
		/// number of headers for which kernel history has been checked
		headers: u64,
		/// headers total
		headers_total: u64,
	},
	/// Kernels position validation phase
	TxHashsetKernelsPosValidation {
		/// kernel position portion
		kernel_pos: u64,
		/// total kernel position
		kernel_pos_total: u64,
	},
	/// Building the output commitment to position/height index.
	TxHashsetOutputPosIndexBuild {
		/// outputs processed
		outputs: u64,
		/// outputs in total
		outputs_total: u64,
	},
	/// Building the kernel excess to position/height index.
	TxHashsetKernelPosIndexBuild {
		/// kernels processed
		kernels: u64,
		/// kernels in total
		kernels_total: u64,
	},
	/// Checking txhashset state or preparing the position indexes.
	TxHashsetStateValidation {
		/// current validation sub-stage
		stage: TxHashsetStateValidationStage,
		/// current progress within the sub-stage
		current: u64,
		/// total progress within the sub-stage
		total: u64,
	},
	/// Validating the range proofs
	TxHashsetRangeProofsValidation {
		/// range proofs validated
		rproofs: u64,
		/// range proofs in total
		rproofs_total: u64,
	},
	/// Validating the kernels
	TxHashsetKernelsValidation {
		/// kernels validated
		kernels: u64,
		/// kernels in total
		kernels_total: u64,
	},
	/// Downloading blocks on the selected header chain.
	BodySync {
		/// Body height when this download started, including resumed archive downloads.
		/// The field name is retained for API compatibility.
		archive_height: u64,
		/// current node height
		current_height: u64,
		/// Target block height, based on the median peer height during peer sync.
		highest_height: u64,
	},
	/// Shutdown
	Shutdown,
}

impl SyncStatus {
	/// The P2P admission guard also uses this ceiling outside sync.
	pub const MAX_OUTBOUND_PEERS_DURING_SYNC: u32 = 28;
	/// Startup and the fastest retries use the same connection interval.
	pub const MIN_PEER_CONNECT_INTERVAL: Duration = Duration::from_secs(10);
	/// Delay between connection checks when the node has enough peers.
	pub const REGULAR_PEER_CONNECT_INTERVAL: Duration = Duration::from_secs(60);

	/// A node exactly ten blocks behind is still downloading.
	pub fn is_near_tip(current_height: u64, target_height: u64) -> bool {
		target_height.saturating_sub(current_height) < SYNC_STATUS_TIP_DISTANCE
	}

	/// Whether normal node operations are restricted, including during startup.
	pub fn is_syncing(&self) -> bool {
		match *self {
			Self::NoSync => false,
			Self::BodySync {
				current_height,
				highest_height,
				..
			} => !Self::is_near_tip(current_height, highest_height),
			_ => true,
		}
	}

	/// Apply sync peer limits until the download explicitly finishes.
	fn uses_sync_peer_limits(&self) -> bool {
		!matches!(self, Self::Initial | Self::NoSync | Self::Shutdown)
	}

	/// Preferred outbound count. None selects the regular P2P configuration.
	pub fn preferred_outbound_peer_count(&self, context_id: u32) -> Option<u32> {
		if !self.uses_sync_peer_limits() {
			return None;
		}
		match self {
			_ if !global::is_mainnet(context_id) => Some(8),
			// Ten active body downloads and two spare outbound peers.
			Self::BodySync { .. } => Some(12),
			_ => Some(20),
		}
	}

	/// Maximum outbound count. None selects the regular P2P configuration.
	pub fn max_outbound_peer_count(&self) -> Option<u32> {
		self.uses_sync_peer_limits()
			.then_some(Self::MAX_OUTBOUND_PEERS_DURING_SYNC)
	}

	// Scale from the minimum to the regular interval, preserving whole-second scheduling.
	fn cpu_adjusted_interval(minimum: Duration, regular: Duration, cpu_usage: f64) -> Duration {
		let range = (regular - minimum).as_secs_f64();
		minimum + Duration::from_secs((range * cpu_usage.clamp(0.0, 1.0)) as u64)
	}

	/// Monitor more often during sync or when short of peers. CPU usage is in 0..=1.
	pub fn peer_monitor_interval(&self, has_enough_peers: bool, cpu_usage: f64) -> Duration {
		let regular = Duration::from_secs(60);
		if self.uses_sync_peer_limits() || !has_enough_peers {
			Self::cpu_adjusted_interval(Duration::from_secs(12), regular, cpu_usage)
		} else {
			regular
		}
	}

	/// Retry faster for two minutes after the required capabilities change.
	/// Higher CPU usage slows retries to one minute.
	pub fn peer_connect_interval(
		&self,
		since_capability_change: Option<Duration>,
		cpu_usage: f64,
	) -> Duration {
		if self.uses_sync_peer_limits()
			&& since_capability_change.is_some_and(|age| age < Duration::from_secs(120))
		{
			Self::cpu_adjusted_interval(
				Self::MIN_PEER_CONNECT_INTERVAL,
				Self::REGULAR_PEER_CONNECT_INTERVAL,
				cpu_usage,
			)
		} else {
			Self::REGULAR_PEER_CONNECT_INTERVAL
		}
	}

	/// Maximum startup wait for outbound peers with at least our chain work.
	pub fn initial_peer_wait_timeout(&self) -> Duration {
		match self {
			Self::AwaitingPeers => Duration::from_secs(30),
			_ => Duration::from_secs(3),
		}
	}

	fn is_index_build(&self) -> bool {
		matches!(
			self,
			Self::TxHashsetOutputPosIndexBuild { .. }
				| Self::TxHashsetKernelPosIndexBuild { .. }
				| Self::TxHashsetStateValidation {
					stage: TxHashsetStateValidationStage::MapOutputHeights,
					..
				}
		)
	}

	/// Whether the node is in a long txhashset/header PMMR validation phase.
	pub fn is_txhashset_validation(&self) -> bool {
		matches!(
			self,
			SyncStatus::ValidatingKernelsHistory { .. }
				| SyncStatus::TxHashsetKernelsPosValidation { .. }
				| SyncStatus::TxHashsetOutputPosIndexBuild { .. }
				| SyncStatus::TxHashsetKernelPosIndexBuild { .. }
				| SyncStatus::TxHashsetStateValidation { .. }
				| SyncStatus::TxHashsetRangeProofsValidation { .. }
				| SyncStatus::TxHashsetKernelsValidation { .. }
		)
	}
}

/// Shared synchronization status and the decision to skip further PIBD for this run.
pub struct NodeSyncStatus {
	status: RecursiveRwLock<SyncStatus>,
	pibd_is_done: AtomicBool,
	archive_mode: bool,
}

impl NodeSyncStatus {
	/// Archive nodes download blocks directly, including after a manual reset.
	pub fn new(archive_mode: bool) -> Self {
		Self {
			status: RecursiveRwLock::new(SyncStatus::Initial),
			pibd_is_done: AtomicBool::new(archive_mode),
			archive_mode,
		}
	}

	/// Return a copy without holding the lock across caller code.
	pub fn get_status(&self) -> SyncStatus {
		*self.status.read()
	}

	/// PeerSync remains available across peer loss, even while awaiting peers.
	pub fn is_state_ready(&self) -> bool {
		self.pibd_is_done.load(Ordering::Acquire)
	}

	/// A manual chain-head reset allows non-archive nodes to use PIBD again.
	pub fn reset(&self) -> Result<(), Error> {
		let mut current = self.status.write();
		if *current == SyncStatus::Shutdown {
			return Err(Error::Other("Cannot reset sync after shutdown".into()));
		}
		*current = SyncStatus::AwaitingPeers;
		self.pibd_is_done
			.store(self.archive_mode, Ordering::Release);
		drop(current);
		info!("mwc-node sync status: {:?}", SyncStatus::AwaitingPeers);
		Ok(())
	}

	/// Validate transitions under the same lock that serializes all readiness changes.
	pub fn update_status(&self, mut new_status: SyncStatus) -> Result<(), Error> {
		let mut current = self.status.write();
		// A sync request already in flight can finish during shutdown.
		if *current == SyncStatus::Shutdown {
			return Err(Error::Stopped);
		}
		let allowed = match new_status {
			SyncStatus::Initial => *current == SyncStatus::Initial,
			SyncStatus::Shutdown | SyncStatus::AwaitingPeers | SyncStatus::NoSync => true,
			// A running node follows new work in the background until it loses peers.
			SyncStatus::BodySync { .. } => *current != SyncStatus::NoSync,
			// Archive startup can build local indexes before peer discovery begins.
			status if self.archive_mode && status.is_index_build() => {
				*current == SyncStatus::Initial || current.is_index_build()
			}
			_ => !self.is_state_ready(),
		};
		if !allowed {
			let error = Error::Other(format!(
				"Invalid sync transition from {:?} to {:?}",
				*current, new_status
			));
			// Logging callbacks may read the sync status synchronously.
			drop(current);
			error!("{}", error);
			return Err(error);
		}
		// Keep the starting height only for consecutive updates of the same phase.
		match &mut new_status {
			SyncStatus::HeaderSync {
				start_height,
				current_height,
				..
			} => {
				if let SyncStatus::HeaderSync {
					start_height: old, ..
				} = *current
				{
					*start_height = old;
				}
				*start_height = (*start_height).min(*current_height);
			}
			SyncStatus::BodySync {
				archive_height,
				current_height,
				..
			} => {
				if let SyncStatus::BodySync {
					archive_height: old,
					..
				} = *current
				{
					*archive_height = old;
				}
				*archive_height = (*archive_height).min(*current_height);
			}
			_ => (),
		}
		if *current == new_status {
			return Ok(());
		}
		*current = new_status;
		if matches!(new_status, SyncStatus::NoSync | SyncStatus::BodySync { .. })
			&& !self.is_state_ready()
		{
			self.pibd_is_done.store(true, Ordering::Release);
		}
		// Logging callbacks may read the sync state synchronously.
		drop(current);
		// Sync status is needed for QT wallet sync tracking. Please keep this message as info
		info!("mwc-node sync status: {:?}", new_status);
		Ok(())
	}
}

#[cfg(test)]
mod sync_progress_tests {
	use super::{Error, NodeSyncStatus, SyncStatus};
	use std::time::Duration;

	#[test]
	fn body_sync_and_peer_sync_share_the_tip_boundary() {
		// Reaching a gap of nine allows normal operation. At ten we still need to sync.
		for (target, near_tip) in [(99, true), (109, true), (110, false), (111, false)] {
			let status = SyncStatus::BodySync {
				archive_height: 0,
				current_height: 100,
				highest_height: target,
			};
			assert_eq!(SyncStatus::is_near_tip(100, target), near_tip);
			assert_eq!(status.is_syncing(), !near_tip);
		}
	}

	#[test]
	fn peer_monitoring_depends_on_sync_status_and_available_peers() {
		let waiting = SyncStatus::AwaitingPeers;
		let running = SyncStatus::NoSync;
		assert_eq!(waiting.initial_peer_wait_timeout(), Duration::from_secs(30));
		assert_eq!(running.initial_peer_wait_timeout(), Duration::from_secs(3));

		// A shortage speeds up monitoring even after sync. A full CPU cancels the speedup.
		assert_eq!(
			running.peer_monitor_interval(true, 0.0),
			Duration::from_secs(60)
		);
		assert_eq!(
			running.peer_monitor_interval(false, 0.0),
			Duration::from_secs(12)
		);
		assert_eq!(
			waiting.peer_monitor_interval(true, 0.5),
			Duration::from_secs(36)
		);
		assert_eq!(
			waiting.peer_monitor_interval(true, 1.0),
			Duration::from_secs(60)
		);
	}

	#[test]
	fn faster_connection_retries_last_two_minutes_after_capability_change() {
		let waiting = SyncStatus::AwaitingPeers;
		let recent = Some(Duration::from_secs(119));
		let regular = Duration::from_secs(60);
		// Even late in the retry window, CPU usage alone determines the interval.
		for (cpu, seconds) in [(0.0, 10), (0.5, 35), (1.0, 60)] {
			assert_eq!(
				waiting.peer_connect_interval(recent, cpu),
				Duration::from_secs(seconds)
			);
		}
		// The regular interval applies at 120 seconds, before any change, or outside sync.
		assert_eq!(
			waiting.peer_connect_interval(Some(Duration::from_secs(120)), 0.0),
			regular
		);
		assert_eq!(waiting.peer_connect_interval(None, 0.0), regular);
		assert_eq!(
			SyncStatus::NoSync.peer_connect_interval(recent, 0.0),
			regular
		);
	}

	#[test]
	fn download_start_is_preserved_only_during_an_uninterrupted_phase() {
		let state = NodeSyncStatus::new(false);
		let headers = |height| SyncStatus::HeaderSync {
			start_height: height,
			current_height: height,
			target_height: 200,
		};
		let bodies = |height| SyncStatus::BodySync {
			archive_height: height,
			current_height: height,
			highest_height: 200,
		};
		// Consecutive header batches share the original starting height.
		state.update_status(headers(100)).unwrap();
		state.update_status(headers(150)).unwrap();
		assert!(matches!(
			state.get_status(),
			SyncStatus::HeaderSync {
				start_height: 100,
				current_height: 150,
				..
			}
		));
		// After waiting for peers, measure progress from the resumed height.
		state.update_status(SyncStatus::AwaitingPeers).unwrap();
		state.update_status(headers(160)).unwrap();
		assert_eq!(state.get_status(), headers(160));

		// Block progress starts at the applied block height and spans batches.
		state.update_status(bodies(150)).unwrap();
		state.update_status(bodies(175)).unwrap();
		assert!(matches!(
			state.get_status(),
			SyncStatus::BodySync {
				archive_height: 150,
				current_height: 175,
				..
			}
		));
		state.update_status(SyncStatus::AwaitingPeers).unwrap();
		state.update_status(bodies(180)).unwrap();
		assert_eq!(state.get_status(), bodies(180));

		// A rewind cannot leave the starting height above the current height.
		state.update_status(bodies(25)).unwrap();
		assert_eq!(state.get_status(), bodies(25));
		// Only a manual reset allows a new header download after PeerSync.
		assert!(state.update_status(headers(180)).is_err());
		assert_eq!(state.get_status(), bodies(25));
		state.reset().unwrap();
		state.update_status(headers(190)).unwrap();
		assert_eq!(state.get_status(), headers(190));
	}

	#[test]
	fn peer_loss_allows_body_sync_but_does_not_reopen_pibd() {
		let state = NodeSyncStatus::new(false);
		let download = SyncStatus::BodySync {
			archive_height: 10,
			current_height: 10,
			highest_height: 100,
		};
		let snapshot = SyncStatus::TxHashsetPibd {
			recieved_segments: 0,
			total_segments: 100,
		};
		// A higher advertised target alone cannot restart a running node.
		state.update_status(SyncStatus::NoSync).unwrap();
		assert!(state.update_status(download).is_err());
		assert!(state.update_status(snapshot).is_err());
		assert_eq!(state.get_status(), SyncStatus::NoSync);

		// Losing peers allows catch-up, retaining the validated state.
		state.update_status(SyncStatus::AwaitingPeers).unwrap();
		assert!(state.is_state_ready());
		assert!(state.update_status(snapshot).is_err());
		state.update_status(download).unwrap();
		assert!(state.is_state_ready());
		state.reset().unwrap();
		assert!(!state.is_state_ready());
		assert_eq!(state.get_status(), SyncStatus::AwaitingPeers);
		state.update_status(snapshot).unwrap();
	}

	#[test]
	fn archive_startup_can_build_indexes_but_reset_still_skips_pibd() {
		let state = NodeSyncStatus::new(true);
		let mapping = SyncStatus::TxHashsetStateValidation {
			stage: super::TxHashsetStateValidationStage::MapOutputHeights,
			current: 1,
			total: 2,
		};
		state.update_status(mapping).unwrap();
		state
			.update_status(SyncStatus::TxHashsetOutputPosIndexBuild {
				outputs: 0,
				outputs_total: 1,
			})
			.unwrap();
		let index = SyncStatus::TxHashsetKernelPosIndexBuild {
			kernels: 0,
			kernels_total: 1,
		};
		state.update_status(index).unwrap();
		state.update_status(SyncStatus::AwaitingPeers).unwrap();
		assert!(state.is_state_ready());
		state.update_status(SyncStatus::NoSync).unwrap();
		state.reset().unwrap();
		assert!(state.is_state_ready());
		assert!(state.update_status(index).is_err());
		assert!(state.update_status(mapping).is_err());
		assert!(state
			.update_status(SyncStatus::HeaderSync {
				start_height: 0,
				current_height: 0,
				target_height: 100,
			})
			.is_err());
	}

	#[test]
	fn shutdown_rejects_late_updates_and_manual_reset() {
		let state = NodeSyncStatus::new(false);
		state.update_status(SyncStatus::Shutdown).unwrap();
		for status in [SyncStatus::NoSync, SyncStatus::AwaitingPeers] {
			assert!(matches!(state.update_status(status), Err(Error::Stopped)));
		}
		assert!(state.reset().is_err());
		assert_eq!(state.get_status(), SyncStatus::Shutdown);
		assert!(!state.is_state_ready());
	}
}

/// A helper for the various txhashset MMR roots.
#[derive(Debug)]
pub struct TxHashSetRoots {
	/// Output roots
	pub output_root: Hash,
	/// Output mmr size
	pub output_mmr_size: u64,
	/// Range Proof root
	pub rproof_root: Hash,
	/// Range Proof mmr size
	pub rproof_mmr_size: u64,
	/// Kernel root
	pub kernel_root: Hash,
	/// Kernel mmr size
	pub kernel_mmr_size: u64,
}

impl TxHashSetRoots {
	/// Validate roots against the provided block header.
	pub fn validate(&self, header: &BlockHeader) -> Result<(), Error> {
		let validate_info = self.get_validate_info_str(header)?;
		debug!("{}", validate_info);

		if header.output_root != self.output_root {
			Err(Error::InvalidRoot(format!(
				"Failed Output root validation. {}",
				validate_info
			)))
		} else if header.range_proof_root != self.rproof_root {
			Err(Error::InvalidRoot(format!(
				"Failed Range Proof root validation. {}",
				validate_info
			)))
		} else if header.kernel_root != self.kernel_root {
			Err(Error::InvalidRoot(format!(
				"Failed Kernel root validation. {}",
				validate_info
			)))
		} else {
			Ok(())
		}
	}

	fn get_validate_info_str(&self, header: &BlockHeader) -> Result<String, Error> {
		Ok(format!(
			"Validating at height {}. Output MMR size: {}  Kernel MMR size: {}  .validate roots: {} at {}, Outputs roots {} vs. {}, sz {} vs {}, Range Proof roots {} vs {}, sz {} vs {}, Kernel Roots {} vs {}, sz {} vs {}",
			header.height,
			header.output_mmr_size,
			header.kernel_mmr_size,
			header.hash(header.pow.proof.context_id)?,
			header.height,
			header.output_root,
			self.output_root,
			header.output_mmr_size,
			self.output_mmr_size,
			header.range_proof_root,
			self.rproof_root,
			header.output_mmr_size,
			self.rproof_mmr_size,
			header.kernel_root,
			self.kernel_root,
			header.kernel_mmr_size,
			self.kernel_mmr_size,
		))
	}
}

/// Minimal struct representing a known MMR position and associated block height.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct CommitPos {
	/// MMR position
	pub pos: u64,
	/// Block height
	pub height: u64,
}

impl CommitPos {
	const DB_VERSION: u8 = 1;
}

impl DBReadable for CommitPos {
	fn read_db<R: DBReader>(reader: &mut R) -> Result<CommitPos, ser::Error> {
		reader.expect_u8(Self::DB_VERSION)?;
		let pos = reader.read_u64()?;
		let height = reader.read_u64()?;
		Ok(CommitPos { pos, height })
	}
}

impl DBWriteable for CommitPos {
	fn write_db<W: DBWriter>(&self, writer: &mut W) -> Result<(), ser::Error> {
		writer.write_u8(Self::DB_VERSION)?;
		writer.write_u64(self.pos)?;
		writer.write_u64(self.height)?;
		Ok(())
	}
}

/// A commitment paired with the exact output occurrence consumed by a block.
///
/// Unlike `CommitPos`, this is specifically a per-block spent-input cache entry.
/// Keeping the association explicit avoids relying on block input order, which
/// can change when inputs are converted between protocol representations.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct SpentOutput {
	/// Commitment of the output consumed by the block.
	pub commitment: Commitment,
	/// Exact output PMMR position and creation height.
	pub position: CommitPos,
}

impl SpentOutput {
	const DB_VERSION: u8 = 1;
}

impl DBReadable for SpentOutput {
	fn read_db<R: DBReader>(reader: &mut R) -> Result<SpentOutput, ser::Error> {
		reader.expect_u8(Self::DB_VERSION)?;
		Ok(SpentOutput {
			commitment: Commitment::read_db(reader)?,
			position: CommitPos::read_db(reader)?,
		})
	}
}

impl DBWriteable for SpentOutput {
	fn write_db<W: DBWriter>(&self, writer: &mut W) -> Result<(), ser::Error> {
		writer.write_u8(Self::DB_VERSION)?;
		self.commitment.write_db(writer)?;
		self.position.write_db(writer)
	}
}

/// Minimal struct representing a known kernel MMR position and associated block height.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct KernelPos {
	/// Kernel MMR position
	pub pos: u64,
	/// Block height
	pub height: u64,
}

impl KernelPos {
	const DB_VERSION: u8 = 1;
}

impl DBReadable for KernelPos {
	fn read_db<R: DBReader>(reader: &mut R) -> Result<KernelPos, ser::Error> {
		reader.expect_u8(Self::DB_VERSION)?;
		let pos = reader.read_u64()?;
		let height = reader.read_u64()?;
		Ok(KernelPos { pos, height })
	}
}

impl DBWriteable for KernelPos {
	fn write_db<W: DBWriter>(&self, writer: &mut W) -> Result<(), ser::Error> {
		writer.write_u8(Self::DB_VERSION)?;
		writer.write_u64(self.pos)?;
		writer.write_u64(self.height)?;
		Ok(())
	}
}

/// Minimal struct representing a block header hash and height
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct HashHeight {
	/// hasher
	pub hash: Hash,
	/// Block height
	pub height: u64,
}

impl DBReadable for HashHeight {
	fn read_db<R: DBReader>(reader: &mut R) -> Result<HashHeight, ser::Error> {
		let hash = Hash::read_db(reader)?;
		let height = reader.read_u64()?;

		Ok(HashHeight { hash, height })
	}
}

impl DBWriteable for HashHeight {
	fn write_db<W: DBWriter>(&self, writer: &mut W) -> Result<(), ser::Error> {
		self.hash.write_db(writer)?;
		writer.write_u64(self.height)?;
		Ok(())
	}
}

/// A retained block's exact spend of one output occurrence.
///
/// Commitments may be recreated after they are spent and the same commitment
/// may also be spent on competing forks. The spending block therefore
/// identifies the record, while `spent_output` disambiguates the precise PMMR
/// occurrence consumed by that block.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct SpentCommitmentRecord {
	/// Block that spent the output occurrence.
	pub spending_block: HashHeight,
	/// Exact output PMMR position and creation height consumed by the block.
	pub spent_output: CommitPos,
}

impl SpentCommitmentRecord {
	const DB_VERSION: u8 = 1;
}

impl DBReadable for SpentCommitmentRecord {
	fn read_db<R: DBReader>(reader: &mut R) -> Result<SpentCommitmentRecord, ser::Error> {
		reader.expect_u8(Self::DB_VERSION)?;
		Ok(SpentCommitmentRecord {
			spending_block: HashHeight::read_db(reader)?,
			spent_output: CommitPos::read_db(reader)?,
		})
	}
}

impl DBWriteable for SpentCommitmentRecord {
	fn write_db<W: DBWriter>(&self, writer: &mut W) -> Result<(), ser::Error> {
		writer.write_u8(Self::DB_VERSION)?;
		self.spending_block.write_db(writer)?;
		self.spent_output.write_db(writer)?;
		Ok(())
	}
}

/// The tip of a fork. A handle to the fork ancestry from its leaf in the
/// blockchain tree. References the max height and the latest and previous
/// blocks
/// for convenience and the total difficulty.
#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq)]
#[serde(crate = "serde")]
pub struct Tip {
	/// Height of the tip (max height of the fork)
	pub height: u64,
	/// Last block pushed to the fork
	pub last_block_h: Hash,
	/// Previous block
	pub prev_block_h: Hash,
	/// Total difficulty accumulated on that fork
	pub total_difficulty: Difficulty,
}

impl Tip {
	const DB_VERSION: u8 = 1;

	/// Creates a new tip based on provided header, propagating hash errors.
	pub fn try_from_header(header: &BlockHeader) -> Result<Tip, Error> {
		Ok(Tip {
			height: header.height,
			last_block_h: header.hash(header.pow.proof.context_id)?,
			prev_block_h: header.prev_hash,
			total_difficulty: header.total_difficulty(),
		})
	}
}

impl Hashed for Tip {
	/// The hash of the underlying block.
	fn hash(&self, _context_id: u32) -> Result<Hash, std::io::Error> {
		Ok(self.last_block_h)
	}
}

impl Default for Tip {
	fn default() -> Self {
		Tip {
			height: 0,
			last_block_h: ZERO_HASH,
			prev_block_h: ZERO_HASH,
			total_difficulty: Difficulty::min(),
		}
	}
}

/// Serialization of a tip, required to save to datastore.
impl ser::DBWriteable for Tip {
	fn write_db<W: ser::DBWriter>(&self, writer: &mut W) -> Result<(), ser::Error> {
		writer.write_u8(Self::DB_VERSION)?;
		writer.write_u64(self.height)?;
		writer.write_fixed_bytes(&self.last_block_h)?;
		writer.write_fixed_bytes(&self.prev_block_h)?;
		self.total_difficulty.write_db(writer)
	}
}

impl ser::DBReadable for Tip {
	fn read_db<R: ser::DBReader>(reader: &mut R) -> Result<Tip, ser::Error> {
		reader.expect_u8(Self::DB_VERSION)?;
		let height = reader.read_u64()?;
		let last = Hash::read_db(reader)?;
		let prev = Hash::read_db(reader)?;
		let diff = Difficulty::read_db(reader)?;
		Ok(Tip {
			height: height,
			last_block_h: last,
			prev_block_h: prev,
			total_difficulty: diff,
		})
	}
}

/// Bridge between the chain pipeline and the rest of the system. Handles
/// downstream processing of valid blocks by the rest of the system, most
/// importantly the broadcasting of blocks to our peers.
pub trait ChainAdapter {
	/// The blockchain pipeline has accepted this block as valid and added
	/// it to our chain. All blocks in a batch share the final committed
	/// `body_head`, even when several blocks advanced the tip in sequence.
	fn block_accepted(
		&self,
		secp: &mut Secp256k1,
		block: &Block,
		status: BlockStatus,
		body_head: Tip,
	);

	/// A sourced block reached a terminal processing error. Called after PMMR
	/// locks are released; the adapter must
	/// distinguish invalid remote data from local failures before penalizing peers.
	/// The full body preserves its header and input identity for sync bookkeeping.
	/// Source peers are strings to avoid coupling chain internals to P2P types.
	fn block_rejected(&self, _block: &Block, _source_peers: &HashSet<String>, _err: &Error) {}
}

/// Dummy adapter used as a placeholder for real implementations
pub struct NoopAdapter {}

impl ChainAdapter for NoopAdapter {
	fn block_accepted(
		&self,
		_secp: &mut Secp256k1,
		_b: &Block,
		_status: BlockStatus,
		_body_head: Tip,
	) {
	}
}

/// Status of an accepted block.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum BlockStatus {
	/// Block is the "next" block, updating the chain head.
	Next {
		/// Previous block (previous chain head).
		prev: Tip,
	},
	/// Block does not update the chain head and is a fork.
	Fork {
		/// Previous block on this fork.
		prev: Tip,
		/// Current chain head.
		head: Tip,
		/// Fork point for rewind.
		fork_point: Tip,
	},
	/// Block updates the chain head via a (potentially disruptive) "reorg".
	/// Previous block was not our previous chain head.
	Reorg {
		/// Previous block on this fork.
		prev: Tip,
		/// Previous chain head.
		prev_head: Tip,
		/// Fork point for rewind.
		fork_point: Tip,
	},
}

impl BlockStatus {
	/// Is this the "next" block?
	pub fn is_next(&self) -> bool {
		match *self {
			BlockStatus::Next { .. } => true,
			_ => false,
		}
	}

	/// Is this block a "reorg"?
	pub fn is_reorg(&self) -> bool {
		match *self {
			BlockStatus::Reorg { .. } => true,
			_ => false,
		}
	}
}
