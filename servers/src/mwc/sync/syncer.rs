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

use crate::mwc::sync::sync_manager::SyncManager;
use crate::mwc::sync::sync_utils::SyncRequestResponses;
use mwc_chain::{self, NodeSyncStatus, SyncStatus};
use mwc_crates::chrono::Utc;
use mwc_crates::log::{debug, error, info, warn};
use mwc_p2p::{Peer, Peers};
use mwc_util::StopState;
use std::sync::Arc;
use std::thread;
use std::time;

const SYNC_LOOP_INTERVAL_MS: u64 = 200;

pub fn run_sync(
	sync_state: Arc<NodeSyncStatus>,
	peers: Arc<Peers>,
	chain: Arc<mwc_chain::Chain>,
	stop_state: Arc<StopState>,
	sync_manager: Arc<SyncManager>,
) -> std::io::Result<std::thread::JoinHandle<()>> {
	thread::Builder::new()
		.name("sync".to_string())
		.spawn(move || {
			let runner = SyncRunner::new(sync_state, peers, chain, stop_state, sync_manager);
			runner.sync_loop();
		})
}

pub struct SyncRunner {
	sync_state: Arc<NodeSyncStatus>,
	peers: Arc<Peers>,
	chain: Arc<mwc_chain::Chain>,
	stop_state: Arc<StopState>,
	sync_manager: Arc<SyncManager>,
}

impl SyncRunner {
	fn new(
		sync_state: Arc<NodeSyncStatus>,
		peers: Arc<Peers>,
		chain: Arc<mwc_chain::Chain>,
		stop_state: Arc<StopState>,
		sync_manager: Arc<SyncManager>,
	) -> SyncRunner {
		SyncRunner {
			sync_state,
			peers,
			chain,
			stop_state,
			sync_manager,
		}
	}

	fn wait_for_min_peers(&self) -> Result<(), mwc_chain::Error> {
		let timeout = self.sync_state.get_status().initial_peer_wait_timeout();
		let head = self.chain.head()?;
		let start = time::Instant::now();
		const MIN_PEERS: usize = 3;
		loop {
			if self.stop_state.is_stopped() {
				break;
			}
			// Count peers with at least our difficulty.
			let wp = self
				.peers
				.iter()
				.outbound()
				.with_difficulty(|x| x.to_num() > 0 && x >= head.total_difficulty)
				.connected()
				.count();

			debug!(
				"Waiting for at least {} peers to start sync. So far has {}",
				MIN_PEERS, wp
			);

			let remaining = timeout.saturating_sub(start.elapsed());
			if wp >= MIN_PEERS || remaining.is_zero() {
				break;
			}
			thread::sleep(remaining.min(time::Duration::from_secs(1)));
		}
		Ok(())
	}

	/// Starts the syncing loop, just spawns two threads that loop forever
	///
	/// Runtime sync errors are handled with a best-effort strategy. The sync
	/// worker intentionally logs failures and keeps running instead of returning
	/// them through the JoinHandle, so transient peer, chain, store, or compaction
	/// errors do not stop the server. Startup still reports thread spawn failure
	/// through run_sync; after that, sync_loop owns retrying and recovery.
	fn sync_loop(&self) {
		if self.stop_state.is_stopped() {
			return;
		}
		// Wait for connections reach at least MIN_PEERS
		if let Err(e) = self.wait_for_min_peers() {
			error!("wait_for_min_peers failed: {:?}", e);
		}

		// Main syncing loop
		let mut last_peer_dump = time::Instant::now();
		let mut sleep_time = SYNC_LOOP_INTERVAL_MS;
		loop {
			if self.stop_state.is_stopped() {
				break;
			}
			// Sync manager requests are the source of regular visible sync progress updates.
			thread::sleep(time::Duration::from_millis(sleep_time));
			if self.stop_state.is_stopped() {
				return;
			}

			// Onle in a while let's dump the peers. Needed to understand how network is doing
			if last_peer_dump.elapsed() > time::Duration::from_secs(60 * 20) {
				last_peer_dump = time::Instant::now();
				let peers: Vec<Arc<Peer>> = self.peers.iter().connected().into_iter().collect();
				info!("Has connected peers: {}", peers.len());
				for p in peers {
					let last_seen_seconds_ago =
						(Utc::now() - p.get_info().last_seen()).num_seconds();
					let (height, difficulty) = p.get_info().get_height_and_difficulty();
					info!(
						"Peer: {:?} {:?} H:{}  Diff:{} Cap: {} BFee: {}  Last seen (sec): {}",
						p.get_info().addr,
						p.get_info().direction,
						height,
						difficulty.to_num(),
						p.get_info().capabilities.bits(),
						p.get_info().tx_base_fee,
						last_seen_seconds_ago,
					);
				}
			}

			sleep_time = SYNC_LOOP_INTERVAL_MS;

			if let Err(error) = self.sync_manager.truncate_header_head(&self.peers, false) {
				error!("Header head truncation failed: {}", error);
				continue;
			}
			// The coordinator completes PIBD before running regular header/body sync.
			let sync_response = match self.sync_manager.sync_request(&self.peers) {
				Ok(resp) => resp,
				Err(mwc_chain::Error::Stopped) => return,
				Err(e) => {
					error!("Sync request error: {}", e);
					continue;
				}
			};
			debug!("sync_manager responded with {:?}", sync_response);

			// SyncDone clears the required capabilities.
			self.peers
				.set_required_peer_capabilities(sync_response.peers_capabilities);
			let prev_state = self.sync_state.get_status();
			match sync_response.response {
				SyncRequestResponses::WaitingForPeers => {
					info!("Waiting for the peers");
					// Only terminal shutdown can reject AwaitingPeers.
					if self
						.sync_state
						.update_status(SyncStatus::AwaitingPeers)
						.is_err()
					{
						break;
					}
					// Spend some extra time, not to flood logs
					for _ in 0..5 {
						if !self.stop_state.is_stopped() {
							thread::sleep(time::Duration::from_secs(1));
						}
					}
				}
				SyncRequestResponses::Syncing
				| SyncRequestResponses::WaitingForHeaders
				| SyncRequestResponses::WaitingForHeadersHash => {}
				SyncRequestResponses::HasMoreHeadersToApply => {
					debug!("Has more headers to apply, will continue soon");
					sleep_time = SYNC_LOOP_INTERVAL_MS;
				}
				SyncRequestResponses::SyncDone => {
					// Report the current tip on each completed outer pass. The polling
					// loop below spaces these messages about 20 seconds apart while synced.
					match self.chain.head() {
						Ok(head) => info!(
							"synchronized at {} @ {} [{}]",
							head.total_difficulty.to_num(),
							head.height,
							head.last_block_h
						),
						Err(error) => warn!(
							"Unable to read chain head for synchronization status log: {}",
							error
						),
					}
					if self.stop_state.is_stopped() {
						break;
					}

					if let Err(e) = self.chain.compact(self.stop_state.clone()) {
						if matches!(e, mwc_chain::Error::Stopped) {
							debug!("Compact chain stopped during shutdown");
							break;
						}
						error!("Compact chain is failed. Error: {}", e);
					}

					for _ in 0..20 {
						if !self.stop_state.is_stopped() {
							thread::sleep(time::Duration::from_secs(1));
							if self.stop_state.is_stopped() {
								return;
							}
							match self.sync_manager.sync_request(&self.peers) {
								Ok(response)
									if response.response == SyncRequestResponses::SyncDone => {}
								Ok(_) => break,
								Err(mwc_chain::Error::Stopped) => return,
								Err(error) => {
									info!("Sync request failed; will retry: {}", error);
									break;
								}
							}
						}
					}
				}
				response @ (SyncRequestResponses::HeadersHashReady
				| SyncRequestResponses::HeadersPibdReady
				| SyncRequestResponses::HeadersReady
				| SyncRequestResponses::StatePibdReady) => {
					debug_assert!(false);
					error!(
						"sync_manager returned internal sync response {:?}: {}",
						response, sync_response.message
					);
				}
			}

			let new_state = self.sync_state.get_status();
			if prev_state != new_state {
				info!(
					"Sync status was changed from {:?}  to  {:?}",
					prev_state, new_state
				);
			}
		}
	}
}
