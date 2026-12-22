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

#[cfg(test)]
use super::sync_utils::TestPeerStatus;
use crate::mwc::sync::sync_utils;
use crate::mwc::sync::sync_utils::{CachedResponse, SyncRequestResponses, SyncResponse};
use mwc_chain::pibd_params::PibdParams;
use mwc_chain::txhashset::{HeaderHashesDesegmenter, ValidatedHeaderHashesSegment};
use mwc_chain::{self, pibd_params, NodeSyncStatus, SyncStatus};
use mwc_chain::{Chain, Error};
use mwc_core::core::hash::Hash;
use mwc_core::core::hash::Hashed;
use mwc_core::core::{Segment, SegmentIdentifier};
use mwc_core::global::PibdArchive;
use mwc_crates::log::{error, info, warn};
use mwc_crates::parking_lot::RecursiveRwLock;
use mwc_crates::rand;
use mwc_crates::rand::prelude::IteratorRandom;
use mwc_p2p::{self, Capabilities, Peer, PeerAddr, RequestType};

use std::cmp;
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::{Arc, Weak};
use std::time::{Duration, Instant};

const MIN_HEADERS_HASH_ROOT_RESPONSES: usize = 2;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum HeadersPibdRootSelection {
	Selected(Hash),
	NeedMoreResponses { responses: usize },
	NoQuorum { responses: usize, best_count: usize },
}

#[derive(Clone)]
struct PibdArchiveHeightCachedResponse {
	target_archive_height: u64,
	response: SyncResponse,
}

/// Headers Hash Sync is needed for Fast Headers synchronization
pub enum HeadersPibdHashResponseStatus {
	Accepted,
	Ignored,
	Rejected(String),
}

pub struct HeadersPibdHashSync {
	chain: Arc<Chain>,
	// The headers sync data
	headers_hash_desegmenter: Option<Arc<RecursiveRwLock<HeaderHashesDesegmenter>>>,

	// sync tracking
	target_archive_height: u64,
	requested_headers_hash_from: HashMap<PeerAddr, (Instant, Weak<Peer>)>,
	responded_headers_hash_from: HashMap<PeerAddr, (Hash, Instant)>,
	// One bounded window owns both unanswered requests and authenticated responses.
	tasks: VecDeque<HeaderHashTask>,
	// pibd ready archive height for quick response during waiting time intervals
	pibd_headers_are_loaded: RecursiveRwLock<Option<u64>>,

	cached_response: RecursiveRwLock<Option<CachedResponse<PibdArchiveHeightCachedResponse>>>,
	pibd_params: Arc<PibdParams>,
}

struct HeaderHashTask {
	id: SegmentIdentifier,
	request: Option<HeaderHashRequest>,
	received: Option<ReceivedHeaderHashes>,
}

struct HeaderHashRequest {
	peer: PeerAddr,
	supplier: Weak<Peer>,
	expires_at: Instant,
}

struct ReceivedHeaderHashes {
	segment: ValidatedHeaderHashesSegment,
	peer: PeerAddr,
	supplier: Weak<Peer>,
}

/// A point-in-time view of the header-hash sync state for HeaderPibdSync.
///
/// SyncManager builds this while holding the outer HeadersPibdHashSync RecursiveRwLock,
/// then drops that guard before HeaderPibdSync applies cached headers, schedules
/// requests, or sends network messages. The desegmenter is shared separately
/// through its own Arc<RecursiveRwLock<_>>, so callers only lock the desegmenter when
/// they actually need desegmenter state.
#[derive(Clone)]
pub struct HeadersPibdHashSyncSnapshot {
	pub agreed_peers: HashSet<PeerAddr>,
	pub target_archive_height: u64,
	pub pibd_headers_are_loaded: bool,
	pub headers_hash_desegmenter: Option<Arc<RecursiveRwLock<HeaderHashesDesegmenter>>>,
}

impl HeadersPibdHashSyncSnapshot {
	pub fn is_complete(&self) -> bool {
		self.headers_hash_desegmenter
			.as_ref()
			.map_or(false, |desegmenter| desegmenter.read().is_complete())
	}
}

impl HeadersPibdHashSync {
	pub(super) fn clear_peer_requests(&mut self, peer: &PeerAddr) {
		self.requested_headers_hash_from.remove(peer);
		for task in &mut self.tasks {
			if task
				.request
				.as_ref()
				.is_some_and(|request| request.peer == *peer)
			{
				task.request = None;
			}
		}
	}

	pub fn new(chain: Arc<Chain>) -> HeadersPibdHashSync {
		HeadersPibdHashSync {
			pibd_params: chain.get_pibd_params().clone(),
			chain: chain.clone(),
			headers_hash_desegmenter: None,
			target_archive_height: 0,
			requested_headers_hash_from: HashMap::new(),
			responded_headers_hash_from: HashMap::new(),
			tasks: VecDeque::new(),
			pibd_headers_are_loaded: RecursiveRwLock::new(None),
			cached_response: RecursiveRwLock::new(None),
		}
	}

	pub fn is_pibd_headers_are_loaded(&self, target_archive_height: u64) -> bool {
		self.pibd_headers_are_loaded
			.read()
			.map_or(false, |loaded_archive_height| {
				loaded_archive_height == target_archive_height
			})
	}

	pub fn snapshot_for_best_height(&self, best_height: u64) -> HeadersPibdHashSyncSnapshot {
		let target_archive_height =
			PibdArchive::Current.height(self.chain.get_context_id(), best_height);
		let agreed_peers = self
			.headers_hash_desegmenter
			.as_ref()
			.map(|desegmenter| {
				let root = *desegmenter.read().get_headers_root_hash();
				self.responded_headers_hash_from
					.keys()
					.filter(|peer| self.agrees_on_headers_root(peer, root))
					.cloned()
					.collect()
			})
			.unwrap_or_default();
		HeadersPibdHashSyncSnapshot {
			agreed_peers,
			target_archive_height: self.target_archive_height,
			pibd_headers_are_loaded: self.is_pibd_headers_are_loaded(target_archive_height),
			headers_hash_desegmenter: self.headers_hash_desegmenter.clone(),
		}
	}

	pub fn reset(&mut self) {
		self.headers_hash_desegmenter = None;
		self.target_archive_height = 0;
		self.requested_headers_hash_from.clear();
		self.responded_headers_hash_from.clear();
		self.tasks.clear();
		*self.pibd_headers_are_loaded.write() = None;
		*self.cached_response.write() = None;
	}

	pub fn get_headers_hash_desegmenter(
		&self,
	) -> Option<Arc<RecursiveRwLock<HeaderHashesDesegmenter>>> {
		self.headers_hash_desegmenter.clone()
	}

	fn select_headers_root<'a>(
		root_hashes: impl Iterator<Item = &'a Hash>,
		required_responses: usize,
	) -> HeadersPibdRootSelection {
		match sync_utils::select_quorum(
			root_hashes.copied(),
			required_responses,
			MIN_HEADERS_HASH_ROOT_RESPONSES,
			|root_hash| *root_hash,
		) {
			sync_utils::QuorumSelection::Selected {
				value: root_hash, ..
			} => HeadersPibdRootSelection::Selected(root_hash),
			sync_utils::QuorumSelection::NeedMoreResponses { responses } => {
				HeadersPibdRootSelection::NeedMoreResponses { responses }
			}
			sync_utils::QuorumSelection::NoQuorum {
				responses,
				best_count,
			} => HeadersPibdRootSelection::NoQuorum {
				responses,
				best_count,
			},
		}
	}

	fn required_root_responses(peer_count: usize) -> usize {
		cmp::max(MIN_HEADERS_HASH_ROOT_RESPONSES, peer_count / 2 + 1)
	}

	fn select_headers_root_from_peers(
		&self,
		headers_hash_peers: &[Arc<Peer>],
		required_responses: usize,
	) -> HeadersPibdRootSelection {
		Self::select_headers_root(
			headers_hash_peers.iter().filter_map(|peer| {
				self.responded_headers_hash_from
					.get(&peer.get_info().addr)
					.map(|(hash, _)| hash)
			}),
			required_responses,
		)
	}

	fn agrees_on_headers_root(&self, peer: &PeerAddr, root: Hash) -> bool {
		self.responded_headers_hash_from
			.get(peer)
			.is_some_and(|(hash, _)| *hash == root)
	}

	fn peers_for_headers_root(
		&self,
		headers_hash_peers: &[Arc<Peer>],
		root_hash: Hash,
	) -> Vec<Arc<Peer>> {
		headers_hash_peers
			.iter()
			.filter(|peer| self.agrees_on_headers_root(&peer.get_info().addr, root_hash))
			.cloned()
			.collect()
	}

	fn can_request_headers_root_from_peer(&self, peer: &Arc<Peer>) -> bool {
		let addr = &peer.get_info().addr;
		!self.requested_headers_hash_from.contains_key(addr)
			&& !self.responded_headers_hash_from.contains_key(addr)
	}

	fn has_requestable_headers_root_peer(&self, headers_hash_peers: &[Arc<Peer>]) -> bool {
		headers_hash_peers
			.iter()
			.any(|peer| self.can_request_headers_root_from_peer(peer))
	}

	fn request_headers_root_from_peer(&mut self, peer: &Arc<Peer>, archive_height: u64) -> bool {
		match peer.send_start_headers_hash_sync_request(archive_height) {
			Ok(()) => {
				self.requested_headers_hash_from.insert(
					peer.get_info().addr.clone(),
					(Instant::now(), Arc::downgrade(peer)),
				);
				true
			}
			Err(e) => {
				let msg = format!(
					"Failed to send headers hash root request to {} for archive height {}, Error: {}",
					peer.get_info().addr, archive_height, e
				);
				info!("{}", msg);
				peer.report_event(mwc_p2p::EventType::NoResponse(msg));
				false
			}
		}
	}

	fn reset_selected_headers_root(&mut self) {
		self.headers_hash_desegmenter = None;
		self.tasks.clear();
	}

	// Reset data related to the commited to headres hash data. At this point all headers was found
	// and downloaded, so no commitments are expected
	pub fn reset_hash_data(&mut self) {
		self.requested_headers_hash_from.clear();
		self.responded_headers_hash_from.clear();
	}

	// Keep the completed hashes while replacements answer. Only reopen the
	// election if a different root has a quorum and a usable header supplier.
	pub(super) fn reconsider_unavailable_root(&mut self, peers: &Arc<mwc_p2p::Peers>) {
		let Some(selected) = self.headers_hash_desegmenter.as_ref() else {
			return;
		};
		let current = *selected.read().get_headers_root_hash();
		let voters = sync_utils::get_qualify_peers(
			peers,
			self.target_archive_height,
			Capabilities::HEADERS_HASH,
		);
		let required = Self::required_root_responses(voters.len());
		let HeadersPibdRootSelection::Selected(next) =
			self.select_headers_root_from_peers(&voters, required)
		else {
			return;
		};
		let has_supplier = |root| {
			voters.iter().any(|peer| {
				let info = peer.get_info();
				info.capabilities.contains(Capabilities::HEADER_HIST)
					&& self.agrees_on_headers_root(&info.addr, root)
			})
		};
		if next != current && !has_supplier(current) && has_supplier(next) {
			// Retain the votes for the normal election on the next sync pass.
			self.reset_selected_headers_root();
		}
	}

	// Lightweight request processing for non active case. Immutable method
	pub fn request_pre(&self, best_height: u64) -> Result<Option<SyncResponse>, Error> {
		// Sending headers hash request to all peers that has the same archive height...
		let target_archive_height =
			PibdArchive::Current.height(self.chain.get_context_id(), best_height);

		{
			let mut loaded_archive_height = self.pibd_headers_are_loaded.write();
			if loaded_archive_height.map_or(false, |loaded| loaded != target_archive_height) {
				*loaded_archive_height = None;
			}
		}

		let cached_response = self.cached_response.read().clone();
		if let Some(cached_response) = cached_response {
			if !cached_response.is_expired() {
				let cached_response = cached_response.to_response();
				if cached_response.target_archive_height == target_archive_height {
					return Ok(Some(cached_response.response));
				}
			}
			*self.cached_response.write() = None;
		}

		let tip = self.chain.header_head()?;
		if tip.height >= target_archive_height {
			*self.pibd_headers_are_loaded.write() = Some(target_archive_height);
			let resp = SyncResponse::new(
				SyncRequestResponses::HeadersPibdReady,
				Capabilities::HEADERS_HASH,
				format!(
					"tip.height: {} >= target_archive_height: {}",
					tip.height, target_archive_height
				),
			);
			*self.cached_response.write() = Some(CachedResponse::new(
				PibdArchiveHeightCachedResponse {
					target_archive_height,
					response: resp.clone(),
				},
				Duration::from_secs(60),
			)?);
			return Ok(Some(resp));
		}
		*self.pibd_headers_are_loaded.write() = None;
		Ok(None)
	}

	// Full processing, Mutable method
	pub fn request_impl(
		&mut self,
		peers: &Arc<mwc_p2p::Peers>,
		sync_state: &NodeSyncStatus,
		best_height: u64,
	) -> Result<SyncResponse, Error> {
		let context_id = self.chain.get_context_id();
		let target_archive_height = PibdArchive::Current.height(context_id, best_height);
		let request_timeout = Duration::from_secs(pibd_params::SYNC_REQUESTS_TIMEOUT_SECS as u64);

		if self.target_archive_height != target_archive_height {
			// A new archive target discards its old commitments and task window.
			self.reset();
			self.target_archive_height = target_archive_height;
		}

		self.requested_headers_hash_from
			.retain(|_, (req_time, supplier)| {
				let Some(supplier) = supplier.upgrade().filter(|peer| peer.is_connected()) else {
					return false;
				};
				if req_time.elapsed() > request_timeout {
					supplier.report_event(mwc_p2p::EventType::NoResponse("header hashes".into()));
					return false;
				}
				true
			});

		if self.headers_hash_desegmenter.is_none() {
			let headers_hash_peers = sync_utils::get_qualify_peers(
				peers,
				self.target_archive_height,
				Capabilities::HEADERS_HASH,
			);
			if headers_hash_peers.is_empty() {
				return Ok(SyncResponse::new(
					SyncRequestResponses::WaitingForPeers,
					Capabilities::HEADERS_HASH,
					"No outbound peers with HEADERS_HASH capability".into(),
				));
			}

			// Let's check if there are enough responses got from the peers, or first/last response was done for a while ago
			let mut first_response = Instant::now();
			for (_, (_, time)) in &self.responded_headers_hash_from {
				if *time < first_response {
					first_response = *time;
				}
			}
			let root_selection_timeout =
				Duration::from_secs((pibd_params::SYNC_REQUESTS_TIMEOUT_SECS / 2) as u64);

			if !self.responded_headers_hash_from.is_empty()
				&& ((self.responded_headers_hash_from.len()
					>= self.requested_headers_hash_from.len()
					&& self.responded_headers_hash_from.len() > 1)
					|| first_response.elapsed() > root_selection_timeout)
			{
				let required_responses = Self::required_root_responses(headers_hash_peers.len());
				match self.select_headers_root_from_peers(&headers_hash_peers, required_responses) {
					HeadersPibdRootSelection::Selected(best_root_hash) => {
						let genesis_hash = self.chain.genesis().hash(context_id)?;
						let desegmenter = match HeaderHashesDesegmenter::new(
							context_id,
							genesis_hash,
							target_archive_height,
							best_root_hash,
						) {
							Ok(desegmenter) => desegmenter,
							Err(e) if e.is_bad_data() => {
								let response_peers = self
									.peers_for_headers_root(&headers_hash_peers, best_root_hash);
								let msg = format!(
									"Invalid headers hash root selection at archive height {}, root {}: {}",
									target_archive_height, best_root_hash, e
								);
								warn!("{}", msg);
								for peer in &response_peers {
									peer.report_event(mwc_p2p::EventType::Error(msg.clone()));
								}
								self.reset_hash_data();
								return Ok(SyncResponse::new(
									SyncRequestResponses::WaitingForPeers,
									Capabilities::HEADERS_HASH,
									msg,
								));
							}
							Err(e) => return Err(e),
						};
						let segment_num = desegmenter.get_segments_total();
						self.headers_hash_desegmenter =
							Some(Arc::new(RecursiveRwLock::new(desegmenter)));
						sync_state.update_status(SyncStatus::HeaderHashSync {
							completed_blocks: 0,
							total_blocks: segment_num,
						})?;
						// Headers desegmenter is ready - let's retry and request some headers
						return self.request_impl(peers, sync_state, best_height);
					}
					HeadersPibdRootSelection::NeedMoreResponses { responses } => {
						if self.requested_headers_hash_from.is_empty()
							&& !self.has_requestable_headers_root_peer(&headers_hash_peers)
						{
							return Ok(SyncResponse::new(
								SyncRequestResponses::WaitingForPeers,
								Capabilities::HEADERS_HASH,
								format!(
									"Need more headers hash root responses. Has peers: {}, responses: {}, required: {}",
									headers_hash_peers.len(),
									responses,
									required_responses
								),
							));
						}
					}
					HeadersPibdRootSelection::NoQuorum {
						responses,
						best_count,
					} => {
						if self.requested_headers_hash_from.is_empty()
							&& !self.has_requestable_headers_root_peer(&headers_hash_peers)
						{
							let msg = format!(
								"No quorum for headers hash root at archive height {}. Has peers: {}, responses: {}, best root responses: {}, required: {}",
								target_archive_height,
								headers_hash_peers.len(),
								responses,
								best_count,
								required_responses
							);
							warn!("{}", msg);
							// NoQuorum does not prove which returned root is wrong. The
							// error reports below are a peer-election penalty: peers that
							// repeatedly fail to agree are eventually banned by peer cleanup.
							for peer in headers_hash_peers.iter().filter(|peer| {
								self.responded_headers_hash_from
									.contains_key(&peer.get_info().addr)
							}) {
								peer.report_event(mwc_p2p::EventType::Error(msg.clone()));
							}
							self.reset_hash_data();
							return Ok(SyncResponse::new(
								SyncRequestResponses::WaitingForPeers,
								Capabilities::HEADERS_HASH,
								msg,
							));
						}
					}
				}
			}

			if self.responded_headers_hash_from.is_empty() {
				sync_state.update_status(SyncStatus::HeaderHashSync {
					completed_blocks: 0,
					total_blocks: 1,
				})?;
			}

			// Requestiong more hashes...
			let mut request_failures = 0;
			for peer in &headers_hash_peers {
				if self.can_request_headers_root_from_peer(peer) {
					if !self.request_headers_root_from_peer(peer, target_archive_height) {
						request_failures += 1;
					}
				}
			}
			if self.requested_headers_hash_from.is_empty() && request_failures > 0 {
				return Ok(SyncResponse::new(
					SyncRequestResponses::WaitingForPeers,
					Capabilities::HEADERS_HASH,
					format!(
						"Unable to send headers hash root requests. Has peers: {}, failures: {}",
						headers_hash_peers.len(),
						request_failures
					),
				));
			}
			if self.requested_headers_hash_from.is_empty()
				&& !self.has_requestable_headers_root_peer(&headers_hash_peers)
			{
				return Ok(SyncResponse::new(
					SyncRequestResponses::WaitingForPeers,
					Capabilities::HEADERS_HASH,
					format!(
						"No requestable headers hash root peers. Has peers: {}",
						headers_hash_peers.len()
					),
				));
			}
			return Ok(SyncResponse::new(
				SyncRequestResponses::Syncing,
				Capabilities::HEADERS_HASH,
				format!(
					"Has peers: {}, Waiting root hash responses: {}",
					headers_hash_peers.len(),
					self.requested_headers_hash_from.len()
				),
			));
		}

		debug_assert!(self.headers_hash_desegmenter.is_some());
		debug_assert!(self.target_archive_height > 0);

		// Headers hashes are here, we can go forward and request some headers.
		let headers_hash_desegmenter =
			self.headers_hash_desegmenter
				.as_ref()
				.cloned()
				.ok_or(Error::Other(
					"internal error, headers_hash_desegmenter is empty".to_string(),
				))?;

		let headers_hash_peers = sync_utils::get_qualify_peers(
			peers,
			self.target_archive_height,
			Capabilities::HEADERS_HASH,
		);
		// Keep discovering suppliers while the checkpoint headers are downloading.
		let mut request_failures = 0;
		for peer in &headers_hash_peers {
			if self.can_request_headers_root_from_peer(peer) {
				if !self.request_headers_root_from_peer(peer, self.target_archive_height) {
					request_failures += 1;
				}
			}
		}

		self.apply_ready_tasks(&mut headers_hash_desegmenter.write())?;
		if headers_hash_desegmenter.read().is_complete() {
			// Continue root discovery on later passes so new agreed peers can
			// participate in the following checkpoint-header download.
			return Ok(SyncResponse::new(
				SyncRequestResponses::HeadersHashReady,
				Capabilities::HEADERS_HASH,
				"Checkpoint hashes are ready".into(),
			));
		}

		let headers_root_hash = {
			let desegmenter = headers_hash_desegmenter.read();
			self.fill_tasks(&desegmenter)?;
			let buffered = self
				.tasks
				.iter()
				.filter(|task| task.received.is_some())
				.count();
			sync_state.update_status(SyncStatus::HeaderHashSync {
				completed_blocks: desegmenter
					.get_segments_applied()
					.saturating_add(buffered)
					.min(desegmenter.get_segments_total()),
				total_blocks: desegmenter.get_segments_total(),
			})?;
			*desegmenter.get_headers_root_hash()
		};

		// Only the sync loop expires tasks, even if every supplier disconnected.
		// Retain the task itself so its next request retries the same segment.
		let now = Instant::now();
		for task in &mut self.tasks {
			if let Some(request) = &task.request {
				if !sync_utils::request_peer_is_connected(&request.supplier) {
					task.request = None;
					continue;
				}
				if now >= request.expires_at {
					if let Some(supplier) = request.supplier.upgrade() {
						supplier.record_response_timeout(RequestType::Sync);
						supplier.report_event(mwc_p2p::EventType::NoResponse(format!(
							"Checkpoint hash segment {} timed out",
							task.id
						)));
					}
					task.request = None;
				}
			}
		}
		let max_per_peer = self.pibd_params.get_segments_request_per_peer();
		let suppliers: Vec<_> = headers_hash_peers
			.iter()
			.filter(|peer| self.agrees_on_headers_root(&peer.get_info().addr, headers_root_hash))
			.map(|peer| {
				let latency = peer.tracker().read().get_average_latency(RequestType::Sync);
				(peer, sync_utils::peer_request_limit(latency, max_per_peer))
			})
			.collect();
		let needs_supplier = self
			.tasks
			.iter()
			.any(|task| task.request.is_none() && task.received.is_none());
		if suppliers.is_empty() && needs_supplier {
			let has_alternative_root = headers_hash_peers.iter().any(|peer| {
				self.responded_headers_hash_from
					.get(&peer.get_info().addr)
					.is_some_and(|(hash, _)| *hash != headers_root_hash)
			});
			if has_alternative_root {
				self.reset_selected_headers_root();
				return self.request_impl(peers, sync_state, best_height);
			}
			return Ok(SyncResponse::new(
				SyncRequestResponses::WaitingForPeers,
				Capabilities::HEADERS_HASH,
				"No peers available for the selected checkpoint root".into(),
			));
		}

		let request_limit = self.pibd_params.get_segments_requests_limit();
		let mut counts = HashMap::<PeerAddr, usize>::new();
		let mut pending = 0;
		for request in self.tasks.iter().filter_map(|task| task.request.as_ref()) {
			*counts.entry(request.peer.clone()).or_default() += 1;
			pending += 1;
		}
		let mut rng = rand::rng();
		for task in &mut self.tasks {
			if pending >= request_limit {
				break;
			}
			if task.request.is_some() || task.received.is_some() {
				continue;
			}
			let Some(&(peer, per_peer)) = suppliers
				.iter()
				.filter(|(peer, limit)| {
					peer.is_connected()
						&& counts.get(&peer.get_info().addr).copied().unwrap_or(0) < *limit
				})
				.choose(&mut rng)
			else {
				break;
			};
			let sent_at = Instant::now();
			let timeout = peer.get_request_timeout(RequestType::Sync);
			let expires_at = sent_at
				.checked_add(timeout)
				.ok_or_else(|| Error::Other("Checkpoint hash deadline overflow".into()))?;
			// The manager's outer write lock covers registration and sending.
			task.request = Some(HeaderHashRequest {
				peer: peer.get_info().addr.clone(),
				supplier: Arc::downgrade(peer),
				expires_at,
			});
			match peer.send_headers_hash_segment_request(headers_root_hash, task.id) {
				Ok(()) => {
					*counts.entry(peer.get_info().addr.clone()).or_default() += 1;
					pending += 1;
				}
				Err(error) => {
					task.request = None;
					let message = format!(
						"Failed to request checkpoint hash segment {} from {}: {}",
						task.id,
						peer.get_info().addr,
						error
					);
					info!("{}", message);
					peer.report_event(mwc_p2p::EventType::NoResponse(message));
					// Give this supplier another chance on the next scheduling pass.
					counts.insert(peer.get_info().addr.clone(), per_peer);
				}
			}
		}
		Ok(SyncResponse::new(
			if pending == 0 {
				SyncRequestResponses::WaitingForPeers
			} else {
				SyncRequestResponses::Syncing
			},
			Capabilities::HEADERS_HASH,
			format!(
				"Checkpoint hashes: {} tasks, {} pending requests, {} failed root requests",
				self.tasks.len(),
				pending,
				request_failures
			),
		))
	}

	fn fill_tasks(&mut self, desegmenter: &HeaderHashesDesegmenter) -> Result<(), Error> {
		let limit = self.pibd_params.get_headers_hash_buffer_len();
		// A smaller resource limit stops refilling; existing tasks finish normally.
		for id in
			desegmenter.next_segments(self.tasks.len(), limit.saturating_sub(self.tasks.len()))?
		{
			self.tasks.push_back(HeaderHashTask {
				id,
				request: None,
				received: None,
			});
		}
		Ok(())
	}

	fn apply_ready_tasks(
		&mut self,
		desegmenter: &mut HeaderHashesDesegmenter,
	) -> Result<(), Error> {
		while let Some(task) = self.tasks.front() {
			let Some(received) = &task.received else {
				break;
			};
			if let Err(error) = desegmenter.apply_segment(&received.segment) {
				let message = format!(
					"Failed to apply checkpoint hash segment {} from {}: {}",
					task.id, received.peer, error
				);
				error!("{}", message);
				if let Some(supplier) = received.supplier.upgrade() {
					supplier.report_event(mwc_p2p::EventType::Error(message));
				}
				return Err(error);
			}
			self.tasks.pop_front();
		}
		Ok(())
	}

	pub fn receive_headers_hash_response(
		&mut self,
		sender: &Arc<Peer>,
		archive_height: u64,
		headers_hash_root: Hash,
	) -> HeadersPibdHashResponseStatus {
		let peer = &sender.get_info().addr;
		if archive_height != self.target_archive_height {
			return HeadersPibdHashResponseStatus::Ignored;
		}
		if self.responded_headers_hash_from.contains_key(peer) {
			return HeadersPibdHashResponseStatus::Ignored;
		}
		if self.requested_headers_hash_from.remove(peer).is_none() {
			let msg = format!(
				"unsolicited headers hash response from {} for archive height {}",
				peer, archive_height
			);
			sender.report_event(mwc_p2p::EventType::Error(msg.clone()));
			return HeadersPibdHashResponseStatus::Rejected(msg);
		}

		// Adding only once, so attacker will not be able to escape the ban.
		sender.report_event(mwc_p2p::EventType::Success);
		self.responded_headers_hash_from
			.insert(peer.clone(), (headers_hash_root, Instant::now()));
		HeadersPibdHashResponseStatus::Accepted
	}

	pub fn recieve_another_archive_header(&self, peer: &Peer, new_height: u64) {
		// When local headers already cover the snapshot, request_pre records the
		// target without starting a checkpoint download.
		let target = self
			.pibd_headers_are_loaded
			.read()
			.unwrap_or(self.target_archive_height);
		if target == 0 || !peer.get_info().is_outbound() {
			return;
		}
		let interval = mwc_core::global::txhashset_archive_interval(self.chain.get_context_id());
		if target.abs_diff(new_height) > interval {
			peer.set_defunct();
			peer.stop();
		}
	}

	pub fn receive_header_hashes_segment(
		&mut self,
		sender: &Arc<Peer>,
		header_hashes_root: Hash,
		segment: Segment<Hash>,
	) -> Result<(), Error> {
		let peer = &sender.get_info().addr;
		let Some(desegmenter) = self.headers_hash_desegmenter.clone() else {
			return Ok(());
		};
		if *desegmenter.read().get_headers_root_hash() != header_hashes_root {
			return Ok(()); // Delayed response for another root.
		}
		let id = *segment.id();
		let Some(index) = self.tasks.iter().position(|task| task.id == id) else {
			return Ok(());
		};
		if self.tasks[index].received.is_some() {
			return Ok(());
		}
		if self
			.responded_headers_hash_from
			.get(peer)
			.map(|(root, _)| *root)
			!= Some(header_hashes_root)
		{
			sender.report_event(mwc_p2p::EventType::Error(
				"Checkpoint root commitment mismatch".into(),
			));
			return Ok(());
		}
		let validated = desegmenter.read().validate_segment(segment);
		let segment = match validated {
			Ok(segment) => segment,
			Err(error) => {
				// An invalid unsolicited response must not cancel another supplier's request.
				let task = &mut self.tasks[index];
				if task
					.request
					.as_ref()
					.is_some_and(|request| request.peer == *peer)
				{
					task.request = None;
				}
				let message = format!(
					"Invalid checkpoint hash segment {} from {}: {}",
					id, peer, error
				);
				info!("{}", message);
				sender.report_event(mwc_p2p::EventType::Error(message));
				return Err(error);
			}
		};
		let task = &mut self.tasks[index];
		// A committed peer can fulfill a retry sent to another supplier. Remember
		// the actual sender for any application failure; later duplicates are ignored.
		task.request = None;
		task.received = Some(ReceivedHeaderHashes {
			segment,
			peer: peer.clone(),
			supplier: Arc::downgrade(sender),
		});
		sender.report_event(mwc_p2p::EventType::Success);
		self.apply_ready_tasks(&mut desegmenter.write())
	}
}

#[cfg(test)]
mod tests {
	use super::*;
	use crate::mwc::sync::test_hash;

	#[test]
	fn select_headers_root_rejects_single_response() {
		let root = test_hash(1);
		let roots = vec![root];

		assert_eq!(
			HeadersPibdHashSync::select_headers_root(roots.iter(), MIN_HEADERS_HASH_ROOT_RESPONSES,),
			HeadersPibdRootSelection::NeedMoreResponses { responses: 1 }
		);
	}

	#[test]
	fn select_headers_root_requires_strict_majority() {
		let root_a = test_hash(1);
		let root_b = test_hash(2);
		let roots = vec![root_a, root_b];

		assert_eq!(
			HeadersPibdHashSync::select_headers_root(roots.iter(), MIN_HEADERS_HASH_ROOT_RESPONSES,),
			HeadersPibdRootSelection::NoQuorum {
				responses: 2,
				best_count: 1
			}
		);
	}

	#[test]
	fn select_headers_root_accepts_quorum_with_strict_majority() {
		let root_a = test_hash(1);
		let root_b = test_hash(2);
		let roots = vec![root_a, root_a, root_b];

		assert_eq!(
			HeadersPibdHashSync::select_headers_root(roots.iter(), MIN_HEADERS_HASH_ROOT_RESPONSES,),
			HeadersPibdRootSelection::Selected(root_a)
		);
	}

	#[test]
	fn select_headers_root_rejects_even_split_without_strict_majority() {
		let root_a = test_hash(1);
		let root_b = test_hash(2);
		let roots = vec![root_a, root_a, root_b, root_b];

		assert_eq!(
			HeadersPibdHashSync::select_headers_root(
				roots.iter(),
				MIN_HEADERS_HASH_ROOT_RESPONSES + 1,
			),
			HeadersPibdRootSelection::NoQuorum {
				responses: 4,
				best_count: 2
			}
		);
	}

	#[test]
	fn select_headers_root_rejects_partial_majority_of_received_responses() {
		let root = test_hash(1);
		let roots = vec![root, root];

		assert_eq!(
			HeadersPibdHashSync::select_headers_root(
				roots.iter(),
				MIN_HEADERS_HASH_ROOT_RESPONSES + 1,
			),
			HeadersPibdRootSelection::NeedMoreResponses { responses: 2 }
		);
	}
}

#[cfg(test)]
mod task_tests {
	use super::*;
	use mwc_chain::types::{NoopAdapter, HEADERS_PER_BATCH};
	use mwc_core::core::pmmr::{ReadablePMMR, VecBackend, PMMR};
	use mwc_core::{global, pow, ser::ProtocolVersion};
	use mwc_crates::crossbeam::channel::Receiver;
	use mwc_crates::secp::{ContextFlag, Secp256k1};
	use mwc_crates::tempfile::TempDir;
	use mwc_p2p::{
		msg::Msg,
		types::{Direction, PeerInfo, PeerLiveInfo},
		DummyAdapter, P2PConfig, Peers,
	};

	struct HeaderHashesSyncFixture {
		sync: HeadersPibdHashSync,
		peers: Arc<Peers>,
		backend: VecBackend<Hash>,
		hashes: Vec<Hash>,
		root: Hash,
		_chain_dir: TempDir,
		_peer_dir: TempDir,
	}

	impl HeaderHashesSyncFixture {
		fn new(leaves: u64) -> Self {
			global::set_local_chain_type(global::ChainTypes::AutomatedTesting);
			global::set_local_nrd_enabled(false);
			let secp = Secp256k1::with_caps(ContextFlag::Commit).unwrap();
			let chain_dir = TempDir::new().unwrap();
			let chain = Arc::new(
				Chain::init(
					&secp,
					0,
					chain_dir.path().to_str().unwrap().into(),
					Arc::new(NoopAdapter {}),
					global::get_genesis_block(&secp, 0).unwrap(),
					pow::verify_size,
					false,
					HashSet::new(),
					None,
					None,
					false,
				)
				.unwrap(),
			);
			let mut hashes = vec![chain.genesis().hash(0).unwrap()];
			hashes.extend((1..leaves).map(|index| {
				let mut bytes = [0; Hash::LEN];
				bytes[..8].copy_from_slice(&index.to_le_bytes());
				Hash::from_vec(&bytes)
			}));
			let mut backend = VecBackend::new(0);
			let mut mmr = PMMR::new(&mut backend);
			for hash in &hashes {
				mmr.push(hash).unwrap();
			}
			let root = mmr.root().unwrap();
			let interval = global::txhashset_archive_interval(0);
			let target = ((leaves - 1) * u64::from(HEADERS_PER_BATCH))
				.max(1)
				.div_ceil(interval)
				* interval;
			let mut sync = HeadersPibdHashSync::new(chain);
			sync.target_archive_height = target;
			sync.headers_hash_desegmenter = Some(Arc::new(RecursiveRwLock::new(
				HeaderHashesDesegmenter::new(0, hashes[0], target, root).unwrap(),
			)));
			let peer_dir = TempDir::new().unwrap();
			let peers = Arc::new(Peers::new(
				mwc_p2p::store::PeerDataStore::new(0, peer_dir.path().to_str().unwrap()).unwrap(),
				Arc::new(DummyAdapter {}),
				&P2PConfig::default(),
				Arc::new(NodeSyncStatus::new(false)),
			));
			Self {
				sync,
				peers,
				backend,
				hashes,
				root,
				_chain_dir: chain_dir,
				_peer_dir: peer_dir,
			}
		}

		fn peer(
			&mut self,
			id: u8,
			commitment: Hash,
			capabilities: Capabilities,
		) -> (PeerAddr, Receiver<Msg>) {
			let addr = PeerAddr::Ip(([10, 2, 0, id], 3414).into());
			let info = PeerInfo {
				capabilities,
				user_agent: "checkpoint-task-test".into(),
				version: ProtocolVersion::local(),
				addr: addr.clone(),
				direction: Direction::Outbound,
				live_info: Arc::new(RecursiveRwLock::new(PeerLiveInfo::new(
					pow::Difficulty::min(),
				))),
				tx_base_fee: 0,
			};
			info.update(
				self.sync.target_archive_height
					+ u64::from(global::state_sync_threshold(0, PibdArchive::Current)),
				pow::Difficulty::min(),
			);
			let (peer, messages) = Peer::connected_for_test(info, 0, Arc::new(DummyAdapter {}));
			self.peers.add_connected(Arc::new(peer)).unwrap();
			self.sync
				.responded_headers_hash_from
				.insert(addr.clone(), (commitment, Instant::now()));
			(addr, messages)
		}

		fn schedule(&mut self) {
			let best_height = self.sync.target_archive_height
				+ u64::from(global::state_sync_threshold(0, PibdArchive::Current));
			self.sync
				.request_impl(&self.peers, &NodeSyncStatus::new(false), best_height)
				.unwrap();
		}

		fn segment(&mut self, id: SegmentIdentifier) -> Segment<Hash> {
			let size = self.backend.size();
			let mmr = PMMR::at(&mut self.backend, size);
			Segment::from_pmmr(
				id,
				&mmr.readonly_pmmr(),
				None,
				Hash::LEN,
				pibd_params::PIBD_MESSAGE_SIZE_LIMIT,
			)
			.unwrap()
		}
	}

	#[test]
	fn unavailable_root_requires_a_quorum_with_a_header_supplier_to_reopen_election() {
		let mut f = HeaderHashesSyncFixture::new(4);
		let other = crate::mwc::sync::test_hash(99);
		let caps = Capabilities::HEADERS_HASH | Capabilities::HEADER_HIST;
		let old = f.sync.get_headers_hash_desegmenter().unwrap();
		let id = old.read().next_segments(0, 1).unwrap()[0];
		let segment = old.read().validate_segment(f.segment(id)).unwrap();
		old.write().apply_segment(&segment).unwrap();
		assert!(old.read().is_complete());

		// A single vote cannot replace the root, nor can a quorum that
		// cannot supply headers. Retain the completed hashes in both cases.
		let (_, _first) = f.peer(1, other, Capabilities::HEADERS_HASH);
		f.sync.reconsider_unavailable_root(&f.peers);
		assert!(Arc::ptr_eq(
			&old,
			&f.sync.get_headers_hash_desegmenter().unwrap()
		));
		let (_, _second) = f.peer(2, other, Capabilities::HEADERS_HASH);
		f.sync.reconsider_unavailable_root(&f.peers);
		assert!(Arc::ptr_eq(
			&old,
			&f.sync.get_headers_hash_desegmenter().unwrap()
		));

		let (_, _third) = f.peer(3, other, caps);
		f.sync.reconsider_unavailable_root(&f.peers);
		f.schedule();
		let selected = f.sync.get_headers_hash_desegmenter().unwrap();
		assert_eq!(*selected.read().get_headers_root_hash(), other);
		assert!(!selected.read().is_complete());
	}

	#[test]
	fn adjacent_archive_keeps_the_original_timeout_and_quorum() {
		let mut f = HeaderHashesSyncFixture::new(4);
		f.sync.reset_selected_headers_root();
		let target = f.sync.target_archive_height;
		let (_, _first) = f.peer(1, f.root, Capabilities::HEADERS_HASH);
		let (_, _second) = f.peer(2, f.root, Capabilities::HEADERS_HASH);
		let (addr, messages) = f.peer(3, f.root, Capabilities::HEADERS_HASH);
		let (fourth, _fourth) = f.peer(4, f.root, Capabilities::HEADERS_HASH);
		f.sync.responded_headers_hash_from.remove(&addr);
		f.sync.responded_headers_hash_from.remove(&fourth);
		f.schedule();
		assert_eq!(messages.try_iter().count(), 1);

		let peer = f.peers.get_connected_peer(&addr).unwrap();
		let sent = f.sync.requested_headers_hash_from[&addr].0;
		f.sync
			.recieve_another_archive_header(&peer, target + global::txhashset_archive_interval(0));
		f.schedule();
		// Two matching roots still fall short of a majority of four peers.
		assert!(f.sync.headers_hash_desegmenter.is_none());
		assert_eq!(f.sync.requested_headers_hash_from[&addr].0, sent);
		assert!(messages.is_empty());

		f.sync.requested_headers_hash_from.get_mut(&addr).unwrap().0 -=
			Duration::from_secs(pibd_params::SYNC_REQUESTS_TIMEOUT_SECS as u64);
		f.schedule();
		assert_eq!(messages.try_iter().count(), 1);
		assert!(matches!(
			f.sync.receive_headers_hash_response(&peer, target, f.root),
			HeadersPibdHashResponseStatus::Accepted
		));
		f.schedule();
		assert!(f.sync.headers_hash_desegmenter.is_some());
	}

	#[test]
	fn out_of_order_responses_wait_for_the_prefix_and_duplicates_are_ignored() {
		let mut f = HeaderHashesSyncFixture::new(8193);
		let (first, _first_messages) = f.peer(1, f.root, Capabilities::HEADERS_HASH);
		let (second, _second_messages) = f.peer(2, f.root, Capabilities::HEADERS_HASH);
		f.schedule();
		let ids: Vec<_> = f.sync.tasks.iter().map(|task| task.id).collect();
		assert!(ids.len() > 1);
		let desegmenter = f.sync.get_headers_hash_desegmenter().unwrap();

		// A different committed peer may satisfy an assigned task. Buffer all later
		// segments first: none may enter the PMMR until the missing prefix arrives.
		for id in ids.iter().skip(1).rev() {
			let owner = &f
				.sync
				.tasks
				.iter()
				.find(|task| task.id == *id)
				.unwrap()
				.request
				.as_ref()
				.unwrap()
				.peer;
			let supplier = if *owner == first { &second } else { &first };
			let segment = f.segment(*id);
			f.sync
				.receive_header_hashes_segment(
					&f.peers.get_connected_peer(supplier).unwrap(),
					f.root,
					segment.clone(),
				)
				.unwrap();
			f.sync
				.receive_header_hashes_segment(
					&f.peers.get_connected_peer(supplier).unwrap(),
					f.root,
					segment,
				)
				.unwrap();
		}
		assert_eq!(desegmenter.read().get_segments_applied(), 0);
		assert_eq!(f.sync.tasks.len(), ids.len());
		assert!(f
			.sync
			.tasks
			.iter()
			.skip(1)
			.all(|task| task.request.is_none() && task.received.is_some()));

		// A slightly late first response is accepted if the main expiry loop has
		// not run. It drains every buffered successor and completes the exact list.
		f.sync.tasks[0].request.as_mut().unwrap().expires_at = Instant::now();
		let segment = f.segment(ids[0]);
		f.sync
			.receive_header_hashes_segment(
				&f.peers.get_connected_peer(&first).unwrap(),
				f.root,
				segment.clone(),
			)
			.unwrap();
		f.sync
			.receive_header_hashes_segment(
				&f.peers.get_connected_peer(&first).unwrap(),
				f.root,
				segment,
			)
			.unwrap();
		assert!(f.sync.tasks.is_empty());
		assert_eq!(desegmenter.read().get_header_hashes().unwrap(), f.hashes);
	}

	#[test]
	fn scheduler_caps_assignments_and_retries_only_expired_work() {
		let mut f = HeaderHashesSyncFixture::new(1);
		// Scheduling depends on the segment layout, so a large synthetic target
		// exercises resource limits without allocating its checkpoint payloads.
		let interval = global::txhashset_archive_interval(0);
		let target = (100 * 4096 * u64::from(HEADERS_PER_BATCH)).div_ceil(interval) * interval;
		f.sync.target_archive_height = target;
		f.sync.headers_hash_desegmenter = Some(Arc::new(RecursiveRwLock::new(
			HeaderHashesDesegmenter::new(0, f.hashes[0], target, f.root).unwrap(),
		)));
		let (first, first_messages) = f.peer(1, f.root, Capabilities::HEADERS_HASH);
		let (second, second_messages) = f.peer(2, f.root, Capabilities::HEADERS_HASH);
		let (other, other_messages) = f.peer(3, Hash::default(), Capabilities::HEADERS_HASH);
		f.peers
			.get_connected_peer(&first)
			.unwrap()
			.tracker()
			.write()
			.add_latency_duration(RequestType::Sync, Duration::from_millis(200));
		f.peers
			.get_connected_peer(&second)
			.unwrap()
			.tracker()
			.write()
			.add_latency_duration(RequestType::Sync, Duration::from_secs(12));
		let before = Instant::now();
		f.schedule();
		let after = Instant::now();
		let per_peer = f.sync.pibd_params.get_segments_request_per_peer();
		let n1 = first_messages.try_iter().count();
		let n2 = second_messages.try_iter().count();
		assert_eq!(n1, per_peer.min(6));
		assert_eq!(n2, per_peer.min(3));
		assert!(n1 + n2 <= f.sync.pibd_params.get_segments_requests_limit());
		assert!(f.sync.tasks.len() <= f.sync.pibd_params.get_headers_hash_buffer_len());
		assert_eq!(other_messages.try_iter().count(), 0);
		for request in f.sync.tasks.iter().filter_map(|task| task.request.as_ref()) {
			let supplier = f.peers.get_connected_peer(&request.peer).unwrap();
			let timeout = supplier.get_request_timeout(RequestType::Sync);
			assert!((before + timeout..=after + timeout).contains(&request.expires_at));
		}
		assert!(f
			.sync
			.tasks
			.iter()
			.filter_map(|task| task.request.as_ref())
			.all(|req| req.peer != other));

		// Repeated scheduling must not duplicate outstanding requests. Expiring one
		// assignment preserves its task and resends exactly that missing segment.
		f.schedule();
		assert_eq!(
			first_messages.try_iter().count() + second_messages.try_iter().count(),
			0
		);
		let index = f
			.sync
			.tasks
			.iter()
			.position(|task| task.request.as_ref().is_some_and(|r| r.peer == second))
			.unwrap();
		let id = f.sync.tasks[index].id;
		let supplier = f.peers.get_connected_peer(&second).unwrap();
		let previous_latency = supplier
			.tracker()
			.read()
			.get_average_latency(RequestType::Sync)
			.unwrap();
		f.sync.tasks[index].request.as_mut().unwrap().expires_at = Instant::now();
		f.schedule();
		let timeout = Duration::from_secs(pibd_params::SYNC_REQUESTS_TIMEOUT_SECS as u64);
		assert_eq!(
			supplier
				.tracker()
				.read()
				.get_average_latency(RequestType::Sync),
			Some((previous_latency + timeout) / 2)
		);
		assert_eq!(f.sync.tasks[index].id, id);
		assert!(f.sync.tasks[index].request.is_some());
		assert_eq!(
			first_messages.try_iter().count() + second_messages.try_iter().count(),
			1
		);
	}

	#[test]
	fn reconnect_cancels_checkpoint_requests_but_keeps_root_commitments() {
		let mut f = HeaderHashesSyncFixture::new(1);
		let (peer, messages) = f.peer(1, f.root, Capabilities::HEADERS_HASH);
		let supplier = f.peers.get_connected_peer(&peer).unwrap();
		let height = supplier.get_info().get_height_and_difficulty().0;
		// The shared selector gates both root queries and checkpoint segments.
		for (height, difficulty) in [
			(0, pow::Difficulty::min()),
			(height, pow::Difficulty::zero()),
		] {
			{
				let mut info = supplier.get_info().live_info.write();
				info.height = height;
				info.total_difficulty = difficulty;
			}
			f.schedule();
			assert_eq!(messages.try_iter().count(), 0);
		}
		supplier.get_info().update(height, pow::Difficulty::min());
		f.schedule();
		assert_eq!(messages.try_iter().count(), 1);
		f.sync
			.requested_headers_hash_from
			.insert(peer.clone(), (Instant::now(), Arc::downgrade(&supplier)));
		let commitment = f.sync.responded_headers_hash_from[&peer];
		f.sync.clear_peer_requests(&peer);
		assert!(f.sync.requested_headers_hash_from.is_empty());
		assert!(f.sync.tasks[0].request.is_none());
		assert_eq!(f.sync.responded_headers_hash_from[&peer], commitment);
		f.schedule();
		assert_eq!(messages.try_iter().count(), 1);
		for _ in 0..4 {
			f.peers.elapse_no_response_merge_interval(&peer);
			f.peers
				.get_connected_peer(&peer)
				.unwrap()
				.report_event(mwc_p2p::EventType::NoResponse("before disconnect".into()));
		}
		f.peers.elapse_no_response_merge_interval(&peer);
		supplier.stop();
		f.sync.tasks[0].request.as_mut().unwrap().expires_at = Instant::now();
		f.schedule();
		assert!(f.sync.tasks[0].request.is_none());
		f.peers.apply_tracker_cleanup();
		assert!(!f.peers.is_banned(&peer).unwrap());
		assert_eq!(
			f.peers.get_peer(&peer).unwrap().flags,
			mwc_p2p::PeerState::Healthy
		);
	}

	#[test]
	fn repeated_timeouts_mark_the_supplier_defunct() {
		let mut f = HeaderHashesSyncFixture::new(1);
		let (peer, messages) = f.peer(1, f.root, Capabilities::HEADERS_HASH);
		f.schedule();
		assert_eq!(messages.try_iter().count(), 1);
		// The first four whole-request timeouts are fines, with the same task
		// retried each pass. The fifth marks the supplier Defunct.
		for failure in 1..=5 {
			f.peers.elapse_no_response_merge_interval(&peer);
			f.sync.tasks[0].request.as_mut().unwrap().expires_at = Instant::now();
			f.schedule();
			assert_eq!(messages.try_iter().count(), 1);
			f.peers.apply_tracker_cleanup();
			assert!(f.peers.get_banned_peers().is_empty());
			assert_eq!(
				f.peers.get_peer(&peer).unwrap().flags == mwc_p2p::PeerState::Defunct,
				failure == 5
			);
			assert_eq!(f.peers.get_connected_peer(&peer).is_some(), failure < 5);
		}
		// A timeout disconnect must not send a BanReason message.
		assert_eq!(messages.try_iter().count(), 0);
		// With no connected supplier, the last outstanding request still expires
		// and leaves an unassigned task, ready when an agreed peer joins again.
		f.sync.tasks[0].request.as_mut().unwrap().expires_at = Instant::now();
		f.schedule();
		assert!(f.sync.tasks[0].request.is_none());
		assert_eq!(messages.try_iter().count(), 0);
	}
}
