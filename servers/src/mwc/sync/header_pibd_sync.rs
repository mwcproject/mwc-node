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
use crate::mwc::sync::header_pibd_hashes_sync::HeadersPibdHashSyncSnapshot;
use crate::mwc::sync::sync_utils::{self, SyncRequestResponses, SyncResponse};
use mwc_chain::pibd_params::{PibdParams, MAX_PIBD_REQUESTS_PER_TASK};
use mwc_chain::txhashset::HeaderHashesDesegmenter;
use mwc_chain::types::HEADERS_PER_BATCH;
use mwc_chain::{pipe, Chain, Error, NodeSyncStatus, Options, SyncStatus};
use mwc_core::core::{
	hash::{Hash, Hashed},
	BlockHeader,
};
use mwc_crates::log::{debug, info};
use mwc_crates::parking_lot::{Mutex, RecursiveRwLock};
use mwc_crates::rand::seq::SliceRandom;
use mwc_p2p::RequestType;
use mwc_p2p::{Capabilities, Peer, PeerAddr, Peers};
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::{Arc, Weak};
use std::time::{Duration, Instant};

const BATCH_SIZE: usize = HEADERS_PER_BATCH as usize;
const MAX_BATCHES_PER_COMMIT: usize = 16;

struct HeaderPibdTask {
	hash: Hash,
	// Height of the locator checkpoint; the response starts at height + 1.
	height: u64,
	end_hash: Option<Hash>,
	// Each supplier assembles its own response until a complete batch passes validation.
	requests: Vec<HeaderPibdTaskRequest>,
}

struct HeaderPibdTaskRequest {
	peer: PeerAddr,
	supplier: Weak<Peer>,
	// Starts at send time. Only new contiguous headers count as progress.
	last_progress_at: Instant,
	expires_at: Instant,
	// Contiguous headers received for this task, in height order.
	headers: Vec<BlockHeader>,
}

impl HeaderPibdTask {
	fn is_ready(&self) -> bool {
		self.requests
			.first()
			.is_some_and(|request| request.headers.len() == BATCH_SIZE)
	}

	fn can_request(
		&self,
		now: Instant,
		candidate: &PeerAddr,
		latency: Duration,
		front: bool,
	) -> bool {
		!self.is_ready()
			&& self.requests.len() < MAX_PIBD_REQUESTS_PER_TASK
			&& self.requests.iter().all(|r| {
				&r.peer != candidate
					&& (front || r.headers.is_empty())
					&& now.duration_since(r.last_progress_at) > latency
			})
	}

	fn assign(&mut self, peer: &Arc<Peer>, now: Instant) -> Result<(), Error> {
		let expires_at = now
			.checked_add(peer.get_request_timeout(RequestType::Run))
			.ok_or_else(|| Error::Other("Checkpoint request deadline overflow".into()))?;
		self.requests.push(HeaderPibdTaskRequest {
			peer: peer.get_info().addr.clone(),
			supplier: Arc::downgrade(peer),
			last_progress_at: now,
			expires_at,
			headers: Vec::new(),
		});
		Ok(())
	}

	fn applicable_headers(&self, index: usize, target: u64) -> Result<&[BlockHeader], Error> {
		let count = target
			.checked_sub(self.height)
			.filter(|count| *count > 0)
			.ok_or_else(|| Error::Other("Invalid checkpoint task range".into()))?
			.min(HEADERS_PER_BATCH as u64) as usize;
		self.requests
			.get(index)
			.and_then(|request| request.headers.get(..count))
			.ok_or_else(|| Error::Other("Incomplete checkpoint task buffer".into()))
	}

	fn receive(
		&mut self,
		index: usize,
		headers: &[BlockHeader],
		remaining: u64,
		target: u64,
		context_id: u32,
	) -> Result<(), Error> {
		let request = self
			.requests
			.get_mut(index)
			.ok_or_else(|| Error::Other("Unassigned checkpoint task".into()))?;
		let first = headers
			.first()
			.ok_or_else(|| Error::InvalidBlocksSeries("Empty checkpoint response".into()))?;
		let start_height = self
			.height
			.checked_add(1)
			.ok_or_else(|| Error::Other("Checkpoint start height overflow".into()))?;
		let offset = first
			.height
			.checked_sub(start_height)
			.and_then(|n| usize::try_from(n).ok())
			.filter(|offset| *offset < BATCH_SIZE)
			.ok_or(Error::InvalidHeaderHeight(first.height))?;
		if offset > request.headers.len() {
			// A timed-out response can still deliver chunks after we clear its
			// buffer and retry. A forward gap alone is therefore not a peer error;
			// skip the chunk with a debug message and keep the original deadline
			// so an incomplete response is still handled by the normal timeout.
			debug!(
				"Ignoring checkpoint headers from {} at {}: received offset {}, buffered {} (possibly a delayed response)",
				request.peer,
				self.height,
				offset,
				request.headers.len(),
			);
			return Ok(());
		}
		// Note, already checked that offset < BATCH_SIZE
		if headers.len() > BATCH_SIZE - offset || remaining > (BATCH_SIZE - headers.len()) as u64 {
			return Err(Error::InvalidBlocksSeries(
				"Oversized checkpoint response".into(),
			));
		}
		let buffered = request.headers.len();
		if request.headers.is_empty() {
			request.headers.reserve_exact(BATCH_SIZE);
		}
		for (i, header) in headers.iter().enumerate() {
			let expected_height = start_height
				.checked_add((offset + i) as u64)
				.ok_or_else(|| Error::Other("Checkpoint header height overflow".into()))?;
			if header.height != expected_height {
				return Err(Error::InvalidHeaderHeight(header.height));
			}
			if let Some(known) = request.headers.get(offset + i) {
				// A proof hash alone does not identify every field of a header.
				if known != header {
					return Err(Error::InvalidBlocksSeries(
						"Conflicting checkpoint response".into(),
					));
				}
			} else {
				request.headers.push(header.clone());
			}
		}
		if request.headers.len() > buffered {
			request.last_progress_at = Instant::now().min(request.expires_at);
		}
		if request.headers.len() == BATCH_SIZE {
			let mut prev = self.hash;
			// The wire response is always 512 headers. Only the prefix through
			// the archive target belongs to this checkpoint download.
			for header in self.applicable_headers(index, target)? {
				if header.prev_hash != prev {
					return Err(Error::InvalidBlocksSeries(
						"Broken checkpoint header linkage".into(),
					));
				}
				pipe::validate_header_context_id(context_id, header)?;
				prev = header.hash(context_id)?;
				pipe::validate_header_hash(context_id, &prev)?;
			}
			if self.end_hash.is_some_and(|expected| expected != prev) {
				return Err(Error::InvalidHash);
			}
			self.requests.swap(0, index);
			self.requests.truncate(1);
		}
		Ok(())
	}
}

struct HeaderPibdDownload {
	root: Hash,
	target: u64,
	tasks: VecDeque<HeaderPibdTask>,
	agreed_peers: HashSet<PeerAddr>,
}

impl HeaderPibdDownload {
	fn new(hashes: &[Hash], root: Hash, target: u64, current_height: u64) -> Result<Self, Error> {
		if current_height >= target {
			return Err(Error::Other(
				"Header download target already reached".into(),
			));
		}
		if hashes.len() as u64 != target / HEADERS_PER_BATCH as u64 + 1 {
			return Err(Error::Other("Incomplete checkpoint hash list".into()));
		}
		let tasks = hashes
			.iter()
			.enumerate()
			.skip((current_height / HEADERS_PER_BATCH as u64) as usize)
			.filter_map(|(i, hash)| {
				let height = i as u64 * HEADERS_PER_BATCH as u64;
				if height < target {
					Some(HeaderPibdTask {
						hash: *hash,
						height,
						end_hash: hashes.get(i + 1).copied(),
						requests: Vec::new(),
					})
				} else {
					None
				}
			})
			.collect();
		Ok(Self {
			root,
			target,
			tasks,
			agreed_peers: HashSet::new(),
		})
	}

	fn matches(&self, hashes: &HeaderHashesDesegmenter) -> bool {
		self.root == *hashes.get_headers_root_hash() && self.target == hashes.get_target_height()
	}

	fn ready_headers(&self) -> Result<Vec<BlockHeader>, Error> {
		let count = self
			.tasks
			.iter()
			.take(MAX_BATCHES_PER_COMMIT)
			.take_while(|task| task.is_ready())
			.count();
		let mut headers = Vec::with_capacity(count * BATCH_SIZE);
		for task in self.tasks.iter().take(count) {
			headers.extend_from_slice(task.applicable_headers(0, self.target)?);
		}
		Ok(headers)
	}

	fn expire_tasks(&mut self, now: Instant, task_limit: usize) -> Result<(), Error> {
		for task in self.tasks.iter_mut().take(task_limit) {
			if task.is_ready() {
				continue;
			}
			for i in (0..task.requests.len()).rev() {
				let request = &task.requests[i];
				if !sync_utils::request_peer_is_connected(&request.supplier) {
					task.requests.swap_remove(i);
					continue;
				}
				if now < request.expires_at {
					continue;
				}
				request
					.expires_at
					.checked_duration_since(request.last_progress_at)
					.ok_or_else(|| {
						Error::Other("Checkpoint deadline precedes request progress".into())
					})?;
				if let Some(supplier) = request.supplier.upgrade() {
					// It is 'Run' because it is Headers sync, and it is part of Run workflow.
					supplier.record_response_timeout(RequestType::Run);
					supplier.report_event(mwc_p2p::EventType::NoResponse(format!(
						"Incomplete checkpoint response at {}: {}/{} headers",
						task.height,
						request.headers.len(),
						BATCH_SIZE
					)));
				}
				task.requests.swap_remove(i);
			}
		}
		Ok(())
	}

	fn receive_headers(
		&mut self,
		peer: &PeerAddr,
		headers: &[BlockHeader],
		remaining: u64,
		context_id: u32,
	) -> Result<bool, Error> {
		let Some(first) = headers.first() else {
			return Ok(false);
		};
		let Some(front) = self.tasks.front() else {
			return Ok(false);
		};
		let Some(index) = first
			.height
			.checked_sub(1)
			.map(|height| height / HEADERS_PER_BATCH as u64)
			.and_then(|index| index.checked_sub(front.height / HEADERS_PER_BATCH as u64))
			.and_then(|index| usize::try_from(index).ok())
		else {
			return Ok(false);
		};
		let Some(task) = self.tasks.get_mut(index) else {
			return Ok(false);
		};
		let Some(attempt) = task
			.requests
			.iter()
			.position(|request| &request.peer == peer)
		else {
			return Ok(false);
		};
		if task.is_ready() {
			return Ok(true);
		}
		let supplier = task.requests[attempt].supplier.upgrade();
		match task.receive(attempt, headers, remaining, self.target, context_id) {
			Ok(()) if task.is_ready() => {
				if let Some(supplier) = supplier {
					supplier.report_event(mwc_p2p::EventType::Success);
				}
				info!(
					"Received {} block headers from {}, height {}",
					BATCH_SIZE,
					peer,
					task.height + 1,
				);
			}
			Ok(()) => (),
			Err(err) => {
				task.requests.swap_remove(attempt);
				if !err.is_bad_data() {
					return Err(err);
				}
				if let Some(supplier) = supplier {
					supplier.report_event(mwc_p2p::EventType::Error(format!(
						"Invalid checkpoint headers at {}: {}",
						task.height, err
					)));
				}
			}
		}
		Ok(true)
	}
}

pub struct HeaderPibdSync {
	chain: Arc<Chain>,
	pibd_params: Arc<PibdParams>,
	download: Mutex<Option<HeaderPibdDownload>>,
	// Serializes initialization, sending and chain application. Responses only
	// hold download briefly while filling their own task's buffer.
	work_lock: Mutex<()>,
}

impl HeaderPibdSync {
	pub(super) fn clear_peer_requests(&self, peer: &PeerAddr) {
		// Serialize reconnect cleanup with sending. Completed buffers remain usable.
		let _work = self.work_lock.lock();
		if let Some(download) = self.download.lock().as_mut() {
			for task in &mut download.tasks {
				if !task.is_ready() {
					task.requests.retain(|request| &request.peer != peer);
				}
			}
		}
	}

	pub fn new(chain: Arc<Chain>) -> Self {
		Self {
			pibd_params: chain.get_pibd_params().clone(),
			chain,
			download: Mutex::new(None),
			work_lock: Mutex::new(()),
		}
	}

	// Called with work_lock held. A new commitment discards the old queue.
	fn prepare_download(
		&self,
		hashes: &HeaderHashesDesegmenter,
		agreed_peers: &HashSet<PeerAddr>,
	) -> Result<(), Error> {
		{
			// First check if current instance is good (archive height wasn't changed)
			let mut download = self.download.lock();
			if let Some(download) = download
				.as_mut()
				.filter(|download| download.matches(hashes))
			{
				download.agreed_peers = agreed_peers.clone();
				return Ok(());
			}
		}
		*self.download.lock() = None;
		let checkpoints = hashes.get_header_hashes()?;
		let target = hashes.get_target_height();
		{
			let tip = self.chain.header_head()?;
			let max_index = tip.height.min(target) / HEADERS_PER_BATCH as u64;
			for index in (0..=max_index).rev() {
				let header = match self
					.chain
					.get_header_by_height(index * HEADERS_PER_BATCH as u64)
				{
					Ok(header) => header,
					Err(err) if err.is_not_found() => continue,
					Err(err) => return Err(err),
				};
				let checkpoint = usize::try_from(index)
					.ok()
					.and_then(|index| checkpoints.get(index))
					.ok_or_else(|| Error::Other("Missing checkpoint hash".into()))?;
				if header.hash(self.chain.get_context_id())? == *checkpoint {
					continue;
				}
				// Preserve the existing below-horizon mismatch recovery policy.
				self.chain
					.reset_pibd_chain(mwc_chain::PibdResetMode::Both)?;
				// The selected chain is now at genesis; do not read its old heights.
				break;
			}
		}
		let current_height = self.chain.header_head()?.height;
		if current_height >= target {
			return Ok(());
		}
		let mut download = HeaderPibdDownload::new(
			&checkpoints,
			*hashes.get_headers_root_hash(),
			target,
			current_height,
		)?;
		download.agreed_peers = agreed_peers.clone();
		*self.download.lock() = Some(download);
		Ok(())
	}

	pub fn request(
		&self,
		peers: &Arc<Peers>,
		sync_state: &NodeSyncStatus,
		hashes: &HeadersPibdHashSyncSnapshot,
		best_height: u64,
	) -> Result<SyncResponse, Error> {
		let Some(_work) = self.work_lock.try_lock() else {
			return Ok(SyncResponse::new(
				SyncRequestResponses::Syncing,
				Capabilities::HEADER_HIST,
				"Applying checkpoint headers".into(),
			));
		};
		let tip = self.chain.header_head()?;
		let pending = self
			.download
			.lock()
			.as_ref()
			.is_some_and(|download| !download.tasks.is_empty());
		if !pending && tip.height >= best_height.saturating_sub(7) {
			return Ok(SyncResponse::new(
				SyncRequestResponses::HeadersReady,
				Capabilities::HEADER_HIST,
				format!("Header head {} vs {}", tip.height, best_height),
			));
		}
		if hashes.pibd_headers_are_loaded {
			*self.download.lock() = None;
		} else {
			if !hashes.is_complete() {
				*self.download.lock() = None;
				return Ok(SyncResponse::new(
					SyncRequestResponses::WaitingForHeadersHash,
					Capabilities::HEADER_HIST,
					"Waiting for checkpoint hashes".into(),
				));
			}
			let desegmenter = hashes
				.headers_hash_desegmenter
				.as_ref()
				.ok_or_else(|| Error::Other("Missing header hashes desegmenter".into()))?;
			{
				let desegmenter = desegmenter.read();
				if desegmenter.get_target_height() != hashes.target_archive_height {
					return Err(Error::Other("Checkpoint target changed".into()));
				}
				self.prepare_download(&desegmenter, &hashes.agreed_peers)?;
			}
			self.apply_ready_tasks()?;
			let pending_target = {
				let download = self.download.lock();
				download.as_ref().and_then(|download| {
					download
						.tasks
						.front()
						.map(|task| (download.target, task.is_ready()))
				})
			};
			if let Some((target, more_ready)) = pending_target {
				let current_height = self.chain.header_head()?.height.min(target);
				sync_state.update_status(SyncStatus::HeaderSync {
					start_height: current_height,
					current_height,
					target_height: target,
				})?;
				let peer_count = self.send_requests(peers)?;
				return Ok(SyncResponse::new(
					if more_ready {
						SyncRequestResponses::HasMoreToApply
					} else if peer_count == 0 {
						SyncRequestResponses::WaitingForPeers
					} else {
						SyncRequestResponses::Syncing
					},
					Capabilities::HEADERS_HASH | Capabilities::HEADER_HIST,
					"Downloading checkpoint headers".into(),
				));
			}
		}
		Ok(SyncResponse::new(
			SyncRequestResponses::HeadersPibdReady,
			Capabilities::HEADER_HIST,
			"Checkpoint headers are ready".into(),
		))
	}

	pub fn receive_headers(
		&self,
		peer: &PeerAddr,
		headers: &[BlockHeader],
		remaining: u64,
		hashes: Option<Arc<RecursiveRwLock<HeaderHashesDesegmenter>>>,
		peers: &Arc<Peers>,
	) -> Result<bool, Error> {
		let Some(hashes) = hashes else {
			return Ok(false);
		};
		let handled = {
			let hashes = hashes.read();
			let mut download = self.download.lock();
			let Some(download) = download
				.as_mut()
				.filter(|download| download.matches(&hashes))
			else {
				return Ok(false);
			};
			download.receive_headers(peer, headers, remaining, self.chain.get_context_id())?
		};
		if handled {
			if let Some(_work) = self.work_lock.try_lock() {
				self.apply_ready_tasks()?;
				self.send_requests(peers)?;
			}
		}
		Ok(handled)
	}

	// Called with work_lock held. Release the queue while the chain validates and commits.
	fn apply_ready_tasks(&self) -> Result<(), Error> {
		let headers = {
			let download = self.download.lock();
			let Some(download) = download.as_ref() else {
				return Ok(());
			};
			download.ready_headers()?
		};
		if headers.is_empty() {
			return Ok(());
		}
		let (committed, result) = match self.chain.sync_block_headers(&headers, Options::NONE) {
			Ok(_) => (headers.len().div_ceil(BATCH_SIZE), Ok(())),
			Err(err) if headers.len() > BATCH_SIZE && err.is_bad_data() => {
				// The group rolled back. Replay in order to identify the failing supplier.
				let mut committed = 0;
				let result = headers.chunks(BATCH_SIZE).try_for_each(|batch| {
					self.chain.sync_block_headers(batch, Options::NONE)?;
					committed += 1;
					Ok(())
				});
				(committed, result)
			}
			Err(err) => (0, Err(err)),
		};
		let mut download = self.download.lock();
		let download = download
			.as_mut()
			.ok_or_else(|| Error::Other("Header download missing during application".into()))?;
		download.tasks.drain(..committed);
		match result {
			Ok(()) => Ok(()),
			Err(err) if err.is_bad_data() => {
				let task = download.tasks.front_mut().ok_or_else(|| {
					Error::Other("Checkpoint task missing during application".into())
				})?;
				let request = task.requests.first().ok_or_else(|| {
					Error::Other("Complete checkpoint task has no request".into())
				})?;
				if let Some(supplier) = request.supplier.upgrade() {
					supplier.report_event(mwc_p2p::EventType::Error(format!(
						"Invalid checkpoint headers at {}: {}",
						task.height, err
					)));
				}
				task.requests.clear();
				Ok(())
			}
			Err(err) => Err(err),
		}
	}

	// Called with work_lock held. Only the front batch gets backups before the window fills.
	fn send_requests(&self, peers: &Arc<Peers>) -> Result<usize, Error> {
		let mut sends = Vec::new();
		let peer_count;
		{
			let mut download = self.download.lock();
			let Some(download) = download.as_mut() else {
				return Ok(0);
			};
			let task_limit = self.pibd_params.get_headers_buffer_len();
			let now = Instant::now();
			download.expire_tasks(now, task_limit)?;
			let candidates: Vec<Arc<Peer>> = sync_utils::get_qualify_peers(
				peers,
				download.target,
				Capabilities::HEADERS_HASH | Capabilities::HEADER_HIST,
			)
			.into_iter()
			.filter(|peer| download.agreed_peers.contains(&peer.get_info().addr))
			.collect();
			peer_count = candidates.len();
			// First eligible zero-based index is floor(peer latency / best latency) - 1.
			// Snapshot latency once per scheduling pass. Unmeasured peers start
			// at the head until a complete response or timeout supplies a sample.
			let latencies: Vec<_> = candidates
				.iter()
				.map(|peer| peer.tracker().read().get_average_latency(RequestType::Run))
				.collect();
			let best_latency_ms = latencies
				.iter()
				.flatten()
				.map(Duration::as_millis)
				.min()
				.unwrap_or(1)
				.max(1);
			let last_index = download.tasks.len().saturating_sub(1);
			let max_per_peer = self.pibd_params.get_segments_request_per_peer();
			let mut candidates: Vec<_> = candidates
				.iter()
				.zip(latencies)
				.map(|(peer, latency)| {
					let ratio = latency.map_or(1, |d| d.as_millis() / best_latency_ms);
					let first_index = usize::try_from(ratio.saturating_sub(1))
						.unwrap_or(usize::MAX)
						.min(last_index);
					let limit = sync_utils::peer_request_limit(latency, max_per_peer);
					(
						peer,
						first_index,
						latency.unwrap_or(Duration::from_secs(1)),
						limit,
					)
				})
				.collect();
			let mut counts: HashMap<PeerAddr, usize> = HashMap::new();
			// Only unfinished, unexpired requests use peer slots, even outside a reduced window.
			for request in download
				.tasks
				.iter()
				.filter(|task| !task.is_ready())
				.flat_map(|task| &task.requests)
			{
				if now < request.expires_at {
					*counts.entry(request.peer.clone()).or_default() += 1;
				}
			}
			let Some(max_first_index) = candidates
				.iter()
				.filter(|(peer, _, _, limit)| {
					counts.get(&peer.get_info().addr).copied().unwrap_or(0) < *limit
				})
				.map(|(_, first_index, ..)| *first_index)
				.max()
			else {
				// No peer has capacity, so there is no task to assign this pass.
				return Ok(peer_count);
			};
			// Randomize peers with equal priority.
			candidates.shuffle(&mut mwc_crates::rand::rng());
			if let Some(front) = download.tasks.front_mut() {
				if let Some(&(peer, ..)) = candidates
					.iter()
					.filter(|(peer, _, latency, limit)| {
						let addr = &peer.get_info().addr;
						counts.get(addr).copied().unwrap_or(0) < *limit
							&& front.can_request(now, addr, *latency, true)
					})
					.min_by_key(|(_, _, latency, _)| *latency)
				{
					front.assign(peer, now)?;
					*counts.entry(peer.get_info().addr.clone()).or_default() += 1;
					sends.push((0, peer.clone(), front.hash));
				}
			}
			// Ready buffers also occupy this window, so a stalled first task
			// cannot cause unbounded accumulation of later responses.
			for (index, task) in download.tasks.iter_mut().take(task_limit).enumerate() {
				if !task.requests.is_empty() {
					continue;
				}
				let Some((peer, ..)) = candidates
					.iter()
					.filter(|(_, first_index, ..)| index >= *first_index)
					.filter_map(|(peer, _, latency, limit)| {
						let count = counts.get(&peer.get_info().addr).copied().unwrap_or(0);
						(count < *limit).then_some((*peer, count, *latency))
					})
					.min_by_key(|(_, count, latency)| (*count, *latency))
				else {
					// Beyond the slowest available peer's starting index, all peers
					// are eligible. A failed selection means their capacity is full.
					if index >= max_first_index {
						break;
					}
					continue;
				};
				task.assign(peer, now)?;
				*counts.entry(peer.get_info().addr.clone()).or_default() += 1;
				sends.push((index, peer.clone(), task.hash));
			}

			// Prefer batches with fewer suppliers, then lower heights.
			if download
				.tasks
				.iter()
				.take(task_limit)
				.all(|task| !task.requests.is_empty())
			{
				for (peer, _, latency, limit) in candidates {
					let addr = &peer.get_info().addr;
					let count = counts.entry(addr.clone()).or_default();
					while *count < limit {
						let Some((index, task)) = download
							.tasks
							.iter_mut()
							.take(task_limit)
							.enumerate()
							.filter(|(index, task)| {
								task.can_request(now, addr, latency, *index == 0)
							})
							.min_by_key(|(_, task)| task.requests.len())
						else {
							break;
						};
						task.assign(peer, now)?;
						*count += 1;
						sends.push((index, peer.clone(), task.hash));
					}
				}
			}
		}
		for (index, peer, hash) in sends {
			debug!(
				"Requesting checkpoint headers after {} from {}",
				hash,
				peer.get_info().addr
			);
			if let Err(err) = peer.send_header_request(vec![hash]) {
				let mut download = self.download.lock();
				let task = download
					.as_mut()
					.and_then(|download| download.tasks.get_mut(index))
					.ok_or_else(|| {
						Error::Other("Checkpoint task missing after send failure".into())
					})?;
				if !task.is_ready() {
					task.requests
						.retain(|request| request.peer != peer.get_info().addr);
					let msg = format!(
						"Failed to send checkpoint headers request to {}: {}",
						peer.get_info().addr,
						err
					);
					info!("{}", &msg);
					peer.report_event(mwc_p2p::EventType::NoResponse(msg));
				}
			}
		}
		Ok(peer_count)
	}
}

#[cfg(test)]
mod tests {
	use super::*;
	use mwc_chain::pibd_params;
	use mwc_chain::types::NoopAdapter;
	use mwc_core::core::pmmr::{self, ReadablePMMR, VecBackend, PMMR};
	use mwc_core::global::PibdArchive;
	use mwc_core::{consensus, global, pow, ser::ProtocolVersion};
	use mwc_crates::secp::{ContextFlag, Secp256k1};
	use mwc_crates::tempfile::TempDir;
	use mwc_p2p::{
		msg::Msg,
		types::{Direction, PeerInfo, PeerLiveInfo},
		DummyAdapter,
	};

	fn addr(id: u8) -> PeerAddr {
		PeerAddr::Ip(([127, 0, 0, id], 3414).into())
	}

	fn hash(id: u8) -> Hash {
		Hash::from_vec(&[id; 32])
	}

	// Build linked synthetic headers for task assembly checks. They do not satisfy
	// chain validation; tests that commit headers use mine_headers instead.
	fn dummy_headers(height: u64, mut prev: Hash) -> Vec<BlockHeader> {
		global::set_local_chain_type(global::ChainTypes::AutomatedTesting);
		(1..=HEADERS_PER_BATCH as u64)
			.map(|offset| {
				let mut header = BlockHeader::default(0);
				header.height = height + offset;
				header.prev_hash = prev;
				prev = header.hash(0).unwrap();
				header
			})
			.collect()
	}

	fn assign(
		task: &mut HeaderPibdTask,
		peer: PeerAddr,
		now: Instant,
		timeout: Duration,
	) -> Arc<Peer> {
		let info = PeerInfo {
			capabilities: Capabilities::HEADERS_HASH | Capabilities::HEADER_HIST,
			user_agent: "header-latency-test".into(),
			version: ProtocolVersion::local(),
			addr: peer.clone(),
			direction: Direction::Outbound,
			live_info: Arc::new(RecursiveRwLock::new(PeerLiveInfo::new(
				pow::Difficulty::min(),
			))),
			tx_base_fee: 0,
		};
		let (supplier, _receiver) = Peer::connected_for_test(info, 0, Arc::new(DummyAdapter {}));
		let supplier = Arc::new(supplier);
		task.requests = vec![HeaderPibdTaskRequest {
			peer,
			supplier: Arc::downgrade(&supplier),
			last_progress_at: now,
			expires_at: now + timeout,
			headers: Vec::with_capacity(BATCH_SIZE),
		}];
		supplier
	}

	fn download_for(headers: &[BlockHeader], target: u64) -> HeaderPibdDownload {
		let context_id = headers[0].pow.proof.context_id;
		let mut hashes = vec![headers[0].prev_hash];
		hashes.extend(
			headers
				.chunks_exact(BATCH_SIZE)
				.take((target / HEADERS_PER_BATCH as u64) as usize)
				.map(|batch| batch.last().unwrap().hash(context_id).unwrap()),
		);
		HeaderPibdDownload::new(&hashes, hash(42), target, 0).unwrap()
	}

	// Resume from height 700: the first remaining task must start at checkpoint 512.
	// Reject missing checkpoint hashes and already-reached targets, but allow a final
	// partial range whose target has no following checkpoint hash.
	#[test]
	fn tasks_resume_at_checkpoint_and_require_all_checkpoint_hashes() {
		let hashes = vec![hash(1), hash(2), hash(3), hash(4)];
		let download = HeaderPibdDownload::new(&hashes, hash(42), 1536, 700).unwrap();
		assert_eq!(download.tasks.len(), 2);
		assert_eq!(download.tasks[0].height, 512);
		assert_eq!(download.tasks[1].end_hash, Some(hash(4)));
		assert!(HeaderPibdDownload::new(&hashes[..3], hash(42), 1536, 0).is_err());
		for current_height in [1536, 1537] {
			assert!(matches!(
				HeaderPibdDownload::new(&hashes, hash(42), 1536, current_height),
				Err(Error::Other(message)) if message == "Header download target already reached"
			));
		}
		let partial = HeaderPibdDownload::new(&hashes[..2], hash(42), 600, 512).unwrap();
		assert_eq!(partial.tasks.len(), 1);
		assert_eq!(partial.tasks[0].end_hash, None);
	}

	// Assign two ranges to one peer, interleave their pages, and repeat every page.
	// Unassigned responses and other peers are ignored; each task must contain exactly
	// its own 512 headers, with duplicates leaving its original deadline unchanged.
	#[test]
	fn interleaved_and_repeated_pages_fill_only_the_assigned_task() {
		let first = dummy_headers(0, hash(1));
		let second = dummy_headers(512, first.last().unwrap().hash(0).unwrap());
		let all = [first.clone(), second.clone()].concat();
		let mut download = download_for(&all, 1024);
		let now = Instant::now();
		assert!(!download
			.receive_headers(&addr(1), &first[..32], 480, 0)
			.unwrap());
		assert!(download.tasks.iter().all(|task| task.requests.is_empty()));
		for task in &mut download.tasks {
			assign(
				task,
				addr(1),
				now,
				Duration::from_secs(pibd_params::SYNC_REQUESTS_TIMEOUT_SECS as u64),
			);
		}
		assert!(!download
			.receive_headers(&addr(2), &second[..32], 480, 0)
			.unwrap());
		for offset in (0..512).step_by(32) {
			for batch in [&second, &first] {
				assert!(download
					.receive_headers(
						&addr(1),
						&batch[offset..offset + 32],
						(480 - offset) as u64,
						0
					)
					.unwrap());
				assert!(download
					.receive_headers(
						&addr(1),
						&batch[offset..offset + 32],
						(480 - offset) as u64,
						0
					)
					.unwrap());
			}
		}
		assert!(download.tasks.iter().all(HeaderPibdTask::is_ready));
		assert_eq!(download.tasks[0].requests[0].headers, first);
		assert_eq!(download.tasks[1].requests[0].headers, second);
		assert!(download.tasks.iter().all(|task| task.requests[0].expires_at
			== now + Duration::from_secs(pibd_params::SYNC_REQUESTS_TIMEOUT_SECS as u64)));
	}

	// A forward gap can be a delayed response after a retry. Ignore it without
	// discarding the buffered prefix or extending the whole-response deadline.
	#[test]
	fn skipped_pages_preserve_buffer_and_deadline() {
		let headers = dummy_headers(0, hash(1));
		let now = Instant::now();
		let timeout = Duration::from_secs(pibd_params::SYNC_REQUESTS_TIMEOUT_SECS as u64);
		for received in [0, 32] {
			let mut download = download_for(&headers, 512);
			let _supplier = assign(&mut download.tasks[0], addr(1), now, timeout);
			if received > 0 {
				download
					.receive_headers(&addr(1), &headers[..received], 480, 0)
					.unwrap();
			}
			let before_gap = download.tasks[0].requests[0].last_progress_at;
			let offset = received + 32;
			assert!(download
				.receive_headers(
					&addr(1),
					&headers[offset..offset + 32],
					(480 - offset) as u64,
					0
				)
				.unwrap());
			let request = &download.tasks[0].requests[0];
			assert_eq!(request.headers, headers[..received]);
			assert_eq!(request.last_progress_at, before_gap);
			assert_eq!(request.expires_at, now + timeout);
			download.expire_tasks(now + timeout, 1).unwrap();
			assert!(download.tasks[0].requests.is_empty());
		}
	}

	// Expire a partial response and retry with the same peer. Its delayed tail must
	// not reset the retry or ban the peer, and a fresh response must still complete.
	#[test]
	fn late_pages_after_same_peer_retry_do_not_ban_peer() {
		let f = HeaderSyncFixture::new();
		let _receiver = f.peer(1, 512);
		let headers = dummy_headers(0, hash(1));
		let mut download = download_for(&headers, 512);
		let now = Instant::now();
		let timeout = Duration::from_secs(pibd_params::SYNC_REQUESTS_TIMEOUT_SECS as u64);
		let _old_supplier = assign(&mut download.tasks[0], addr(1), now, timeout);
		download
			.receive_headers(&addr(1), &headers[..160], 352, 0)
			.unwrap();
		let retried_at = now + timeout;
		download.expire_tasks(retried_at, 1).unwrap();
		assert!(download.tasks[0].requests.is_empty());
		let supplier = assign(&mut download.tasks[0], addr(1), retried_at, timeout);

		for offset in (160..512).step_by(32) {
			assert!(download
				.receive_headers(
					&addr(1),
					&headers[offset..offset + 32],
					(480 - offset) as u64,
					0
				)
				.unwrap());
			let request = &download.tasks[0].requests[0];
			assert!(request.headers.is_empty());
			assert_eq!(request.last_progress_at, retried_at);
			assert_eq!(request.expires_at, retried_at + timeout);
		}
		assert_eq!(
			supplier
				.tracker()
				.read()
				.get_average_latency(RequestType::Run),
			None
		);
		f.peers.apply_tracker_cleanup();
		assert!(!f.peers.is_banned(&addr(1)).unwrap());
		for offset in (0..512).step_by(32) {
			assert!(download
				.receive_headers(
					&addr(1),
					&headers[offset..offset + 32],
					(480 - offset) as u64,
					0
				)
				.unwrap());
		}
		assert!(download.tasks[0].is_ready());
		assert_eq!(download.tasks[0].requests[0].headers, headers);
		// Direct sync delivery must not record a second transport sample.
		assert_eq!(
			supplier
				.tracker()
				.read()
				.get_average_latency(RequestType::Run),
			None
		);
	}

	// A height gap inside an accepted page is still bad data, including in terminal padding.
	#[test]
	fn height_gaps_within_pages_reject_the_response_immediately() {
		let headers = dummy_headers(0, hash(1));
		let now = Instant::now();
		for target in [1, 512] {
			let mut download = download_for(&headers, target);
			assign(
				&mut download.tasks[0],
				addr(1),
				now,
				Duration::from_secs(pibd_params::SYNC_REQUESTS_TIMEOUT_SECS as u64),
			);
			let mut page = headers[..32].to_vec();
			page[8].height += 1;
			assert!(download.receive_headers(&addr(1), &page, 480, 0).unwrap());
			assert!(download.tasks[0].requests.is_empty());
		}
	}

	// End a wire response after only 32 headers, expire the incomplete task, and reassign it.
	// The short response must not extend the deadline; only the new supplier can complete
	// the retry, while a late response from the previous supplier is ignored.
	#[test]
	fn incomplete_response_keeps_its_deadline_and_retry_ignores_old_supplier() {
		let headers = dummy_headers(0, hash(1));
		let mut download = download_for(&headers, 512);
		let now = Instant::now();
		let _old_supplier = assign(
			&mut download.tasks[0],
			addr(1),
			now,
			Duration::from_secs(pibd_params::SYNC_REQUESTS_TIMEOUT_SECS as u64),
		);
		// Even an explicitly short wire reply is still missing most of the task.
		assert!(download
			.receive_headers(&addr(1), &headers[..32], 0, 0)
			.unwrap());
		assert_eq!(
			download.tasks[0].requests[0].expires_at,
			now + Duration::from_secs(pibd_params::SYNC_REQUESTS_TIMEOUT_SECS as u64)
		);
		// The expiration loop resets the incomplete task before it is retried.
		download
			.expire_tasks(
				now + Duration::from_secs(pibd_params::SYNC_REQUESTS_TIMEOUT_SECS as u64),
				1,
			)
			.unwrap();
		assert!(download.tasks[0].requests.is_empty());
		assign(
			&mut download.tasks[0],
			addr(2),
			now + Duration::from_secs(pibd_params::SYNC_REQUESTS_TIMEOUT_SECS as u64),
			Duration::from_secs(pibd_params::SYNC_REQUESTS_TIMEOUT_SECS as u64),
		);
		assert!(!download.receive_headers(&addr(1), &headers, 0, 0).unwrap());
		assert!(download.receive_headers(&addr(2), &headers, 0, 0).unwrap());
		assert!(download.tasks[0].is_ready());
	}

	// Deliver pages after the deadline but before running expiration, with and without
	// completing the range. A complete task survives and records its full latency;
	// an incomplete task is reset when the expiration loop finally runs.
	#[test]
	fn late_pages_are_processed_before_the_expiration_loop() {
		let headers = dummy_headers(0, hash(1));
		let timeout = Duration::from_secs(pibd_params::SYNC_REQUESTS_TIMEOUT_SECS as u64);
		let sent_at = Instant::now();
		let deadline = sent_at + timeout;
		let received_at = deadline + Duration::from_secs(1);
		for complete in [false, true] {
			let mut download = download_for(&headers, 512);
			let supplier = assign(&mut download.tasks[0], addr(1), sent_at, timeout);
			assert!(download
				.receive_headers(&addr(1), &headers[..32], 480, 0)
				.unwrap());
			let request = &download.tasks[0].requests[0];
			assert_eq!(request.headers.len(), 32);
			assert_eq!(request.expires_at, deadline);
			if complete {
				assert!(download
					.receive_headers(&addr(1), &headers[32..], 0, 0)
					.unwrap());
			}
			download.expire_tasks(received_at, 1).unwrap();
			if complete {
				assert!(download.tasks[0].is_ready());
				assert_eq!(download.tasks[0].requests[0].peer, addr(1));
				assert_eq!(
					supplier
						.tracker()
						.read()
						.get_average_latency(RequestType::Run),
					None
				);
			} else {
				assert!(download.tasks[0].requests.is_empty());
				assert_eq!(
					supplier
						.tracker()
						.read()
						.get_average_latency(RequestType::Run),
					Some(timeout)
				);
			}
		}
	}

	// Give three tasks partial buffers and expired deadlines, then grow a shrunken window.
	// Only tasks inside each current window are reset; deferred requests retain their
	// peer, timestamps, and buffered header until their turn enters the window.
	#[test]
	fn expiration_uses_current_window_and_preserves_deferred_tasks() {
		global::set_local_chain_type(global::ChainTypes::AutomatedTesting);
		let mut download = HeaderPibdDownload::new(&[hash(1); 4], hash(42), 1536, 0).unwrap();
		let now = Instant::now();
		let timeout = Duration::from_secs(10);
		let mut suppliers = Vec::new();
		for task in &mut download.tasks {
			suppliers.push(assign(task, addr(1), now, timeout));
			let mut header = BlockHeader::default(0);
			header.height = task.height + 1;
			task.requests[0].headers.push(header);
		}
		download.expire_tasks(now, 3).unwrap();
		// Shrink the window, then allow deferred tasks back into it.
		for task_limit in [1, 2, 3] {
			download.expire_tasks(now + timeout, task_limit).unwrap();
			for (index, task) in download.tasks.iter().enumerate() {
				if index < task_limit {
					assert!(task.requests.is_empty());
				} else {
					let request = &task.requests[0];
					assert_eq!(request.peer, addr(1));
					assert_eq!(request.last_progress_at, now);
					assert_eq!(request.expires_at, now + timeout);
					assert_eq!(request.headers.len(), 1);
					assert_eq!(request.headers[0].height, task.height + 1);
				}
			}
		}
	}

	// A four-second sample for the complete response gives the next attempt
	// a twelve-second timeout. The original deadline stays fixed.
	#[test]
	fn timeout_uses_complete_response_latency_and_is_fixed_per_attempt() {
		let headers = dummy_headers(0, hash(1));
		let mut download = download_for(&headers, 512);
		let now = Instant::now();
		let timeout = Duration::from_secs(pibd_params::SYNC_REQUESTS_TIMEOUT_SECS as u64);
		let supplier = assign(&mut download.tasks[0], addr(1), now, timeout);
		assert_eq!(
			supplier.get_request_timeout(RequestType::Run),
			Duration::from_secs(pibd_params::SYNC_REQUESTS_TIMEOUT_SECS as u64)
		);
		download
			.receive_headers(&addr(1), &headers[..32], 480, 0)
			.unwrap();
		assert_eq!(
			supplier
				.tracker()
				.read()
				.get_average_latency(RequestType::Run),
			None
		);
		download
			.receive_headers(&addr(1), &headers[32..], 0, 0)
			.unwrap();
		// This fixture bypasses Protocol::consume. Supply the four-second
		// sample that the P2P tracker records on the terminal header page.
		assert_eq!(
			supplier
				.tracker()
				.read()
				.get_average_latency(RequestType::Run),
			None
		);
		supplier
			.tracker()
			.write()
			.add_latency_duration(RequestType::Run, Duration::from_secs(4));
		let retry_timeout = supplier.get_request_timeout(RequestType::Run);
		assert_eq!(retry_timeout, Duration::from_secs(12));
		assert_eq!(
			download.tasks[0].requests[0].expires_at,
			now + Duration::from_secs(pibd_params::SYNC_REQUESTS_TIMEOUT_SECS as u64)
		);
		// A shorter adaptive deadline still records the configured maximum.
		download.tasks[0].requests.clear();
		assign(&mut download.tasks[0], addr(1), now, retry_timeout);
		download.tasks[0].requests[0].supplier = Arc::downgrade(&supplier);
		download.expire_tasks(now + retry_timeout, 1).unwrap();
		assert_eq!(
			supplier
				.tracker()
				.read()
				.get_average_latency(RequestType::Run),
			Some((Duration::from_secs(4) + timeout) / 2)
		);
		assert_eq!(supplier.get_request_timeout(RequestType::Run), timeout);
		// Extremely fast and slow samples must respect the minimum and configured maximum.
		for _ in 0..15 {
			supplier
				.tracker()
				.write()
				.add_latency_duration(RequestType::Run, Duration::from_millis(1));
		}
		assert_eq!(
			supplier.get_request_timeout(RequestType::Run),
			Duration::from_millis(4002)
		);
		for _ in 0..15 {
			supplier
				.tracker()
				.write()
				.add_latency_duration(RequestType::Run, Duration::from_secs(60));
		}
		assert_eq!(
			supplier.get_request_timeout(RequestType::Run),
			Duration::from_secs(pibd_params::SYNC_REQUESTS_TIMEOUT_SECS as u64)
		);
	}

	// Corrupt each range invariant independently, then replay a page with changed content
	// but the same header hash. Reject every defect, empty pages, and an overflowing
	// task height through errors rather than accepting the data or panicking.
	#[test]
	fn checkpoint_validation_rejects_bad_ranges_and_conflicting_duplicates() {
		let headers = dummy_headers(0, hash(1));
		let f = HeaderSyncFixture::new();
		for defect in 0..6 {
			let id = addr(defect + 1);
			let mut download = download_for(&headers, 512);
			let supplier = assign(
				&mut download.tasks[0],
				id.clone(),
				Instant::now(),
				Duration::from_secs(pibd_params::SYNC_REQUESTS_TIMEOUT_SECS as u64),
			);
			f.peers.add_connected(supplier.clone()).unwrap();
			let mut bad = headers.clone();
			match defect {
				0 => bad[0].prev_hash = hash(99),
				1 => bad[8].height += 1,
				2 => bad[8].prev_hash = hash(99),
				3 => download.tasks[0].end_hash = Some(hash(99)),
				4 => bad[8].pow.proof.context_id = 99,
				_ => {
					// Unlike genesis, a later starting hash comes from the elected root.
					download.tasks[0].height = 512;
					download.target = 1024;
					bad = dummy_headers(512, hash(99));
					download.tasks[0].end_hash = Some(bad.last().unwrap().hash(0).unwrap());
				}
			}
			assert!(download.receive_headers(&id, &bad, 0, 0).unwrap());
			assert!(download.tasks[0].requests.is_empty(), "defect {}", defect);
			// Each defect, including either checkpoint mismatch, counts as an ordinary
			// error. A second error should therefore trigger a ban.
			f.peers.apply_tracker_cleanup();
			assert!(!f.peers.is_banned(&id).unwrap(), "defect {}", defect);
			supplier.report_event(mwc_p2p::EventType::Error("later error".into()));
			f.peers.apply_tracker_cleanup();
			assert!(f.peers.is_banned(&id).unwrap(), "defect {}", defect);
		}
		let mut download = download_for(&headers, 512);
		assign(
			&mut download.tasks[0],
			addr(1),
			Instant::now(),
			Duration::from_secs(pibd_params::SYNC_REQUESTS_TIMEOUT_SECS as u64),
		);
		download.tasks[0]
			.receive(0, &headers[..32], 480, 512, 0)
			.unwrap();
		let mut duplicate = headers[..32].to_vec();
		duplicate[8].timestamp += mwc_crates::chrono::Duration::seconds(1);
		assert_eq!(duplicate[8].hash(0).unwrap(), headers[8].hash(0).unwrap());
		assert!(download.tasks[0]
			.receive(0, &duplicate, 480, 512, 0)
			.is_err());
		assert!(matches!(
			download.tasks[0].receive(0, &[], 0, 512, 0),
			Err(Error::InvalidBlocksSeries(_))
		));
		download.tasks[0].height = u64::MAX;
		assert!(matches!(
			download.tasks[0].receive(0, &headers[..1], 511, u64::MAX, 0),
			Err(Error::Other(_))
		));
	}

	struct HeaderSyncFixture {
		sync: HeaderPibdSync,
		peers: Arc<Peers>,
		_chain_dir: TempDir,
		_peer_dir: TempDir,
	}

	impl HeaderSyncFixture {
		fn new() -> Self {
			Self::with_context(0)
		}

		fn with_context(context_id: u32) -> Self {
			if context_id != 0 {
				global::init_global_chain_type(context_id, global::ChainTypes::AutomatedTesting)
					.unwrap();
				global::init_global_nrd_enabled(context_id, false).unwrap();
			}
			global::set_local_chain_type(global::ChainTypes::AutomatedTesting);
			global::set_local_nrd_enabled(false);
			let secp = Secp256k1::with_caps(ContextFlag::Commit).unwrap();
			let chain_dir = TempDir::new().unwrap();
			let chain = Arc::new(
				Chain::init(
					&secp,
					context_id,
					chain_dir.path().to_str().unwrap().into(),
					Arc::new(NoopAdapter {}),
					global::get_genesis_block(&secp, context_id).unwrap(),
					pow::verify_size,
					false,
					HashSet::new(),
					None,
					None,
					false,
				)
				.unwrap(),
			);
			let peer_dir = TempDir::new().unwrap();
			let store =
				mwc_p2p::store::PeerDataStore::new(context_id, peer_dir.path().to_str().unwrap())
					.unwrap();
			Self {
				sync: HeaderPibdSync::new(chain),
				peers: Arc::new(Peers::new(
					store,
					Arc::new(DummyAdapter {}),
					&mwc_p2p::P2PConfig::default(),
					Arc::new(NodeSyncStatus::new(false)),
				)),
				_chain_dir: chain_dir,
				_peer_dir: peer_dir,
			}
		}

		fn age_requests(&self, elapsed: Duration) {
			let mut state = self.sync.download.lock();
			for task in &mut state.as_mut().unwrap().tasks {
				for request in &mut task.requests {
					request.last_progress_at -= elapsed;
					request.expires_at -= elapsed;
				}
			}
		}

		fn peer(&self, id: u8, target: u64) -> mwc_crates::crossbeam::channel::Receiver<Msg> {
			let info = PeerInfo {
				capabilities: Capabilities::HEADERS_HASH | Capabilities::HEADER_HIST,
				user_agent: "header-task-test".into(),
				version: ProtocolVersion::local(),
				addr: addr(id),
				direction: Direction::Outbound,
				live_info: Arc::new(RecursiveRwLock::new(PeerLiveInfo::new(
					pow::Difficulty::min(),
				))),
				tx_base_fee: 0,
			};
			info.update(
				target + u64::from(global::state_sync_threshold(0, PibdArchive::Current)),
				pow::Difficulty::min(),
			);
			let (peer, receiver) = Peer::connected_for_test(info, 0, Arc::new(DummyAdapter {}));
			self.peers.add_connected(Arc::new(peer)).unwrap();
			receiver
		}

		fn peer_with_latency(
			&self,
			id: u8,
			target: u64,
			millis: u64,
		) -> mwc_crates::crossbeam::channel::Receiver<Msg> {
			let receiver = self.peer(id, target);
			self.peers
				.get_connected_peer(&addr(id))
				.unwrap()
				.tracker()
				.write()
				.add_latency_duration(RequestType::Run, Duration::from_millis(millis));
			receiver
		}
	}

	impl Drop for HeaderSyncFixture {
		fn drop(&mut self) {
			let context_id = self.sync.chain.get_context_id();
			pipe::release_context_data(context_id);
			if context_id != 0 {
				global::release_context_data(context_id);
			}
		}
	}

	// Connect peers with matching, missing, or different archive commitments and schedule.
	// Only eligible agreed peers receive tasks, within the buffer and per-peer limits.
	// A timeout can reduce the allowance while other requests are in flight.
	#[test]
	fn scheduler_uses_agreed_peers_and_existing_limits_without_duplicate_sends() {
		let mut f = HeaderSyncFixture::new();
		f.sync.pibd_params = Arc::new(PibdParams::with_cpu_count_for_test(4));
		let target = 51200;
		let first = f.peer_with_latency(1, target, 400);
		let second = f.peer_with_latency(2, target, 8000);
		let uncommitted = f.peer(3, target);
		let other_height = f.peer(4, target + global::txhashset_archive_interval(0));
		let mut download =
			HeaderPibdDownload::new(&vec![hash(1); 101], hash(42), target, 0).unwrap();
		download.agreed_peers = [addr(1), addr(2), addr(4)].into_iter().collect();
		*f.sync.download.lock() = Some(download);
		let _work = f.sync.work_lock.lock();
		assert_eq!(f.sync.send_requests(&f.peers).unwrap(), 2);
		assert_eq!(first.try_iter().count(), 4);
		assert_eq!(second.try_iter().count(), 3);
		assert_eq!(uncommitted.try_iter().count(), 0);
		assert_eq!(other_height.try_iter().count(), 0);
		{
			let download = f.sync.download.lock();
			for (index, task) in download.as_ref().unwrap().tasks.iter().enumerate() {
				let Some(request) = task.requests.first() else {
					continue;
				};
				if request.peer == addr(2) {
					assert!(index >= 19);
				}
				let supplier = f.peers.get_connected_peer(&request.peer).unwrap();
				assert_eq!(
					request.expires_at - request.last_progress_at,
					supplier.get_request_timeout(RequestType::Run)
				);
			}
		}
		f.sync.send_requests(&f.peers).unwrap();
		assert_eq!(first.try_iter().count() + second.try_iter().count(), 0);
		{
			let mut state = f.sync.download.lock();
			let task = &mut state.as_mut().unwrap().tasks[0];
			let request = &mut task.requests[0];
			request
				.headers
				.push(dummy_headers(task.height, task.hash)[0].clone());
			request.expires_at = Instant::now();
		}
		f.sync.send_requests(&f.peers).unwrap();
		// Both peers now have three live requests and a limit of three.
		assert!(first.is_empty() && second.is_empty());
		assert!(f.sync.download.lock().as_ref().unwrap().tasks[0]
			.requests
			.is_empty());

		// Completing the next batch frees a peer slot while the front is still missing.
		{
			let mut state = f.sync.download.lock();
			let task = &mut state.as_mut().unwrap().tasks[1];
			task.requests[0].headers = dummy_headers(task.height, task.hash);
		}
		f.sync.send_requests(&f.peers).unwrap();
		assert_eq!(first.try_iter().count(), 1);
		assert_eq!(second.try_iter().count(), 0);
		{
			let state = f.sync.download.lock();
			let tasks = &state.as_ref().unwrap().tasks;
			assert!(tasks[0].requests[0].headers.is_empty());
			assert!(tasks[1].is_ready());
		}

		// A stalled front task plus ready later tasks fill the memory window.
		let window = f.sync.pibd_params.get_headers_buffer_len();
		let mut suppliers = Vec::new();
		{
			let mut state = f.sync.download.lock();
			let state = state.as_mut().unwrap();
			for task in state.tasks.iter_mut().take(window) {
				suppliers.push(assign(
					task,
					addr(1),
					Instant::now() - Duration::from_secs(16),
					Duration::from_secs(pibd_params::SYNC_REQUESTS_TIMEOUT_SECS as u64),
				));
				if task.height > 0 {
					task.requests[0].headers = dummy_headers(task.height, task.hash);
				}
			}
		}
		f.sync.send_requests(&f.peers).unwrap();
		assert_eq!(first.try_iter().count(), 0);
		assert_eq!(second.try_iter().count(), 1);
		assert_eq!(
			f.sync.download.lock().as_ref().unwrap().tasks[0]
				.requests
				.len(),
			2
		);
		assert!(f
			.sync
			.download
			.lock()
			.as_ref()
			.unwrap()
			.tasks
			.iter()
			.skip(window)
			.all(|task| task.requests.is_empty()));
	}

	#[test]
	fn front_batch_gets_one_delayed_backup_before_the_window_fills() {
		let f = HeaderSyncFixture::new();
		let target = HEADERS_PER_BATCH as u64 * 100;
		let mut download =
			HeaderPibdDownload::new(&vec![hash(1); 101], hash(42), target, 0).unwrap();
		let mut receivers = Vec::new();
		for id in 1..=4 {
			receivers.push(f.peer_with_latency(id, target, u64::from(id) * 10));
			download.agreed_peers.insert(addr(id));
		}
		*f.sync.download.lock() = Some(download);
		let _work = f.sync.work_lock.lock();
		f.sync.send_requests(&f.peers).unwrap();
		let per_peer = f.sync.pibd_params.get_segments_request_per_peer();
		for receiver in &receivers {
			assert_eq!(receiver.try_iter().count(), per_peer);
		}
		{
			let mut state = f.sync.download.lock();
			let tasks = &mut state.as_mut().unwrap().tasks;
			// After the first round all four peers are eligible at every height.
			for (task, id) in tasks.iter().take(4 * per_peer).zip((1..=4).cycle()) {
				assert_eq!(task.requests[0].peer, addr(id));
			}
			assert!(tasks.iter().all(|task| task.requests.len() <= 1));
			assert!(tasks.back().unwrap().requests.is_empty());
			tasks[0].requests[0].last_progress_at -= Duration::from_millis(2500);
			for task in tasks.iter_mut().skip(1).take(3) {
				task.requests[0].headers = dummy_headers(task.height, task.hash);
			}
		}
		f.sync.send_requests(&f.peers).unwrap();
		{
			let mut state = f.sync.download.lock();
			let tasks = &mut state.as_mut().unwrap().tasks;
			assert_eq!(tasks[0].requests.len(), 2);
			assert_eq!(tasks[0].requests[1].peer, addr(2));
			assert!(tasks.iter().skip(1).all(|task| task.requests.len() <= 1));
			let latest = tasks[0].requests[1].last_progress_at;
			let latency = Duration::from_millis(30);
			tasks[0].requests.swap(0, 1);
			assert!(!tasks[0].can_request(latest + latency, &addr(3), latency, true));
			assert!(tasks[0].can_request(
				latest + Duration::from_millis(31),
				&addr(3),
				latency,
				true
			));
			tasks[0].requests.truncate(1);
			tasks[0].requests[0].headers = dummy_headers(0, hash(1));
		}
		f.sync.send_requests(&f.peers).unwrap();
		let state = f.sync.download.lock();
		let tasks = &state.as_ref().unwrap().tasks;
		assert!(tasks[0].is_ready());
		assert_eq!(tasks[0].requests.len(), 1);
		assert_eq!(tasks[4].requests.len(), 1);
	}

	#[test]
	fn fast_candidate_can_cover_a_slow_peer_before_its_timeout() {
		let f = HeaderSyncFixture::new();
		let target = global::txhashset_archive_interval(0);
		let headers = dummy_headers(0, hash(1));
		let mut download = download_for(&headers, target);
		let slow_messages = f.peer(1, target);
		let fast_messages = f.peer(2, target);
		let unmeasured_messages = f.peer(3, target);
		download.agreed_peers = [addr(1), addr(2), addr(3)].into_iter().collect();
		let slow = f.peers.get_connected_peer(&addr(1)).unwrap();
		slow.record_response_timeout(RequestType::Run);
		let fast = f.peers.get_connected_peer(&addr(2)).unwrap();
		fast.tracker()
			.write()
			.add_latency_duration(RequestType::Run, Duration::from_millis(200));
		download.tasks[0]
			.assign(&slow, Instant::now() - Duration::from_secs(1))
			.unwrap();
		*f.sync.download.lock() = Some(download);
		let _work = f.sync.work_lock.lock();
		f.sync.send_requests(&f.peers).unwrap();
		assert!(slow_messages.is_empty());
		assert_eq!(fast_messages.len(), 1);
		f.age_requests(Duration::from_millis(400));
		f.sync.send_requests(&f.peers).unwrap();
		assert!(unmeasured_messages.is_empty());
		f.age_requests(Duration::from_secs(1));
		f.sync.send_requests(&f.peers).unwrap();
		assert_eq!(unmeasured_messages.len(), 1);
		let mut state = f.sync.download.lock();
		let download = state.as_mut().unwrap();
		assert_eq!(download.tasks[0].requests.len(), 3);
		assert!(download.receive_headers(&addr(2), &headers, 0, 0).unwrap());
		assert!(download.tasks[0].is_ready());
		assert_eq!(download.tasks[0].requests[0].peer, addr(2));
	}

	#[test]
	fn only_a_stalled_front_batch_gets_a_backup_after_partial_delivery() {
		let headers = dummy_headers(0, hash(1));
		let mut download = download_for(&headers, 512);
		let task = &mut download.tasks[0];
		let sent = Instant::now() - Duration::from_secs(5);
		let _peer = assign(task, addr(1), sent, Duration::from_secs(30));
		let candidate = addr(2);
		let latency = Duration::from_millis(200);
		task.receive(0, &headers[..192], 320, 512, 0).unwrap();
		let progress = task.requests[0].last_progress_at;
		assert!(progress > sent);
		assert!(!task.can_request(progress + latency, &candidate, latency, true));
		task.receive(0, &headers[..192], 320, 512, 0).unwrap();
		assert_eq!(task.requests[0].last_progress_at, progress);
		let stalled = progress + latency + Duration::from_millis(1);
		assert!(!task.can_request(stalled, &candidate, latency, false));
		assert!(task.can_request(stalled, &candidate, latency, true));
		assert!(!task.can_request(stalled, &addr(1), latency, true));
		assert_eq!(task.requests[0].expires_at, sent + Duration::from_secs(30));
		task.receive(0, &headers[192..], 0, 512, 0).unwrap();
		assert!(!task.can_request(stalled + latency, &candidate, latency, true));
	}

	#[test]
	fn header_requests_respect_peer_and_batch_limits() {
		for (peer_count, batches) in [(2, 10), (10, 10), (8, 3), (15, 1)] {
			let mut f = HeaderSyncFixture::new();
			f.sync.pibd_params = Arc::new(PibdParams::with_cpu_count_for_test(4));
			let per_peer = f.sync.pibd_params.get_segments_request_per_peer();
			let interval = global::txhashset_archive_interval(0);
			let target = batches as u64 * HEADERS_PER_BATCH as u64 / interval * interval;
			let hashes: Vec<_> = (0..=target / HEADERS_PER_BATCH as u64)
				.map(|i| hash(i as u8))
				.collect();
			let mut download = HeaderPibdDownload::new(&hashes, hash(42), target, 0).unwrap();
			let receivers: Vec<_> = (1..=peer_count)
				.map(|id| {
					download.agreed_peers.insert(addr(id));
					f.peer_with_latency(id, target, 50)
				})
				.collect();
			*f.sync.download.lock() = Some(download);
			let _work = f.sync.work_lock.lock();
			for round in 1..=4 {
				f.sync.send_requests(&f.peers).unwrap();
				let mut sent = 0;
				for receiver in &receivers {
					assert!(receiver.len() <= per_peer.min(batches));
					sent += receiver.len();
				}
				assert_eq!(
					sent,
					(receivers.len() * per_peer.min(batches)).min(round.min(3) * batches)
				);
				f.age_requests(Duration::from_millis(200));
			}
			let download = f.sync.download.lock();
			for task in &download.as_ref().unwrap().tasks {
				let suppliers: HashSet<_> = task.requests.iter().map(|r| &r.peer).collect();
				assert!((1..=3).contains(&suppliers.len()));
				assert_eq!(suppliers.len(), task.requests.len());
			}
		}
	}

	#[test]
	fn expired_supplier_is_not_retried_while_another_supplier_is_delivering() {
		let f = HeaderSyncFixture::new();
		let target = global::txhashset_archive_interval(0);
		let headers = dummy_headers(0, hash(1));
		let first = f.peer(1, target);
		let second = f.peer(2, target);
		let mut download = download_for(&headers, target);
		download.agreed_peers = [addr(1), addr(2)].into_iter().collect();
		for id in [1, 2] {
			let peer = f.peers.get_connected_peer(&addr(id)).unwrap();
			peer.tracker()
				.write()
				.add_latency_duration(RequestType::Run, Duration::from_millis(100));
			download.tasks[0]
				.assign(&peer, Instant::now() - Duration::from_secs(2))
				.unwrap();
		}
		*f.sync.download.lock() = Some(download);
		let _work = f.sync.work_lock.lock();
		{
			let mut state = f.sync.download.lock();
			let download = state.as_mut().unwrap();
			download
				.receive_headers(&addr(1), &headers[..32], 480, 0)
				.unwrap();
			download
				.receive_headers(&addr(2), &headers[32..], 0, 0)
				.unwrap();
			let task = &mut download.tasks[0];
			assert!(!task.is_ready());
			let second = task
				.requests
				.iter_mut()
				.find(|r| r.peer == addr(2))
				.unwrap();
			assert!(second.headers.is_empty());
			second.expires_at = second.last_progress_at;
		}
		f.sync.send_requests(&f.peers).unwrap();
		assert_eq!(first.try_iter().count(), 0);
		assert_eq!(second.try_iter().count(), 0);

		let mut state = f.sync.download.lock();
		let download = state.as_mut().unwrap();
		assert_eq!(download.tasks[0].requests.len(), 1);
		assert_eq!(download.tasks[0].requests[0].headers, headers[..32]);
		assert!(download
			.receive_headers(&addr(1), &headers[32..], 0, 0)
			.unwrap());
		// A late, even malformed, losing response must be ignored before validation.
		assert!(!download
			.receive_headers(&addr(2), &headers, u64::MAX, 0)
			.unwrap());
		download
			.expire_tasks(Instant::now() + Duration::from_secs(60), 1)
			.unwrap();
		let task = &download.tasks[0];
		assert!(task.is_ready());
		assert_eq!(task.requests.len(), 1);
		assert_eq!(task.requests[0].peer, addr(1));
		assert_eq!(task.requests[0].headers, headers);
	}

	#[test]
	fn bad_response_only_removes_its_supplier() {
		let f = HeaderSyncFixture::new();
		let headers = dummy_headers(0, hash(1));
		let mut download = download_for(&headers, 512);
		let _first = f.peer(1, 512);
		let _second = f.peer(2, 512);
		for id in [1, 2] {
			let peer = f.peers.get_connected_peer(&addr(id)).unwrap();
			download.tasks[0].assign(&peer, Instant::now()).unwrap();
		}
		download
			.receive_headers(&addr(2), &headers[..32], 480, 0)
			.unwrap();
		let mut bad = headers.clone();
		bad[511].prev_hash = hash(99);
		download.receive_headers(&addr(1), &bad, 0, 0).unwrap();
		assert_eq!(download.tasks[0].requests.len(), 1);
		assert!(!download.tasks[0].is_ready());
		download
			.receive_headers(&addr(2), &headers[32..], 0, 0)
			.unwrap();
		assert!(download.tasks[0].is_ready());
		assert_eq!(download.tasks[0].requests[0].peer, addr(2));
	}

	#[test]
	fn timed_out_peer_starts_at_the_last_task_and_has_three_slots_including_backups() {
		let mut f = HeaderSyncFixture::new();
		f.sync.pibd_params = Arc::new(PibdParams::with_cpu_count_for_test(4));
		let per_peer = f.sync.pibd_params.get_segments_request_per_peer();
		let task_count = per_peer + 1;
		let interval = global::txhashset_archive_interval(0);
		let target = task_count as u64 * HEADERS_PER_BATCH as u64 / interval * interval;
		let fast_messages = f.peer(1, target);
		let slow_messages = f.peer(2, target);
		let fast = f.peers.get_connected_peer(&addr(1)).unwrap();
		let slow = f.peers.get_connected_peer(&addr(2)).unwrap();
		for _ in 0..7 {
			fast.tracker()
				.write()
				.add_latency_duration(RequestType::Run, Duration::from_millis(50));
			slow.tracker()
				.write()
				.add_latency_duration(RequestType::Run, Duration::from_millis(1));
		}
		let hashes = vec![hash(1); (target / HEADERS_PER_BATCH as u64 + 1) as usize];
		let mut download = HeaderPibdDownload::new(&hashes, hash(42), target, 0).unwrap();
		download.agreed_peers = [addr(1), addr(2)].into_iter().collect();
		let now = Instant::now();
		let timeout_ms = u64::from(pibd_params::SYNC_REQUESTS_TIMEOUT_SECS) * 1000;
		download.tasks[0].requests = vec![HeaderPibdTaskRequest {
			peer: addr(2),
			supplier: Arc::downgrade(&slow),
			last_progress_at: now - Duration::from_millis(timeout_ms),
			expires_at: now,
			headers: Vec::new(),
		}];
		*f.sync.download.lock() = Some(download);
		let _work = f.sync.work_lock.lock();
		f.sync.send_requests(&f.peers).unwrap();
		// The seven samples now include six 1 ms responses and one timeout.
		assert_eq!(
			slow.tracker().read().get_average_latency(RequestType::Run),
			Some(Duration::from_millis((timeout_ms + 6) / 7))
		);
		assert_eq!(fast_messages.try_iter().count(), per_peer);
		assert_eq!(slow_messages.try_iter().count(), 1);
		{
			let mut state = f.sync.download.lock();
			let tasks = &mut state.as_mut().unwrap().tasks;
			assert_eq!(tasks.back().unwrap().requests[0].peer, addr(2));
			for task in tasks.iter_mut().take(per_peer) {
				task.requests[0].last_progress_at -= Duration::from_secs(5);
			}
		}
		f.sync.send_requests(&f.peers).unwrap();
		assert_eq!(slow_messages.try_iter().count(), 2);
		{
			let mut state = f.sync.download.lock();
			let last = state.as_mut().unwrap().tasks.back_mut().unwrap();
			last.requests[0].headers = dummy_headers(last.height, last.hash);
		}
		f.sync.send_requests(&f.peers).unwrap();
		assert_eq!(slow_messages.try_iter().count(), 1);
		let state = f.sync.download.lock();
		let tasks = &state.as_ref().unwrap().tasks;
		assert_eq!(tasks[0].requests[0].peer, addr(1));
		assert_eq!(tasks[0].requests[1].peer, addr(2));
		assert_eq!(tasks[1].requests[1].peer, addr(2));
		assert_eq!(tasks[2].requests[1].peer, addr(2));
		assert!(tasks.iter().skip(3).all(|task| task.requests.len() == 1));
	}

	#[test]
	fn header_queue_rounds_up_per_peer_and_respects_the_pibd_limit() {
		let mut f = HeaderSyncFixture::new();
		f.sync.pibd_params = Arc::new(PibdParams::with_cpu_count_for_test(3));
		let target = HEADERS_PER_BATCH as u64 * 100;
		let mut download =
			HeaderPibdDownload::new(&vec![hash(1); 101], hash(42), target, 0).unwrap();
		let cases = [
			(1, 25, 6),
			(2, 399, 5),
			(3, 400, 4),
			(4, 799, 4),
			(5, 800, 3),
			(6, 1200, 3),
		];
		let receivers = cases.map(|(id, millis, expected)| {
			download.agreed_peers.insert(addr(id));
			(f.peer_with_latency(id, target, millis), expected)
		});
		*f.sync.download.lock() = Some(download);
		let _work = f.sync.work_lock.lock();
		f.sync.send_requests(&f.peers).unwrap();
		f.sync.send_requests(&f.peers).unwrap();
		for (receiver, expected) in receivers {
			assert_eq!(receiver.len(), expected);
		}
	}

	#[test]
	fn slow_peer_keeps_two_requests_in_flight_until_the_next_refill() {
		let mut f = HeaderSyncFixture::new();
		f.sync.pibd_params = Arc::new(PibdParams::with_cpu_count_for_test(4));
		let interval = global::txhashset_archive_interval(0);
		let target = HEADERS_PER_BATCH as u64 * 4 / interval * interval;
		let messages = f.peer_with_latency(1, target, 1200);
		let headers = dummy_headers(0, hash(1));
		let end = headers.last().unwrap().hash(0).unwrap();
		let mut download =
			HeaderPibdDownload::new(&[hash(1), end, hash(3), hash(4)], hash(42), target, 0)
				.unwrap();
		download.agreed_peers.insert(addr(1));
		*f.sync.download.lock() = Some(download);
		let _work = f.sync.work_lock.lock();
		f.sync.send_requests(&f.peers).unwrap();
		assert_eq!(messages.try_iter().count(), 3);
		{
			let mut state = f.sync.download.lock();
			let download = state.as_mut().unwrap();
			assert!(download.receive_headers(&addr(1), &headers, 0, 0).unwrap());
			assert!(download.tasks[0].is_ready());
			for task in download.tasks.iter().skip(1).take(2) {
				assert!(!task.is_ready());
				assert_eq!(task.requests[0].peer, addr(1));
			}
			assert!(download.tasks[3].requests.is_empty());
		}
		f.sync.send_requests(&f.peers).unwrap();
		assert_eq!(messages.try_iter().count(), 1);
	}

	#[test]
	fn scheduler_starts_slower_peers_at_their_latency_ratio_index() {
		let mut f = HeaderSyncFixture::new();
		f.sync.pibd_params = Arc::new(PibdParams::with_cpu_count_for_test(4));
		let target = HEADERS_PER_BATCH as u64 * 100;
		let fast = f.peer_with_latency(1, target, 200);
		let slow = f.peer_with_latency(2, target, 1800);
		let mut download =
			HeaderPibdDownload::new(&vec![hash(1); 101], hash(42), target, 0).unwrap();
		download.agreed_peers = [addr(1), addr(2)].into_iter().collect();
		*f.sync.download.lock() = Some(download);
		let _work = f.sync.work_lock.lock();
		f.sync.send_requests(&f.peers).unwrap();
		assert_eq!(fast.try_iter().count(), 6);
		assert_eq!(slow.try_iter().count(), 3);
		let state = f.sync.download.lock();
		let tasks = &state.as_ref().unwrap().tasks;
		assert!(tasks
			.iter()
			.take(6)
			.all(|task| task.requests[0].peer == addr(1)));
		assert!(tasks
			.iter()
			.skip(6)
			.take(2)
			.all(|task| task.requests.is_empty()));
		assert_eq!(tasks[0].requests.len(), 1);
		assert_eq!(tasks[8].requests[0].peer, addr(2));
		assert_eq!(tasks[9].requests[0].peer, addr(2));
		assert_eq!(tasks[10].requests[0].peer, addr(2));
	}

	// Supply enough agreed peers to fill the header buffer while many more tasks remain.
	// Peers can use spare slots for duplicates only inside the first window.
	#[test]
	fn scheduler_uses_the_header_buffer_limit_for_outstanding_requests() {
		let f = HeaderSyncFixture::new();
		let target = HEADERS_PER_BATCH as u64 * 500;
		let task_limit = f.sync.pibd_params.get_headers_buffer_len();
		let per_peer = f.sync.pibd_params.get_segments_request_per_peer();
		let mut download =
			HeaderPibdDownload::new(&vec![hash(1); 501], hash(42), target, 0).unwrap();
		assert!(task_limit < download.tasks.len());
		let receivers: Vec<_> = (1..=task_limit.div_ceil(per_peer) + 1)
			.map(|id| {
				let id = u8::try_from(id).unwrap();
				download.agreed_peers.insert(addr(id));
				f.peer_with_latency(id, target, 50)
			})
			.collect();
		*f.sync.download.lock() = Some(download);
		let _work = f.sync.work_lock.lock();
		assert_eq!(f.sync.send_requests(&f.peers).unwrap(), receivers.len());
		assert_eq!(
			receivers.iter().map(|rx| rx.len()).sum::<usize>(),
			task_limit
		);
		f.age_requests(Duration::from_secs(2));
		f.sync.send_requests(&f.peers).unwrap();
		let requests: Vec<_> = receivers
			.iter()
			.map(|receiver| receiver.try_iter().count())
			.collect();
		assert!(requests.iter().all(|count| *count == per_peer));
		let state = f.sync.download.lock();
		let state = state.as_ref().unwrap();
		assert!(state
			.tasks
			.iter()
			.take(task_limit)
			.all(|task| !task.requests.is_empty()));
		assert!(state
			.tasks
			.iter()
			.skip(task_limit)
			.all(|task| task.requests.is_empty()));
	}

	// Occupy a peer's request allowance with tasks beyond the current processing window.
	// Live deadlines block new sends; elapsed deadlines allow new work inside the window.
	// Deferred request state remains intact and contributes no latency sample yet.
	#[test]
	fn requests_outside_current_window_occupy_slots_until_they_expire() {
		for expired in [false, true] {
			let f = HeaderSyncFixture::new();
			let target = HEADERS_PER_BATCH as u64 * 500;
			let receiver = f.peer(1, target);
			let task_limit = f.sync.pibd_params.get_headers_buffer_len();
			let per_peer = f.sync.pibd_params.get_segments_request_per_peer();
			let mut download =
				HeaderPibdDownload::new(&vec![hash(1); 501], hash(42), target, 0).unwrap();
			download.agreed_peers.insert(addr(1));
			assert!(task_limit + per_peer <= download.tasks.len());
			let now = Instant::now();
			let timeout = if expired {
				Duration::ZERO
			} else {
				Duration::from_secs(pibd_params::SYNC_REQUESTS_TIMEOUT_SECS as u64)
			};
			for task in download.tasks.iter_mut().skip(task_limit).take(per_peer) {
				assign(task, addr(1), now, timeout);
			}
			*f.sync.download.lock() = Some(download);
			let _work = f.sync.work_lock.lock();
			assert_eq!(f.sync.send_requests(&f.peers).unwrap(), 1);
			let expected_sends = if expired { per_peer.min(3) } else { 0 };
			assert_eq!(receiver.try_iter().count(), expected_sends);
			let state = f.sync.download.lock();
			let state = state.as_ref().unwrap();
			assert_eq!(
				state
					.tasks
					.iter()
					.take(task_limit)
					.filter(|task| !task.requests.is_empty())
					.count(),
				expected_sends
			);
			for task in state.tasks.iter().skip(task_limit).take(per_peer) {
				let request = &task.requests[0];
				assert_eq!(request.peer, addr(1));
				assert_eq!(request.expires_at, now + timeout);
			}
			assert!(state
				.tasks
				.iter()
				.flat_map(|task| &task.requests)
				.all(
					|request| request.supplier.upgrade().is_none_or(|supplier| supplier
						.tracker()
						.read()
						.get_average_latency(RequestType::Run)
						.is_none())
				));
		}
	}

	// With a target of one header, alternate test cases between silence and a one-header
	// reply: both still lack the required 512-header task response. Repeated expiration
	// scans fine each attempt once, and five failed attempts mark the supplier Defunct.
	#[test]
	fn empty_and_incomplete_tasks_are_fined_once_and_eventually_defunct() {
		for partial in [false, true] {
			let f = HeaderSyncFixture::new();
			let _receiver = f.peer(1, 10);
			let headers = dummy_headers(0, f.sync.chain.genesis().hash(0).unwrap());
			let mut download = download_for(&headers, 1);
			let now = Instant::now();
			for attempt in 0..5 {
				let supplier = f.peers.get_connected_peer(&addr(1)).unwrap();
				download.tasks[0].requests = vec![HeaderPibdTaskRequest {
					peer: addr(1),
					supplier: Arc::downgrade(&supplier),
					last_progress_at: now,
					expires_at: now
						+ Duration::from_secs(pibd_params::SYNC_REQUESTS_TIMEOUT_SECS as u64),
					headers: Vec::new(),
				}];
				if partial {
					download
						.receive_headers(&addr(1), &headers[..1], 0, 0)
						.unwrap();
				}
				assert!(!download.tasks[0].is_ready());
				for _ in 0..10 {
					f.peers.elapse_no_response_merge_interval(&addr(1));
					download
						.expire_tasks(
							now + Duration::from_secs(
								pibd_params::SYNC_REQUESTS_TIMEOUT_SECS as u64,
							),
							1,
						)
						.unwrap();
				}
				f.peers.apply_tracker_cleanup();
				assert!(!f.peers.is_banned(&addr(1)).unwrap());
				assert_eq!(
					f.peers.get_peer(&addr(1)).unwrap().flags == mwc_p2p::PeerState::Defunct,
					attempt == 4
				);
				assert_eq!(f.peers.get_connected_peer(&addr(1)).is_some(), attempt < 4);
			}
		}
	}

	#[test]
	fn disconnected_header_requests_do_not_add_timeout_penalties() {
		let f = HeaderSyncFixture::new();
		let _receiver = f.peer(1, 512);
		let headers = dummy_headers(0, hash(1));
		let mut download = download_for(&headers, 512);
		let now = Instant::now();
		let supplier = assign(
			&mut download.tasks[0],
			addr(1),
			now,
			Duration::from_secs(30),
		);
		for _ in 0..4 {
			f.peers.elapse_no_response_merge_interval(&addr(1));
			f.peers
				.get_connected_peer(&addr(1))
				.unwrap()
				.report_event(mwc_p2p::EventType::NoResponse("before disconnect".into()));
		}
		f.peers.elapse_no_response_merge_interval(&addr(1));
		// Keep the old Peer alive, as the connection reaper does. A different
		// connection at this address must not make its old request punishable.
		supplier.stop();
		download
			.expire_tasks(now + Duration::from_secs(60), 1)
			.unwrap();
		assert!(download.tasks[0].requests.is_empty());
		assert_eq!(
			supplier
				.tracker()
				.read()
				.get_average_latency(RequestType::Run),
			None
		);
		f.peers.apply_tracker_cleanup();
		assert!(!f.peers.is_banned(&addr(1)).unwrap());
		assert_eq!(
			f.peers.get_peer(&addr(1)).unwrap().flags,
			mwc_p2p::PeerState::Healthy
		);
	}

	#[test]
	fn reconnect_preserves_complete_header_batches_and_other_suppliers() {
		let f = HeaderSyncFixture::new();
		let first = dummy_headers(0, hash(1));
		let second = dummy_headers(512, first.last().unwrap().hash(0).unwrap());
		let third = dummy_headers(1024, second.last().unwrap().hash(0).unwrap());
		let mut download = download_for(&[first.clone(), second, third].concat(), 1536);
		let now = Instant::now();
		let suppliers: Vec<_> = download
			.tasks
			.iter_mut()
			.enumerate()
			.map(|(index, task)| {
				assign(
					task,
					addr(if index == 2 { 2 } else { 1 }),
					now,
					Duration::from_secs(30),
				)
			})
			.collect();
		download.tasks[0].requests[0].headers = first.clone();
		download.tasks[2].assign(&suppliers[0], now).unwrap();
		download.tasks[1].requests[0]
			.headers
			.push(BlockHeader::default(0));
		*f.sync.download.lock() = Some(download);
		f.sync.clear_peer_requests(&addr(1));
		let download = f.sync.download.lock();
		let tasks = &download.as_ref().unwrap().tasks;
		assert_eq!(tasks[0].requests[0].headers, first);
		assert!(tasks[1].requests.is_empty());
		assert_eq!(tasks[2].requests.len(), 1);
		assert_eq!(tasks[2].requests[0].peer, suppliers[2].get_info().addr);
	}

	// Corrupt local request metadata so its deadline precedes its send time.
	// Repeated scheduling must return an error without recording latency or banning
	// the peer for this local inconsistency.
	#[test]
	fn invalid_request_deadline_returns_error_without_fining_peer() {
		let f = HeaderSyncFixture::new();
		let _receiver = f.peer(1, 512);
		let headers = dummy_headers(0, hash(1));
		let now = Instant::now();
		let mut download = download_for(&headers, 512);
		let supplier = assign(&mut download.tasks[0], addr(1), now, Duration::ZERO);
		download.tasks[0].requests[0].last_progress_at = now + Duration::from_secs(1);
		*f.sync.download.lock() = Some(download);
		for _ in 0..7 {
			assert!(matches!(
				f.sync.send_requests(&f.peers),
				Err(Error::Other(_))
			));
		}
		assert_eq!(
			supplier
				.tracker()
				.read()
				.get_average_latency(RequestType::Run),
			None
		);
		f.peers.apply_tracker_cleanup();
		assert!(!f.peers.is_banned(&addr(1)).unwrap());
	}

	// Fill two linked tasks with synthetic headers, then try to apply the queue.
	// The front task fails chain validation and is reset for retry; the complete later
	// task stays buffered, and the chain must remain at genesis.
	#[test]
	fn bad_front_task_is_retried_without_dropping_later_ready_tasks() {
		let f = HeaderSyncFixture::new();
		let first = dummy_headers(0, f.sync.chain.genesis().hash(0).unwrap());
		let second = dummy_headers(512, first.last().unwrap().hash(0).unwrap());
		let headers = [first, second].concat();
		let mut download = download_for(&headers, 1024);
		for (task, batch) in download.tasks.iter_mut().zip(headers.chunks(512)) {
			let supplier = assign(
				task,
				addr(1),
				Instant::now(),
				Duration::from_secs(pibd_params::SYNC_REQUESTS_TIMEOUT_SECS as u64),
			);
			if task.height == 0 {
				f.peers.add_connected(supplier).unwrap();
			}
			task.receive(0, batch, 0, 1024, 0).unwrap();
		}
		*f.sync.download.lock() = Some(download);
		f.sync.apply_ready_tasks().unwrap();
		let state = f.sync.download.lock();
		let tasks = &state.as_ref().unwrap().tasks;
		assert_eq!(tasks.len(), 2);
		assert!(tasks[0].requests.is_empty());
		assert!(tasks[1].is_ready());
		assert_eq!(f.sync.chain.header_head().unwrap().height, 0);

		// The batch matched the checkpoints but failed independent chain validation.
		f.peers
			.get_connected_peer(&addr(1))
			.unwrap()
			.report_event(mwc_p2p::EventType::Error("later error".into()));
		f.peers.apply_tracker_cleanup();
		assert!(f.peers.is_banned(&addr(1)).unwrap());
	}

	// Complete a task, then corrupt either the target or its starting height.
	// Applying inconsistent local metadata must return an error while preserving the
	// complete buffer and leaving the chain head unchanged.
	#[test]
	fn inconsistent_ready_task_returns_error_and_preserves_headers() {
		let f = HeaderSyncFixture::new();
		let headers = dummy_headers(0, f.sync.chain.genesis().hash(0).unwrap());
		for defect in 0..2 {
			let mut download = download_for(&headers, 1);
			assign(
				&mut download.tasks[0],
				addr(1),
				Instant::now(),
				Duration::from_secs(pibd_params::SYNC_REQUESTS_TIMEOUT_SECS as u64),
			);
			download.tasks[0].receive(0, &headers, 0, 1, 0).unwrap();
			if defect == 0 {
				download.target = 0;
			} else {
				download.tasks[0].height = 2;
			}
			*f.sync.download.lock() = Some(download);
			assert!(matches!(f.sync.apply_ready_tasks(), Err(Error::Other(_))));
			assert_eq!(
				f.sync.download.lock().as_ref().unwrap().tasks[0].requests[0].headers,
				headers
			);
			assert_eq!(f.sync.chain.header_head().unwrap().height, 0);
		}
	}

	// Assemble a complete task whose parent is absent from the local chain.
	// Both direct application and the receive path must propagate the orphan error
	// and retain the ready task so its headers are not lost.
	#[test]
	fn local_apply_failure_retains_the_complete_task() {
		let f = HeaderSyncFixture::new();
		let headers = dummy_headers(0, hash(99));
		let mut download = download_for(&headers, 1);
		let hashes = checkpoint_hashes(&[hash(99)], 1);
		download.root = *hashes.get_headers_root_hash();
		assign(
			&mut download.tasks[0],
			addr(1),
			Instant::now(),
			Duration::from_secs(pibd_params::SYNC_REQUESTS_TIMEOUT_SECS as u64),
		);
		download.tasks[0].receive(0, &headers, 0, 1, 0).unwrap();
		*f.sync.download.lock() = Some(download);
		assert!(matches!(f.sync.apply_ready_tasks(), Err(Error::Orphan(_))));
		assert!(matches!(
			f.sync.receive_headers(
				&addr(1),
				&headers,
				0,
				Some(Arc::new(RecursiveRwLock::new(hashes))),
				&f.peers
			),
			Err(Error::Orphan(_))
		));
		assert!(f.sync.download.lock().as_ref().unwrap().tasks[0].is_ready());
	}

	fn checkpoint_hashes(hashes: &[Hash], target: u64) -> HeaderHashesDesegmenter {
		let mut backend = VecBackend::new(0);
		let mut mmr = PMMR::new(&mut backend);
		for hash in hashes {
			mmr.push(hash).unwrap();
		}
		let root = mmr.root().unwrap();
		let mut desegmenter = HeaderHashesDesegmenter::new(0, hashes[0], target, root).unwrap();
		for id in desegmenter.next_segments(0, 10).unwrap() {
			let segment = mwc_core::core::Segment::<Hash>::from_pmmr(
				id,
				&mmr.readonly_pmmr(),
				None,
				Hash::LEN,
				pibd_params::PIBD_MESSAGE_SIZE_LIMIT,
			)
			.unwrap();
			let segment = desegmenter.validate_segment(segment).unwrap();
			desegmenter.apply_segment(&segment).unwrap();
		}
		assert!(desegmenter.is_complete());
		assert_eq!(desegmenter.get_header_hashes().unwrap(), hashes);
		desegmenter
	}

	// Finish checkpoint discovery and begin buffering headers, then connect more peers.
	// Peers agreeing with the selected root join the download; a different root does not.
	// Refreshing this peer list must preserve the active supplier, deadline, and buffer.
	#[test]
	fn new_peers_can_join_after_checkpoint_hashes_are_complete() {
		use crate::mwc::sync::header_pibd_hashes_sync::{
			HeadersPibdHashResponseStatus, HeadersPibdHashSync,
		};

		let f = HeaderSyncFixture::new();
		let target = global::txhashset_archive_interval(0);
		let best_height = target + u64::from(global::state_sync_threshold(0, PibdArchive::Current));
		let first = f.peer(1, target);
		let second = f.peer(2, target);
		let genesis = f.sync.chain.genesis().hash(0).unwrap();
		let mut backend = VecBackend::new(0);
		let mut mmr = PMMR::new(&mut backend);
		mmr.push(&genesis).unwrap();
		let root = mmr.root().unwrap();
		let sync_state = NodeSyncStatus::new(false);
		let mut hashes = HeadersPibdHashSync::new(f.sync.chain.clone());
		// Agree on one root with two peers, then satisfy the single checkpoint segment.
		hashes
			.request_impl(&f.peers, &sync_state, best_height)
			.unwrap();
		assert_eq!(first.try_iter().count(), 1);
		assert_eq!(second.try_iter().count(), 1);
		for id in [1, 2] {
			assert!(matches!(
				hashes.receive_headers_hash_response(
					&f.peers.get_connected_peer(&addr(id)).unwrap(),
					target,
					root
				),
				HeadersPibdHashResponseStatus::Accepted
			));
		}
		hashes
			.request_impl(&f.peers, &sync_state, best_height)
			.unwrap();
		let first_requests = first.try_iter().count();
		let second_requests = second.try_iter().count();
		assert_eq!(first_requests + second_requests, 1);
		let supplier = if first_requests == 1 {
			addr(1)
		} else {
			addr(2)
		};
		let desegmenter = hashes.get_headers_hash_desegmenter().unwrap();
		let segment_id = desegmenter
			.write()
			.next_segments(0, 1)
			.unwrap()
			.pop()
			.unwrap();
		let segment = mwc_core::core::Segment::<Hash>::from_pmmr(
			segment_id,
			&mmr.readonly_pmmr(),
			None,
			Hash::LEN,
			pibd_params::PIBD_MESSAGE_SIZE_LIMIT,
		)
		.unwrap();
		hashes
			.receive_header_hashes_segment(
				&f.peers.get_connected_peer(&supplier).unwrap(),
				root,
				segment,
			)
			.unwrap();
		assert!(desegmenter.read().is_complete());

		// Start the header download and save a partial page before discovering new peers.
		let snapshot = hashes.snapshot_for_best_height(best_height);
		f.sync
			.request(&f.peers, &sync_state, &snapshot, best_height)
			.unwrap();
		let (assigned_peer, deadline) = {
			let download = f.sync.download.lock();
			let request = &download.as_ref().unwrap().tasks[0].requests[0];
			(request.peer.clone(), request.expires_at)
		};
		let headers = dummy_headers(0, genesis);
		assert!(f
			.sync
			.receive_headers(
				&assigned_peer,
				&headers[..32],
				480,
				Some(desegmenter.clone()),
				&f.peers
			)
			.unwrap());
		first.try_iter().for_each(drop);
		second.try_iter().for_each(drop);

		let mut agreed = snapshot.agreed_peers;
		// A new peer can join without duplicating the batch already being delivered.
		for (id, response_root) in [(3, hash(99)), (4, root), (5, root)] {
			let receiver = f.peer(id, target);
			assert!(hashes.request_pre(best_height).unwrap().is_none());
			let response = hashes
				.request_impl(&f.peers, &sync_state, best_height)
				.unwrap();
			assert_eq!(response.response, SyncRequestResponses::HeadersHashReady);
			assert_eq!(receiver.try_iter().count(), 1);
			// Repeated scheduling must not duplicate the outstanding root request.
			hashes
				.request_impl(&f.peers, &sync_state, best_height)
				.unwrap();
			assert_eq!(receiver.try_iter().count(), 0);
			assert!(matches!(
				hashes.receive_headers_hash_response(
					&f.peers.get_connected_peer(&addr(id)).unwrap(),
					target,
					response_root
				),
				HeadersPibdHashResponseStatus::Accepted
			));
			if response_root == root {
				agreed.insert(addr(id));
			}
			let snapshot = hashes.snapshot_for_best_height(best_height);
			assert_eq!(snapshot.agreed_peers, agreed);
			f.sync
				.request(&f.peers, &sync_state, &snapshot, best_height)
				.unwrap();
			let download = f.sync.download.lock();
			let download = download.as_ref().unwrap();
			assert_eq!(download.agreed_peers, agreed);
			assert!(receiver.is_empty());
			assert_eq!(download.tasks[0].requests.len(), 1);
			let request = &download.tasks[0].requests[0];
			assert_eq!(request.headers, headers[..32]);
			assert_eq!(request.peer, assigned_peer);
			assert_eq!(request.expires_at, deadline);
		}
		assert_eq!(first.try_iter().count() + second.try_iter().count(), 0);
	}

	// Buffer a page, refresh the agreeing peers, then change the root and target in turn.
	// A peer-only update keeps the partial task; a new commitment replaces the queue,
	// ignores responses tied to the old root, and creates tasks for the new target.
	#[test]
	fn new_root_or_target_replaces_tasks_but_peer_updates_preserve_progress() {
		let f = HeaderSyncFixture::new();
		let genesis = f.sync.chain.genesis().hash(0).unwrap();
		let first = checkpoint_hashes(&[genesis, hash(1)], 512);
		let second = checkpoint_hashes(&[genesis, hash(2)], 512);
		let next_target = checkpoint_hashes(&[genesis, hash(2)], 513);
		let agreed = [addr(1)].into_iter().collect();
		f.sync.prepare_download(&first, &agreed).unwrap();
		let now = Instant::now();
		let headers = dummy_headers(0, genesis);
		{
			let mut state = f.sync.download.lock();
			let task = &mut state.as_mut().unwrap().tasks[0];
			assign(
				task,
				addr(1),
				now,
				Duration::from_secs(pibd_params::SYNC_REQUESTS_TIMEOUT_SECS as u64),
			);
			task.receive(0, &headers[..32], 480, 512, 0).unwrap();
		}
		let updated = [addr(1), addr(2)].into_iter().collect();
		f.sync.prepare_download(&first, &updated).unwrap();
		{
			let state = f.sync.download.lock();
			let state = state.as_ref().unwrap();
			assert_eq!(state.agreed_peers, updated);
			let request = &state.tasks[0].requests[0];
			assert_eq!(request.headers.len(), 32);
			assert_eq!(
				request.expires_at,
				now + Duration::from_secs(pibd_params::SYNC_REQUESTS_TIMEOUT_SECS as u64)
			);
		}
		f.sync.prepare_download(&second, &agreed).unwrap();
		assert!(f.sync.download.lock().as_ref().unwrap().tasks[0]
			.requests
			.is_empty());
		assert!(!f
			.sync
			.receive_headers(
				&addr(1),
				&headers,
				0,
				Some(Arc::new(RecursiveRwLock::new(first))),
				&f.peers
			)
			.unwrap());
		f.sync.prepare_download(&next_target, &agreed).unwrap();
		assert_eq!(f.sync.download.lock().as_ref().unwrap().tasks.len(), 2);
	}

	// Keep an entirely matching prefix, then disagree first at an older checkpoint
	// and then at the newest one. Each mismatch must reset both chain heads and
	// restart at genesis without continuing lookups against the reset PMMR.
	#[test]
	fn prepare_download_checks_all_checkpoints_and_resets_on_any_mismatch() {
		let context_id = 971_202;
		let f = HeaderSyncFixture::with_context(context_id);
		let body_hash = mine_first_body(&f.sync.chain);
		let genesis = f.sync.chain.genesis();
		let genesis_hash = genesis.hash(context_id).unwrap();
		let headers = mine_headers(genesis, 1024);
		let checkpoints = [
			genesis_hash,
			headers[511].hash(context_id).unwrap(),
			headers[1023].hash(context_id).unwrap(),
			hash(99),
		];
		for mismatch in [None, Some(1), Some(2)] {
			for batch in headers.chunks(BATCH_SIZE) {
				f.sync
					.chain
					.sync_block_headers(batch, Options::NONE)
					.unwrap();
			}
			let mut expected = checkpoints;
			if let Some(index) = mismatch {
				expected[index] = hash(98);
			}
			if mismatch != Some(2) {
				// The first mismatch must rebuild a real body whose retained tail
				// is above genesis. A normal reset_chain_head would reject it.
				assert_eq!(f.sync.chain.head().unwrap().height, 1);
				assert_eq!(f.sync.chain.tail().unwrap().height, 1);
			}
			f.sync
				.prepare_download(&checkpoint_hashes(&expected, 1536), &HashSet::new())
				.unwrap();
			let download = f.sync.download.lock();
			let download = download.as_ref().unwrap();
			if mismatch.is_none() {
				assert_eq!(f.sync.chain.header_head().unwrap().height, 1024);
				assert_eq!(download.tasks.front().unwrap().height, 1024);
				assert_eq!(download.tasks.len(), 1);
			} else {
				assert_eq!(
					f.sync.chain.header_head().unwrap().last_block_h,
					genesis_hash
				);
				assert_eq!(f.sync.chain.head().unwrap().last_block_h, genesis_hash);
				assert_eq!(f.sync.chain.tail().unwrap().last_block_h, genesis_hash);
				assert!(!f.sync.chain.block_exists(&body_hash).unwrap());
				assert!(f
					.sync
					.chain
					.get_block_header(&body_hash)
					.unwrap_err()
					.is_not_found());
				assert_eq!(f.sync.chain.get_header_by_height(0).unwrap().height, 0);
				for header in &headers {
					let hash = header.hash(context_id).unwrap();
					assert!(f
						.sync
						.chain
						.get_block_header(&hash)
						.unwrap_err()
						.is_not_found());
				}
				assert!(matches!(
					f.sync.chain.get_header_by_height(512),
					Err(Error::InvalidHeaderHeight(512))
				));
				assert_eq!(download.tasks.front().unwrap().height, 0);
				assert_eq!(download.tasks.len(), 3);
			}
		}
	}

	fn mine_first_body(chain: &Chain) -> Hash {
		use mwc_core::core::{Block, TransactionBody};
		use mwc_core::libtx::{reward, ProofBuilder};
		use mwc_keychain::{ExtKeychain, Keychain};

		let context_id = chain.get_context_id();
		let mut secp = Secp256k1::with_caps(ContextFlag::Commit).unwrap();
		let keychain = ExtKeychain::from_seed(&secp, &[71; 32], false).unwrap();
		let key = ExtKeychain::derive_key_id(1, 1, 0, 0, 0).unwrap();
		let parent = chain.genesis();
		let binding = chain
			.coinbase_binding_for_template(&secp, &parent, &TransactionBody::empty())
			.unwrap();
		let builder = ProofBuilder::new(&secp, &keychain).unwrap();
		let (output, kernel, opening) = reward::output_s2c(
			context_id,
			&keychain,
			&builder,
			&key,
			0,
			1,
			&mut secp,
			binding.digest().unwrap(),
		)
		.unwrap();
		let difficulty = consensus::next_difficulty(
			context_id,
			1,
			chain.difficulty_iter().unwrap(),
			&mut consensus::DifficultyCache::new(),
		)
		.unwrap();
		let mut block = Block::new(
			context_id,
			&parent,
			&[],
			difficulty.difficulty,
			(output, kernel),
			&secp,
		)
		.unwrap();
		block.coinbase_opening =
			consensus::is_coinbase_binding_enabled(context_id, 1).then_some(opening);
		block.header.timestamp = parent.timestamp + mwc_crates::chrono::Duration::seconds(60);
		block.header.pow.secondary_scaling = difficulty.secondary_scaling;
		chain.set_txhashset_roots(&secp, &mut block).unwrap();
		pow::pow_size(
			context_id,
			&mut block.header,
			difficulty.difficulty,
			global::proofsize(context_id),
			global::min_edge_bits(context_id),
		)
		.unwrap();
		let hash = block.hash(context_id).unwrap();
		chain
			.process_block(&mut secp, block, Options::NONE, HashSet::new())
			.unwrap();
		hash
	}

	fn mine_headers(genesis: BlockHeader, count: u64) -> Vec<BlockHeader> {
		let context_id = genesis.pow.proof.context_id;
		let mut backend = VecBackend::new(context_id);
		let mut mmr = PMMR::new(&mut backend);
		mmr.push(&genesis).unwrap();
		let mut history = vec![consensus::HeaderDifficultyInfo::new(
			0,
			Some(genesis.hash(context_id).unwrap()),
			genesis.timestamp.timestamp() as u64,
			genesis.total_difficulty(),
			genesis.pow.secondary_scaling,
			genesis.pow.is_secondary(),
		)];
		let mut difficulty_cache = consensus::DifficultyCache::new();
		let mut prev = genesis;
		let mut headers = Vec::new();
		for height in 1..=count {
			let next = consensus::next_difficulty(
				0,
				height,
				history.iter().rev().cloned(),
				&mut difficulty_cache,
			)
			.unwrap();
			let mut header = BlockHeader::default(context_id);
			header.height = height;
			header.version = consensus::header_version(context_id, height);
			header.prev_hash = prev.hash(context_id).unwrap();
			header.prev_root = mmr.root().unwrap();
			header.timestamp = prev.timestamp + mwc_crates::chrono::Duration::seconds(60);
			header.output_mmr_size = pmmr::insertion_to_pmmr_index(height).unwrap();
			header.kernel_mmr_size = header.output_mmr_size;
			header.pow.total_difficulty = (prev.total_difficulty() + next.difficulty).unwrap();
			header.pow.secondary_scaling = next.secondary_scaling;
			pow::pow_size(
				context_id,
				&mut header,
				next.difficulty,
				global::proofsize(context_id),
				global::min_edge_bits(context_id),
			)
			.unwrap();
			mmr.push(&header).unwrap();
			history.push(consensus::HeaderDifficultyInfo::new(
				height,
				Some(header.hash(context_id).unwrap()),
				header.timestamp.timestamp() as u64,
				next.difficulty,
				next.secondary_scaling,
				header.pow.is_secondary(),
			));
			prev = header.clone();
			headers.push(header);
		}
		headers
	}

	#[test]
	fn resumed_header_progress_excludes_existing_headers() {
		let f = HeaderSyncFixture::with_context(971_203);
		let genesis = f.sync.chain.genesis();
		let headers = mine_headers(genesis.clone(), 8);
		let snapshot = HeadersPibdHashSyncSnapshot {
			agreed_peers: HashSet::new(),
			target_archive_height: 100,
			pibd_headers_are_loaded: false,
			headers_hash_desegmenter: Some(Arc::new(RecursiveRwLock::new(checkpoint_hashes(
				&[genesis.hash(f.sync.chain.get_context_id()).unwrap()],
				100,
			)))),
		};
		let state = NodeSyncStatus::new(false);
		// Seven existing headers must display 0%, then the baseline stays fixed.
		for current_height in [7, 8] {
			f.sync
				.chain
				.sync_block_headers(&headers[..current_height], Options::NONE)
				.unwrap();
			f.sync.request(&f.peers, &state, &snapshot, 100).unwrap();
			assert_eq!(
				state.get_status(),
				SyncStatus::HeaderSync {
					start_height: 7,
					current_height: current_height as u64,
					target_height: 100,
				}
			);
		}
	}

	fn ready_download(f: &HeaderSyncFixture, headers: &[BlockHeader]) -> HeaderPibdDownload {
		let context_id = f.sync.chain.get_context_id();
		let target = headers.len() as u64;
		let mut download = download_for(headers, target);
		for (i, (task, batch)) in download
			.tasks
			.iter_mut()
			.zip(headers.chunks(BATCH_SIZE))
			.enumerate()
		{
			let supplier = assign(
				task,
				addr(i as u8 + 1),
				Instant::now(),
				Duration::from_secs(30),
			);
			f.peers.add_connected(supplier).unwrap();
			let mut wire = batch.to_vec();
			while wire.len() < BATCH_SIZE {
				let mut padding = BlockHeader::default(context_id);
				padding.height = task.height + wire.len() as u64 + 1;
				wire.push(padding);
			}
			task.receive(0, &wire, 0, target, context_id).unwrap();
		}
		download
	}

	#[test]
	fn ready_headers_stop_at_a_gap_and_at_the_commit_limit() {
		let f = HeaderSyncFixture::with_context(971_204);
		let limit = MAX_BATCHES_PER_COMMIT * BATCH_SIZE;
		let target = limit as u64 + 1;
		let headers = mine_headers(f.sync.chain.genesis(), target);
		let mut download = ready_download(&f, &headers);
		let missing = std::mem::take(&mut download.tasks[2].requests);
		assert_eq!(download.ready_headers().unwrap(), headers[..1024]);
		download.tasks[2].requests = missing;
		assert_eq!(download.ready_headers().unwrap(), headers[..limit]);
		let checkpoints: Vec<_> = download.tasks.iter().map(|task| task.hash).collect();
		let hashes = checkpoint_hashes(&checkpoints, target);
		download.root = *hashes.get_headers_root_hash();
		let snapshot = HeadersPibdHashSyncSnapshot {
			agreed_peers: HashSet::new(),
			target_archive_height: target,
			pibd_headers_are_loaded: false,
			headers_hash_desegmenter: Some(Arc::new(RecursiveRwLock::new(hashes))),
		};
		*f.sync.download.lock() = Some(download);
		let state = NodeSyncStatus::new(false);
		let request = || {
			f.sync
				.request(&f.peers, &state, &snapshot, target)
				.unwrap()
				.response
		};
		{
			let _work = f.sync.work_lock.lock();
			assert_eq!(request(), SyncRequestResponses::Syncing);
		}
		assert_eq!(request(), SyncRequestResponses::HasMoreToApply);
		assert_eq!(f.sync.chain.header_head().unwrap().height, limit as u64);
		assert_eq!(f.sync.download.lock().as_ref().unwrap().tasks.len(), 1);
		assert_eq!(request(), SyncRequestResponses::HeadersPibdReady);
		assert_eq!(f.sync.chain.header_head().unwrap().height, target);
		assert!(f.sync.download.lock().as_ref().unwrap().tasks.is_empty());
	}

	#[test]
	fn rejected_group_commits_valid_prefix_and_only_fines_bad_supplier() {
		let f = HeaderSyncFixture::with_context(971_205);
		let mut headers = mine_headers(f.sync.chain.genesis(), 513);
		headers[512].timestamp = headers[511].timestamp;
		*f.sync.download.lock() = Some(ready_download(&f, &headers));
		f.sync.apply_ready_tasks().unwrap();
		assert_eq!(f.sync.chain.header_head().unwrap().height, 512);
		let state = f.sync.download.lock();
		let tasks = &state.as_ref().unwrap().tasks;
		assert_eq!(tasks.len(), 1);
		assert_eq!(tasks[0].height, 512);
		assert!(tasks[0].requests.is_empty());
		drop(state);
		for id in [1, 2] {
			f.peers
				.get_connected_peer(&addr(id))
				.unwrap()
				.report_event(mwc_p2p::EventType::Error("later error".into()));
		}
		f.peers.apply_tracker_cleanup();
		assert!(!f.peers.is_banned(&addr(1)).unwrap());
		assert!(f.peers.is_banned(&addr(2)).unwrap());
	}

	// Complete the second range before the first, with invalid padding above target 513.
	// Nothing may commit until the front task is ready; one apply pass must then drain
	// both tasks, commit only through the target, and preserve correct checkpoint hashes.
	#[test]
	fn completed_tasks_commit_in_order_and_ignore_terminal_padding() {
		let context_id = 971_201;
		let f = HeaderSyncFixture::with_context(context_id);
		let valid = mine_headers(f.sync.chain.genesis(), 513);
		let mut wire = valid[..512].to_vec();
		let mut last = dummy_headers(512, valid[511].hash(context_id).unwrap());
		last[0] = valid[512].clone();
		last[511].prev_hash = hash(99); // untrusted data above the selected target
		wire.extend(last.clone());
		let mut download = download_for(&wire, 513);
		for task in &mut download.tasks {
			assign(
				task,
				addr(1),
				Instant::now(),
				Duration::from_secs(pibd_params::SYNC_REQUESTS_TIMEOUT_SECS as u64),
			);
		}
		download.tasks[1]
			.receive(0, &last, 0, 513, context_id)
			.unwrap();
		*f.sync.download.lock() = Some(download);
		f.sync.apply_ready_tasks().unwrap();
		assert_eq!(f.sync.chain.header_head().unwrap().height, 0);
		// Completing the missing front range also makes the already-buffered tail applicable.
		f.sync.download.lock().as_mut().unwrap().tasks[0]
			.receive(0, &valid[..512], 0, 513, context_id)
			.unwrap();
		f.sync.apply_ready_tasks().unwrap();
		assert_eq!(f.sync.chain.header_head().unwrap().height, 513);
		assert!(f.sync.download.lock().as_ref().unwrap().tasks.is_empty());
		assert_eq!(f.sync.chain.get_header_by_height(513).unwrap(), valid[512]);
		// PIBD headers are committed, but GetHeaders serves only the body chain,
		// which is still at genesis until the snapshot or full bodies are applied.
		assert!(f
			.sync
			.chain
			.locate_headers(
				&[f.sync.chain.genesis().hash(context_id).unwrap()],
				HEADERS_PER_BATCH
			)
			.unwrap()
			.is_empty());
		// Checkpoint discovery must still use the committed header data.
		let mut checkpoints = VecBackend::new(context_id);
		let mut mmr = PMMR::new(&mut checkpoints);
		mmr.push(&f.sync.chain.genesis().hash(context_id).unwrap())
			.unwrap();
		mmr.push(&valid[511].hash(context_id).unwrap()).unwrap();
		assert_eq!(
			f.sync.chain.header_hashes_root(&valid[512]).unwrap(),
			mmr.root().unwrap()
		);

		// A fresh download is unnecessary if the chain reached or passed its
		// target after the header-hash snapshot was taken.
		let checkpoints = [
			f.sync.chain.genesis().hash(context_id).unwrap(),
			valid[511].hash(context_id).unwrap(),
		];
		for target in [512, 513] {
			let snapshot = HeadersPibdHashSyncSnapshot {
				agreed_peers: HashSet::new(),
				target_archive_height: target,
				pibd_headers_are_loaded: false,
				headers_hash_desegmenter: Some(Arc::new(RecursiveRwLock::new(checkpoint_hashes(
					&checkpoints,
					target,
				)))),
			};
			*f.sync.download.lock() = None;
			let response = f
				.sync
				.request(&f.peers, &NodeSyncStatus::new(false), &snapshot, 1024)
				.unwrap();
			assert_eq!(response.response, SyncRequestResponses::HeadersPibdReady);
			assert!(f.sync.download.lock().is_none());
		}
	}
}
