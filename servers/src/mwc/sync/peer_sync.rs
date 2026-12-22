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

//! Each peer supplies one header batch and its bodies before continuing on the same branch.

use crate::mwc::sync::sync_utils::{
	get_locator_heights, peer_request_limit, SyncRequestResponses, SyncResponse,
};
use mwc_chain::{pibd_params, Chain, Error, NodeSyncStatus, Options, SyncStatus, Tip};
use mwc_core::core::hash::{Hash, Hashed};
use mwc_core::core::{Block, BlockHeader};
use mwc_core::global;
use mwc_core::pow::Difficulty;
use mwc_crates::log::info;
use mwc_crates::parking_lot::Mutex;
#[cfg(test)]
use mwc_crates::parking_lot::RecursiveRwLock;
use mwc_crates::rand::{self, seq::SliceRandom};
use mwc_crates::secp::{ContextFlag, Secp256k1};
use mwc_p2p::{Capabilities, EventType, Peer, PeerAddr, Peers, RequestType, MAX_BLOCK_HEADERS};
use std::collections::{HashSet, VecDeque};
use std::sync::{Arc, Weak};
use std::time::{Duration, Instant};

const MAX_PEER_TASKS: usize = 10;

// Limit repeated work from a supplier that returns only known headers.
const KNOWN_HEADERS_DELAY: Duration = Duration::from_millis(500);

struct HeaderRequest {
	locator: Vec<Hash>,
	// Only a successfully queued request can time out.
	expires_at: Option<Instant>,
	headers: Vec<BlockHeader>,
	complete: bool,
}

struct BlockRequest {
	expires_at: Instant,
}

struct BlockTask {
	header: BlockHeader,
	hash: Hash,
	request: Option<BlockRequest>,
	received: Option<Block>,
}

struct HeaderTask {
	peer_addr: PeerAddr,
	supplier: Weak<Peer>,
	expected_difficulty: Difficulty,
	request: HeaderRequest,
	blocks: VecDeque<BlockTask>,
	// A fully known batch has already been validated. Hold this supplier's
	// task until the delay expires so repeated replies can't flood validation.
	delay_expired: Option<Instant>,
}

pub struct PeerSync {
	chain: Arc<Chain>,
	// Receipt and validation share this lock; responses attach to their tasks.
	tasks: Mutex<VecDeque<HeaderTask>>,
}

impl PeerSync {
	pub fn new(chain: Arc<Chain>) -> Self {
		Self {
			chain,
			tasks: Mutex::new(VecDeque::new()),
		}
	}

	/// On reconnect, discard the old supplier's header and block requests together.
	/// The new connection starts from the current body head without a timeout penalty.
	pub(super) fn clear_peer_requests(&self, peer: &PeerAddr) {
		self.tasks.lock().retain(|task| task.peer_addr != *peer);
	}

	pub(super) fn reset(&self) {
		self.tasks.lock().clear();
	}

	/// Return false if this peer has no matching sync request.
	pub fn receive_block(&self, block: &Block, peer: &Peer) -> Result<bool, Error> {
		self.stage_block(&mut self.tasks.lock(), block, peer)
	}

	// Return true if headers was accepted
	pub fn receive_headers(
		&self,
		peer: &Peer,
		headers: &[BlockHeader],
		remaining: u64,
	) -> Result<bool, Error> {
		if headers.len() > MAX_BLOCK_HEADERS as usize || remaining > u64::from(MAX_BLOCK_HEADERS) {
			return Err(Error::InvalidBlocksSeries(
				"Oversized header response".into(),
			));
		}
		let accepted =
			self.stage_headers(&mut self.tasks.lock(), peer, headers.to_vec(), remaining)?;
		Ok(accepted)
	}

	pub fn request(
		&self,
		peers: &Arc<Peers>,
		sync_state: &NodeSyncStatus,
	) -> Result<SyncResponse, Error> {
		let mut secp = Secp256k1::with_caps(ContextFlag::Commit)?;

		let context_id = self.chain.get_context_id();
		let horizon = u64::from(global::cut_through_horizon(context_id));
		let mut tasks = self.tasks.lock();
		// A later supplier can fill a gap in an earlier task. Drain all ready
		// blocks before evaluating header replies, regardless of peer order.
		let mut applied = HashSet::new();
		while self.process_blocks(&mut secp, &mut tasks, peers, &mut applied)? {}

		for i in (0..tasks.len()).rev() {
			let task = &mut tasks[i];

			let peer = match task.supplier.upgrade() {
				Some(p) if p.is_connected() && peers.is_known(&task.peer_addr) => p,
				_ => {
					// Peer is gone, nothing to do with this task
					tasks.remove(i);
					continue;
				}
			};

			if let Some(until) = task.delay_expired {
				if Instant::now() < until {
					continue;
				}
				// Resume the finished batch without validating it again.
				task.delay_expired = None;
			} else if !task.request.complete {
				// Settle sent requests even if the peer no longer qualifies for a retry.
				if task
					.request
					.expires_at
					.is_some_and(|until| Instant::now() >= until)
				{
					info!(
						"GetHeaders timed out for {} after {}s, locator tip {:?}, received {} headers",
						task.peer_addr,
						pibd_params::SYNC_REQUESTS_TIMEOUT_SECS,
						task.request.locator.first(),
						task.request.headers.len()
					);
					peer.report_event(EventType::NoResponse("didn't get headers".into()));
					task.request.expires_at = None;
				}
				continue;
			} else if task.blocks.is_empty() {
				// Let's validate and apply the headers
				let mut header_progress = match self
					.chain
					.sync_block_headers(&task.request.headers, Options::NONE)
				{
					Ok(progress) => progress,
					Err(err) if err.is_bad_data() => {
						// Bad data, ban the peer
						peers
							.ban_peer(
								&task.peer_addr,
								mwc_p2p::ReasonForBan::PibdFailure,
								"Incorrect headers",
							)
							.map_err(|e| Error::SyncError(e.to_string()))?;
						tasks.remove(i);
						continue;
					}
					Err(err) => return Err(err),
				};

				// A validated batch can extend beyond the original advertisement.
				// Use that tip when selecting suppliers for the missing bodies.
				if let Some(last) = task.request.headers.last() {
					peer.get_info().update(last.height, last.total_difficulty());
				}
				for h in &task.request.headers {
					if task.blocks.is_empty() {
						if self.is_known_block(h)? {
							continue;
						}
						// Even if all headers were known, a missing body (including
						// the last header's block) gives this peer useful work.
						header_progress = true;
					}
					task.blocks.push_back(BlockTask {
						header: h.clone(),
						hash: h.hash(self.chain.get_context_id())?,
						request: None,
						received: None,
					})
				}
				if !header_progress {
					task.delay_expired = Some(Instant::now() + KNOWN_HEADERS_DELAY);
					continue;
				}
			}

			if task.blocks.is_empty() {
				self.finish_batch(&mut tasks, i)?;
			} else {
				let now = Instant::now();
				for block in &mut task.blocks {
					if block.received.is_none()
						&& block
							.request
							.as_ref()
							.is_some_and(|req| req.expires_at < now)
					{
						peer.report_event(EventType::NoResponse("peer sync block timeout".into()));
						block.request = None;
					}
				}
			}
		}

		let tip = self.chain.head()?;
		let next_height = tip.height.saturating_add(1);

		// Inbound peers can supply data, but only outbound tips determine the
		// progress target and the archive cutoff. Include non-suppliers too.
		let mut heights = Vec::new();
		let mut candidates: Vec<_> = peers
			.iter()
			.connected()
			.into_iter()
			.filter_map(|peer| {
				let info = peer.get_info();
				let (height, difficulty) = info.get_height_and_difficulty();
				if height == 0 || difficulty == Difficulty::zero() {
					return None;
				}
				if info.is_outbound() {
					heights.push(height);
				}
				Some((height, difficulty, peer))
			})
			.collect();
		heights.sort_unstable();
		let target = heights.get(heights.len() / 2).copied();
		// Each supplier must support both headers and full bodies from the start.
		let base = Capabilities::HEADER_HIST | Capabilities::BLOCK_EXTRA;
		let mut required = base;
		if target.is_some_and(|height| next_height < height.saturating_sub(horizon)) {
			required |= Capabilities::BLOCK_HIST;
		}

		let mut has_tip_peer = false;
		candidates.retain(|(height, difficulty, peer)| {
			let info = peer.get_info();
			if *difficulty <= tip.total_difficulty {
				// Peers at or behind our tip can keep us connected while caught up.
				has_tip_peer |= info.capabilities.contains(base);
				return false;
			}

			// A peer ahead of the median may already have pruned our next block.
			if next_height < height.saturating_sub(horizon)
				&& !info.capabilities.contains(Capabilities::BLOCK_HIST)
			{
				return false;
			}
			info.capabilities.contains(required)
		});

		// Retire ineligible tasks before counting slots or reserving hashes.
		// Keep the remaining suppliers in the same order as their tasks.
		let mut suppliers = Vec::with_capacity(tasks.len());
		let mut requested = HashSet::new();
		let mut received = HashSet::new();
		tasks.retain(|task| {
			let Some(index) = candidates
				.iter()
				.position(|(_, _, peer)| peer.get_info().addr == task.peer_addr)
			else {
				return false;
			};
			let (_, _, peer) = candidates.swap_remove(index);
			suppliers.push(peer);
			for block in &task.blocks {
				if block.received.is_some() {
					received.insert(block.hash);
				} else if block.request.is_some() {
					requested.insert(block.hash);
				}
			}
			true
		});

		let mut has_supplier = false;
		let buffer_limit = self.chain.get_pibd_params().get_blocks_request_limit();
		for (task, peer) in tasks.iter_mut().zip(suppliers) {
			if !task.request.complete {
				Self::send_header_request(task, &peer);
			} else if !task.blocks.is_empty()
				&& !self.request_blocks(task, &peer, buffer_limit, &mut requested, &received)?
			{
				continue;
			}
			// A delayed supplier remains usable. A queue failure can disconnect it.
			has_supplier |= peer.is_connected();
		}

		// Fill only vacant slots. The stable sort puts outbound peers first
		// and preserves the shuffled order within each direction.
		let vacancies = MAX_PEER_TASKS - tasks.len();
		if vacancies > 0 {
			candidates.shuffle(&mut rand::rng());
			candidates.sort_by_key(|(_, _, peer)| !peer.get_info().is_outbound());
		}
		for (_, difficulty, peer) in candidates.into_iter().take(vacancies) {
			let mut task = HeaderTask {
				peer_addr: peer.get_info().addr.clone(),
				supplier: Arc::downgrade(&peer),
				expected_difficulty: difficulty,
				request: self.create_header_request(tip)?,
				blocks: VecDeque::new(),
				delay_expired: None,
			};
			Self::send_header_request(&mut task, &peer);
			has_supplier |= peer.is_connected();
			tasks.push_back(task);
		}
		drop(tasks);

		// Inbound peers can keep a running node connected, but after a peer
		// loss only a known outbound median can establish that we caught up.
		let near_tip = target.is_some_and(|height| SyncStatus::is_near_tip(tip.height, height));
		if (has_supplier || has_tip_peer)
			&& (sync_state.get_status() == SyncStatus::NoSync || near_tip)
		{
			sync_state.update_status(SyncStatus::NoSync)?;
			return Ok(SyncResponse::new(
				SyncRequestResponses::SyncDone,
				Capabilities::UNKNOWN,
				"Following the tip".into(),
			));
		}
		let Some(target) = target.filter(|_| has_supplier) else {
			sync_state.update_status(SyncStatus::AwaitingPeers)?;
			return Ok(SyncResponse::new(
				SyncRequestResponses::WaitingForPeers,
				required,
				if target.is_none() {
					"Waiting for an outbound peer to report its height".into()
				} else {
					"Waiting for a peer that can supply headers and blocks".into()
				},
			));
		};
		// Each batch starts with headers. Only applied blocks advance progress.
		sync_state.update_status(SyncStatus::BodySync {
			// NodeSyncStatus::update_status uses this height as the starting point when
			// entering BodySync, including after AwaitingPeers. Consecutive
			// updates keep the original start unless we rewind below it.
			archive_height: tip.height,
			current_height: tip.height,
			highest_height: target,
		})?;
		Ok(SyncResponse::new(
			SyncRequestResponses::Syncing,
			required,
			format!("Syncing chain from {} to {}", tip.height, target),
		))
	}

	// One pass over existing body queues. A successful commit makes those
	// hashes available to every supplier on the same branch in this poll.
	fn process_blocks(
		&self,
		secp: &mut Secp256k1,
		tasks: &mut VecDeque<HeaderTask>,
		peers: &Peers,
		applied: &mut HashSet<Hash>,
	) -> Result<bool, Error> {
		let before = applied.len();
		for i in (0..tasks.len()).rev() {
			let task = &mut tasks[i];
			if task.blocks.is_empty() {
				continue;
			}
			if !task
				.supplier
				.upgrade()
				.is_some_and(|peer| peer.is_connected() && peers.is_known(&task.peer_addr))
			{
				tasks.remove(i);
				continue;
			}

			while let Some(block) = task.blocks.front() {
				if !applied.contains(&block.hash) && !self.is_known_block(&block.header)? {
					break;
				}
				task.blocks.pop_front();
			}

			// Keep the batch queued until commit. If another path commits
			// its prefix concurrently, the next pass can still apply the suffix.
			let blocks_to_add: Vec<_> = task
				.blocks
				.iter()
				.map_while(|b| b.received.clone())
				.collect();
			if !blocks_to_add.is_empty() {
				match self
					.chain
					.process_blocks(secp, &blocks_to_add, Options::NONE, HashSet::new())
				{
					Ok(_) => {
						applied.extend(task.blocks.drain(..blocks_to_add.len()).map(|b| b.hash))
					}
					Err(error) if error.is_known_block() => {
						if self.is_known_block(&blocks_to_add[0].header)? {
							applied.extend(task.blocks.drain(..1).map(|b| b.hash));
						}
					}
					Err(error) if error.is_bad_data() => {
						// Every body in this batch came from the same supplier.
						let ban_result = peers.ban_peer(
							&task.peer_addr,
							mwc_p2p::ReasonForBan::BadBlock,
							&format!("Invalid block in sync batch: {}", error),
						);
						tasks.remove(i);
						ban_result.map_err(|e| Error::SyncError(e.to_string()))?;
						continue;
					}
					Err(Error::RewindBeyondHorizon { .. }) => {
						// it is a peer ban
						peers
							.ban_peer(
								&task.peer_addr,
								mwc_p2p::ReasonForBan::PibdFailure,
								"Blocks/fork beyond the horizon",
							)
							.map_err(|e| Error::SyncError(e.to_string()))?;
						tasks.remove(i);
						continue;
					}
					Err(error) => {
						tasks.remove(i);
						return Err(error);
					}
				}
			}

			if task.blocks.is_empty() {
				self.finish_batch(tasks, i)?;
			}
		}
		Ok(applied.len() > before)
	}

	fn finish_batch(&self, tasks: &mut VecDeque<HeaderTask>, index: usize) -> Result<(), Error> {
		let task = &mut tasks[index];
		let last =
			task.request.headers.last().ok_or_else(|| {
				Error::Other("peer sync internal error, task without headers".into())
			})?;
		if last.pow.total_difficulty >= task.expected_difficulty {
			tasks.remove(index);
		} else {
			// Send the continuation in this poll if the peer is still ahead.
			task.request = self.create_header_request(Tip::try_from_header(last)?)?;
		}
		Ok(())
	}

	// A peer is expected to serve the bodies of the validated headers it supplied,
	// even if its advertised height is stale.
	fn request_blocks(
		&self,
		task: &mut HeaderTask,
		peer: &Peer,
		buffer_limit: usize,
		requested: &mut HashSet<Hash>,
		received: &HashSet<Hash>,
	) -> Result<bool, Error> {
		let info = peer.get_info();
		let latency = peer.tracker().read().get_average_latency(RequestType::Run);
		let limit = peer_request_limit(
			latency,
			self.chain.get_pibd_params().get_blocks_request_per_peer(),
		);
		let mut pending = task
			.blocks
			.iter()
			.filter(|block| block.received.is_none() && block.request.is_some())
			.count();

		// Prefer hashes nobody has requested. Only a peer that found no
		// unique work may back up another peer, starting at the earliest gap.
		let mut sent = false;
		for backup in [false, true] {
			// Start at this peer's first missing body, even on a fork below
			// our tip. Skipping a hash must not extend the window.
			for block in task.blocks.iter_mut().take(buffer_limit) {
				if pending >= limit {
					break;
				}
				if block.request.is_some() || block.received.is_some() {
					continue;
				}
				if received.contains(&block.hash) || (!backup && requested.contains(&block.hash)) {
					continue;
				}
				if self.is_known_block(&block.header)? {
					continue;
				}
				let timeout = peer.get_request_timeout(RequestType::Run);
				if let Err(e) = peer.send_block_request(block.hash) {
					info!("Peer {} send block request failed, {}", info.addr, e);
					return Ok(pending > 0);
				}
				block.request = Some(BlockRequest {
					expires_at: Instant::now() + timeout,
				});
				requested.insert(block.hash);
				pending += 1;
				sent = true;
			}
			if sent {
				break;
			}
		}
		Ok(true)
	}

	fn create_header_request(&self, tip: Tip) -> Result<HeaderRequest, Error> {
		let locator = self
			.chain
			.get_locator_hashes(tip, &get_locator_heights(tip.height))?;
		Ok(HeaderRequest {
			locator,
			expires_at: None,
			headers: Vec::new(),
			complete: false,
		})
	}

	fn send_header_request(task: &mut HeaderTask, peer: &Peer) {
		if task.request.expires_at.is_some() {
			return;
		}
		task.request.headers.clear();
		task.request.expires_at = match peer.send_header_request(task.request.locator.clone()) {
			Ok(()) => {
				let deadline = Instant::now()
					+ Duration::from_secs(u64::from(pibd_params::SYNC_REQUESTS_TIMEOUT_SECS));
				info!(
					"Queued GetHeaders for {}, locator tip {:?}",
					task.peer_addr,
					task.request.locator.first()
				);
				Some(deadline)
			}
			Err(error) => {
				// Keep the locator so the next attempt continues on the same fork.
				let msg = format!("Header request to {} failed: {}", task.peer_addr, error);
				info!("{}", &msg);
				peer.report_event(EventType::NoResponse(msg));
				None
			}
		};
	}

	// Just append a new series of headers to the task. No validation or follow up is done. Fast operation
	fn stage_headers(
		&self,
		tasks: &mut VecDeque<HeaderTask>,
		peer: &Peer,
		headers: Vec<BlockHeader>,
		remaining: u64,
	) -> Result<bool, Error> {
		let Some(first) = headers.first() else {
			return Ok(false);
		};

		let Some(task) = tasks
			.iter_mut()
			.find(|task| task.peer_addr == peer.get_info().addr)
		else {
			return Ok(false);
		};

		// A prepared locator alone does not mean we sent a request.
		if task.request.expires_at.is_none() {
			return Ok(false);
		}

		// The first part must match the locator. Later parts must extend the previous one.
		if let Some(last) = task.request.headers.last() {
			if last.hash(self.chain.get_context_id())? != first.prev_hash {
				return Ok(false);
			}
			if task.request.headers.len().saturating_add(headers.len()) > MAX_BLOCK_HEADERS as usize
			{
				peer.report_event(mwc_p2p::EventType::Ban(
					"Sent too many headers in a single batch".into(),
				));
				return Ok(false);
			}
			task.request.headers.extend(headers);
		} else {
			if !task.request.locator.contains(&first.prev_hash) {
				return Ok(false);
			}
			task.request.headers = headers;
		}
		if remaining == 0 {
			task.request.complete = true;
			task.request.expires_at = None;
			if let (Some(first), Some(last)) =
				(task.request.headers.first(), task.request.headers.last())
			{
				info!(
					"Assembled {} headers from {}, heights {}..{}, prev {}",
					task.request.headers.len(),
					task.peer_addr,
					first.height,
					last.height,
					first.prev_hash
				);
			}
		}
		Ok(true)
	}

	// appending block into the task
	fn stage_block(
		&self,
		tasks: &mut VecDeque<HeaderTask>,
		new_block: &Block,
		peer: &Peer,
	) -> Result<bool, Error> {
		let hash = new_block.hash(self.chain.get_context_id())?;

		let Some(task) = tasks
			.iter_mut()
			.find(|task| task.peer_addr == peer.get_info().addr)
		else {
			// Unexpected peer
			return Ok(false);
		};

		// Headers create slots for the whole batch before we request each body.
		let Some(block_task) = task
			.blocks
			.iter_mut()
			.find(|block| block.hash == hash && block.request.is_some())
		else {
			return Ok(false);
		};

		if block_task.header != new_block.header {
			peer.report_event(mwc_p2p::EventType::Ban(
				"Body differs from its validated header".into(),
			));
			return Ok(true);
		}

		// A duplicate belongs to this download too. Do not process it as an announcement.
		if block_task.received.is_none() {
			block_task.received = Some(new_block.clone());
		}
		Ok(true)
	}

	fn is_known_block(&self, header: &BlockHeader) -> Result<bool, Error> {
		match self.chain.get_block_for_header(&header) {
			Ok(_block) => Ok(true),
			Err(error) if error.is_not_found() => Ok(false),
			Err(error) => Err(error),
		}
	}
}

#[test]
fn failed_header_send_keeps_the_locator_and_retries_without_a_timeout() {
	use mwc_p2p::types::PeerLiveInfo;
	use mwc_p2p::{Direction, DummyAdapter, PeerInfo, MAX_LOCATORS};

	global::set_local_chain_type(global::ChainTypes::AutomatedTesting);
	let info = PeerInfo {
		capabilities: Capabilities::HEADER_HIST,
		user_agent: "header-retry-test".into(),
		version: mwc_core::ser::ProtocolVersion::local(),
		addr: PeerAddr::Ip(([127, 0, 0, 1], 3414).into()),
		direction: Direction::Outbound,
		live_info: Arc::new(RecursiveRwLock::new(PeerLiveInfo::new(Difficulty::min()))),
		tx_base_fee: 0,
	};
	let (peer, messages) = Peer::connected_for_test(info, 0, Arc::new(DummyAdapter {}));
	let peer = Arc::new(peer);
	// An oversized locator fails locally before the connection queues a message.
	let locator = vec![Hash::from_vec(&[7; 32]); MAX_LOCATORS as usize + 1];
	let mut task = HeaderTask {
		peer_addr: peer.get_info().addr.clone(),
		supplier: Arc::downgrade(&peer),
		expected_difficulty: Difficulty::min(),
		request: HeaderRequest {
			locator: locator.clone(),
			expires_at: None,
			headers: Vec::new(),
			complete: false,
		},
		blocks: VecDeque::new(),
		delay_expired: None,
	};
	PeerSync::send_header_request(&mut task, &peer);
	assert!(peer.is_connected());
	assert_eq!(task.request.locator, locator);
	assert!(task.request.expires_at.is_none());
	assert!(messages.is_empty());

	// The next pass can retry immediately. Once queued, the request must
	// remain in flight without a duplicate send until its deadline.
	task.request.locator.pop();
	PeerSync::send_header_request(&mut task, &peer);
	assert!(task.request.expires_at.is_some());
	PeerSync::send_header_request(&mut task, &peer);
	assert!(messages
		.try_iter()
		.map(|msg| msg.message_type_for_test())
		.eq([mwc_p2p::msg::Type::GetHeaders]));
}

#[test]
fn block_requests_respect_each_peers_queue_window_on_both_passes() {
	use mwc_chain::types::NoopAdapter;
	use mwc_crates::tempfile::TempDir;
	use mwc_p2p::types::PeerLiveInfo;
	use mwc_p2p::{Direction, DummyAdapter, PeerInfo};

	global::set_local_chain_type(global::ChainTypes::AutomatedTesting);
	global::set_local_nrd_enabled(false);
	let dir = TempDir::new().unwrap();
	let secp = Secp256k1::with_caps(ContextFlag::Commit).unwrap();
	let chain = Chain::init(
		&secp,
		0,
		dir.path().to_str().unwrap().into(),
		Arc::new(NoopAdapter {}),
		global::get_genesis_block(&secp, 0).unwrap(),
		mwc_core::pow::verify_size,
		false,
		HashSet::new(),
		None,
		None,
		false,
	)
	.unwrap();
	let sync = PeerSync::new(Arc::new(chain));
	let info = PeerInfo {
		capabilities: Capabilities::HEADER_HIST | Capabilities::BLOCK_EXTRA,
		user_agent: "block-window-test".into(),
		version: mwc_core::ser::ProtocolVersion::local(),
		addr: PeerAddr::Ip(([127, 0, 0, 1], 3414).into()),
		direction: Direction::Outbound,
		live_info: Arc::new(RecursiveRwLock::new(PeerLiveInfo::new(Difficulty::min()))),
		tx_base_fee: 0,
	};
	let (peer, messages) = Peer::connected_for_test(info, 0, Arc::new(DummyAdapter {}));
	let peer = Arc::new(peer);
	// A fork starts at 81. With a two-block window, only 81 and 82 are
	// eligible even when the local body tip is far ahead of the fork.
	let mut task = HeaderTask {
		peer_addr: peer.get_info().addr.clone(),
		supplier: Arc::downgrade(&peer),
		expected_difficulty: Difficulty::min(),
		request: sync
			.create_header_request(sync.chain.head().unwrap())
			.unwrap(),
		blocks: VecDeque::new(),
		delay_expired: None,
	};
	for height in 81..=90 {
		let mut header = BlockHeader::default(0);
		header.height = height;
		header.pow.proof.nonces[0] = height;
		task.blocks.push_back(BlockTask {
			hash: header.hash(0).unwrap(),
			header,
			request: None,
			received: None,
		});
	}
	let mut requested = HashSet::from([task.blocks[0].hash]);
	let received = HashSet::new();
	// Another peer requested 81. Request only the unique block 82.
	sync.request_blocks(&mut task, &peer, 2, &mut requested, &received)
		.unwrap();
	assert!(task.blocks[0].request.is_none());
	assert!(task.blocks[1].request.is_some());
	assert!(task.blocks[2].request.is_none());
	assert_eq!(messages.len(), 1);

	// With no unique work in the window, back up 81 instead of requesting 83.
	sync.request_blocks(&mut task, &peer, 2, &mut requested, &received)
		.unwrap();
	assert!(task.blocks[0].request.is_some());
	assert!(task.blocks[2].request.is_none());
	assert_eq!(messages.len(), 2);

	// Once 81 is applied and removed, the same limit admits 83.
	task.blocks.pop_front();
	sync.request_blocks(&mut task, &peer, 2, &mut requested, &received)
		.unwrap();
	assert!(task.blocks[1].request.is_some());
	assert_eq!(messages.len(), 3);

	// Widen the window. The two outstanding requests still count against the peer's quota.
	let cap = sync.chain.get_pibd_params().get_blocks_request_per_peer();
	for (latency_ms, expected) in [(1200, 3), (200, 6), (1200, 6)] {
		for _ in 0..7 {
			peer.tracker()
				.write()
				.add_latency_duration(RequestType::Run, Duration::from_millis(latency_ms));
		}
		sync.request_blocks(&mut task, &peer, 9, &mut requested, &received)
			.unwrap();
		// A lower quota stops new sends without cancelling pending blocks.
		assert_eq!(messages.len(), 1 + expected.min(cap));
		assert_eq!(
			task.blocks.iter().filter(|b| b.request.is_some()).count(),
			expected.min(cap)
		);
	}
}
