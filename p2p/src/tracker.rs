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

//! Tracker for the peer activity. Note, the tracker mostky attached to the peer's
//! session, but it still can survive the peer disconnection

use crate::msg::Type;
use crate::tracker_message::TrackerMessage;
use crate::PeerAddr;
use mwc_core::core::hash::Hash;
use mwc_crates::log::{debug, info, warn};
use mwc_crates::lru::LruCache;
use mwc_util::RateCounter;
use std::collections::VecDeque;
use std::num::NonZeroUsize;
use std::time::{Duration, Instant};

const NO_RESPONSE_MERGE_INTERVAL: Duration = Duration::from_secs(1);

const PEER_EVENTS_LENGTH_LIMIT: usize = 13;

const NO_RESPONSE_THRESHOLD: usize = 5;

pub enum RequestType {
	Ping,
	Sync,
	Run,
}

struct Latency {
	history: VecDeque<u64>,
	sum: u64,
}

impl Latency {
	pub fn new() -> Self {
		Latency {
			history: VecDeque::new(),
			sum: 0,
		}
	}

	pub fn add_latency(&mut self, latency_ms: u64) {
		if latency_ms <= 0 {
			return;
		}

		self.history.push_back(latency_ms);
		// Safe: request latency is measured from an in-process timestamp and the
		// history is capped at 7 entries, so the accumulated milliseconds stay
		// far below i64::MAX.
		self.sum = self.sum.saturating_add(latency_ms);
		while self.history.len() > 7 {
			let Some(lt) = self.history.pop_front() else {
				break;
			};
			// Safe: lt was previously included in latency_sum.
			self.sum = self.sum.saturating_sub(lt);
		}
	}

	pub fn get_average_latency(&self) -> Option<Duration> {
		if self.history.is_empty() {
			None
		} else {
			let latency_ms = self.sum / self.history.len() as u64;
			if latency_ms <= 0 {
				Some(Duration::ZERO)
			} else {
				Some(Duration::from_millis(latency_ms))
			}
		}
	}
}

/// Status of this connection. The persisted [`crate::PeerState`] determines whether to retry a peer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnectionState {
	Connected,
	Banned,
	Defunct,
}

#[derive(Debug)]
pub enum EventType {
	Success,
	NoResponse(String),
	Error(String),
	Ban(String),
}

#[derive(Debug)]
pub struct Event {
	event: EventType,
	time: Instant,
}

impl Event {
	pub fn new(event: EventType) -> Self {
		Self {
			event,
			time: Instant::now(),
		}
	}
}

impl From<EventType> for Event {
	fn from(event: EventType) -> Self {
		Self::new(event)
	}
}

pub(crate) const MAX_REQUEST_TIMEOUT: Duration =
	Duration::from_secs(mwc_chain::pibd_params::SYNC_REQUESTS_TIMEOUT_SECS as u64);

const REQUEST_LIMIT: usize = 100;

struct RequestInfo {
	last_request: Instant,
	outstanding: u32,
	answered: bool,
}

pub struct Tracker {
	state: ConnectionState,

	// Bytes we've sent.
	sent_bytes: RateCounter,
	// Bytes we've received.
	received_bytes: RateCounter,

	// Latency tracking
	latency_ping: Latency,
	latency_sync: Latency,
	latency_run: Latency,

	// Hashes received from this peer, shared with the protocol to suppress rebroadcasts.
	received_by_hash: LruCache<Hash, ()>,

	// Events related to this peer.
	peer_events: VecDeque<Event>,

	// Tracking for p2p messages
	p2p_requests: LruCache<TrackerMessage, RequestInfo>,
}

impl Tracker {
	pub fn new() -> Self {
		Tracker {
			state: ConnectionState::Connected,
			received_bytes: RateCounter::new(),
			sent_bytes: RateCounter::new(),
			latency_ping: Latency::new(),
			latency_sync: Latency::new(),
			latency_run: Latency::new(),
			received_by_hash: LruCache::new(NonZeroUsize::new(100).unwrap()),
			peer_events: VecDeque::new(),
			p2p_requests: LruCache::new(NonZeroUsize::new(REQUEST_LIMIT).unwrap()),
		}
	}

	pub fn add_received_by_hash(&mut self, hash: Hash) {
		let _ = self.received_by_hash.put(hash, ());
	}

	pub fn is_received_by_hash(&self, hash: &Hash) -> bool {
		self.received_by_hash.contains(hash)
	}

	pub fn get_state(&self) -> ConnectionState {
		self.state
	}

	pub fn set_state(&mut self, state: ConnectionState) {
		self.state = state;
	}

	pub fn report_p2p_request(&mut self, request: TrackerMessage) {
		self.record_request(request, Instant::now());
	}

	fn record_request(&mut self, request: TrackerMessage, now: Instant) -> &mut RequestInfo {
		let entry = self
			.p2p_requests
			.get_or_insert_mut(request, || RequestInfo {
				last_request: now,
				outstanding: 0,
				answered: false,
			});
		entry.last_request = now;
		entry.outstanding = entry.outstanding.saturating_add(1);
		entry.answered = false;
		entry
	}

	/// The per-peer LRU holds at most REQUEST_LIMIT (100) distinct keys.
	/// Even on a miss, this scan performs at most REQUEST_LIMIT enum comparisons
	/// under the read lock and allocates nothing. Retries share a key until all
	/// attempts are consumed or the key is evicted.
	///
	/// Only the type is known before decoding. Leave LRU order, outstanding
	/// attempts and latency unchanged until the exact response key is checked.
	pub(crate) fn has_pending_response(&self, msg_type: Type) -> bool {
		self.p2p_requests
			.iter()
			.any(|(request, _)| request.response_type() == msg_type)
	}

	/// Whether a repeated announcement can rely on a recent unanswered request.
	pub fn block_request_pending(&self, hash: Hash) -> bool {
		let timeout = self.get_time_out(RequestType::Run, MAX_REQUEST_TIMEOUT);
		self.p2p_requests
			.peek(&TrackerMessage::Block(hash))
			.is_some_and(|entry| !entry.answered && entry.last_request.elapsed() < timeout)
	}

	fn take_response(&mut self, request: TrackerMessage, next: Option<TrackerMessage>) -> bool {
		let Some(entry) = self.p2p_requests.get_mut(&request) else {
			return false;
		};
		let start = entry.last_request;
		// Only a request sent once has an unambiguous latency.
		let measure_latency = !entry.answered && entry.outstanding == 1;
		entry.outstanding = entry.outstanding.saturating_sub(1);
		entry.answered = true;
		if entry.outstanding == 0 {
			self.p2p_requests.pop(&request);
		}

		if let Some(next) = next {
			// Carry the original send time through to the final chunk.
			self.record_request(next, start).answered = !measure_latency;
		} else if measure_latency {
			self.add_latency_duration(request.get_request_type(), start.elapsed());
		}
		true
	}

	pub(crate) fn report_p2p_response(&mut self, request: TrackerMessage) -> bool {
		// A reply consumes an attempt even if its data fails validation.
		// The adapter owns validation and ignores already completed work.
		self.take_response(request, None)
	}

	/// Each chunk ends at the hash that the next chunk must extend.
	pub(crate) fn report_headers_response(
		&mut self,
		prev: Hash,
		next: Option<Hash>,
		peer: &PeerAddr,
	) -> bool {
		let matched = self.take_response(
			TrackerMessage::Headers(prev),
			next.map(TrackerMessage::Headers),
		);
		// Count an unexpected message once, on its last chunk.
		if !matched && next.is_none() {
			self.add_event(
				EventType::Error("Unexpected Headers message".into()).into(),
				peer,
			);
		}
		matched
	}

	pub fn inc_received(&mut self, size: u64) {
		self.received_bytes.inc(size);
	}

	pub fn get_received_bytes(&mut self) -> u64 {
		self.received_bytes.count_per_min()
	}

	/// Sent and received bytes over the last minute, for peer statistics.
	pub fn traffic_bytes_per_min(&self) -> (u64, u64) {
		(
			self.sent_bytes.bytes_per_min(),
			self.received_bytes.bytes_per_min(),
		)
	}

	pub fn inc_sent(&mut self, size: u64) {
		self.sent_bytes.inc(size);
	}

	pub fn add_latency_duration(&mut self, request: RequestType, elapsed: Duration) {
		if let Ok(ms) = u64::try_from(elapsed.as_millis()) {
			self.add_latency(ms, request);
		}
	}

	/// Add a response latency in milliseconds, ignoring nonpositive samples.
	pub fn add_latency(&mut self, latency_ms: u64, request: RequestType) {
		if latency_ms == 0 {
			return;
		}

		match request {
			RequestType::Ping => self.latency_ping.add_latency(latency_ms),
			RequestType::Sync => self.latency_sync.add_latency(latency_ms),
			RequestType::Run => self.latency_run.add_latency(latency_ms),
		}
	}

	/// Average the retained response durations, if any.
	pub fn get_average_latency(&self, request: RequestType) -> Option<Duration> {
		match request {
			RequestType::Ping => self.latency_ping.get_average_latency(),
			RequestType::Sync => self.latency_sync.get_average_latency().or_else(|| {
				self.latency_ping
					.get_average_latency()
					.map(|d| d + Duration::from_millis(8000))
			}),
			RequestType::Run => self
				.latency_run
				.get_average_latency()
				.or_else(|| self.latency_sync.get_average_latency())
				.or_else(|| {
					self.latency_ping
						.get_average_latency()
						.map(|d| d + Duration::from_millis(1000))
				}),
		}
	}

	/// Allow twice the average latency plus four seconds, capped by the caller.
	/// Without samples, use the caller's maximum.
	pub fn get_time_out(&self, request: RequestType, max_timeout: Duration) -> Duration {
		self.get_average_latency(request)
			.map_or(max_timeout, |latency| {
				latency
					.saturating_mul(2)
					.saturating_add(Duration::from_secs(4))
					.min(max_timeout)
			})
	}

	#[cfg(feature = "test-support")]
	pub fn elapse_no_response_merge_interval(&mut self) {
		for event in &mut self.peer_events {
			event.time -= NO_RESPONSE_MERGE_INTERVAL;
		}
	}

	pub fn add_event(&mut self, event: Event, peer_adr: &PeerAddr) -> bool {
		if matches!(&event.event, EventType::NoResponse(_)) {
			for prev_event in self.peer_events.iter().rev() {
				if event.time.saturating_duration_since(prev_event.time)
					>= NO_RESPONSE_MERGE_INTERVAL
				{
					break;
				}
				if matches!(prev_event.event, EventType::NoResponse(_)) {
					info!(
						"Skipping as collapsed NoResponse event for peer {}",
						peer_adr
					);
					return false;
				}
			}
		}
		// Peer cleanup enforces bans asynchronously. Keep every pending ban and
		// evict the oldest ordinary event, even if a ban is first in the queue.
		if self.peer_events.len() >= PEER_EVENTS_LENGTH_LIMIT {
			let Some(index) = self
				.peer_events
				.iter()
				.position(|e| !matches!(e.event, EventType::Ban(_)))
			else {
				// All slots already contain bans. Keep the original reasons.
				return false;
			};
			self.peer_events.remove(index);
		}
		match &event.event {
			EventType::Success => {
				debug!("Adding event {:?} for peer {}", event, peer_adr)
			}
			EventType::NoResponse(_) => {
				info!("Adding NoResponse event for peer {}", peer_adr)
			}
			EventType::Error(_) | EventType::Ban(_) => {
				warn!("Adding event {:?} for peer {}", event, peer_adr)
			}
		}
		self.peer_events.push_back(event);
		true
	}

	/// Decide whether recent events require disconnecting or banning the peer.
	pub(crate) fn check_status(&self, peer: &str) -> (crate::PeerState, String) {
		let mut bans = 0;
		let mut errors = 0;
		let mut no_response = 0;
		let mut success = 0;
		let mut comment = String::new();
		for e in &self.peer_events {
			match &e.event {
				EventType::Success => success += 1,
				EventType::NoResponse(m) => {
					if comment.len() > 0 {
						comment.push_str(", ");
					}
					comment.push_str("No resp: ");
					comment.push_str(m);
					no_response += 1;
				}
				EventType::Error(m) => {
					if comment.len() > 0 {
						comment.push_str(", ");
					}
					comment.push_str("Err: ");
					comment.push_str(m);
					errors += 1;
				}
				EventType::Ban(m) => {
					if comment.len() > 0 {
						comment.push_str(", ");
					}
					comment.push_str("Ban: ");
					comment.push_str(m);
					bans += 1;
				}
			}
		}

		// Missing replies can result from our own network outage, so the fifth
		// timeout makes the peer Defunct and eligible for retry, not banned.
		// Bad-data errors and explicit bans retain their thresholds and take priority.
		let state = if bans > 0 || errors > 1 {
			crate::PeerState::Banned
		} else if no_response >= NO_RESPONSE_THRESHOLD {
			crate::PeerState::Defunct
		} else {
			crate::PeerState::Healthy
		};

		debug!(
			"Checking peer status. Peer: {}, bans={} errors={} no_resp={} ok={} state={:?}",
			peer, bans, errors, no_response, success, state
		);

		(state, comment)
	}

	pub fn reset_peer_events(&mut self) {
		self.peer_events.clear();
	}
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn sync_latency_starts_empty_and_records_a_timeout_sized_sample() {
		let mut tracker = Tracker::new();
		assert_eq!(tracker.get_average_latency(RequestType::Sync), None);

		let timeout_secs = u64::from(mwc_chain::pibd_params::SYNC_REQUESTS_TIMEOUT_SECS);
		tracker.add_latency(timeout_secs * 1000, RequestType::Sync);
		assert_eq!(
			tracker.get_average_latency(RequestType::Sync),
			Some(Duration::from_secs(timeout_secs))
		);
	}

	#[test]
	fn latency_retains_seven_samples_and_recovers_after_a_slow_response() {
		// Fill the window with 4-second responses, then add a 60-second response.
		// The average rises to 12 seconds; seven new fast responses evict it.
		let mut tr = Tracker::new();
		for _ in 0..7 {
			tr.add_latency(4000, RequestType::Run);
		}
		tr.add_latency(60_000, RequestType::Run);
		assert_eq!(
			tr.get_average_latency(RequestType::Run),
			Some(Duration::from_secs(12))
		);
		assert_eq!(tr.latency_run.sum, 84_000);
		assert_eq!(
			tr.get_time_out(RequestType::Run, Duration::from_secs(30)),
			Duration::from_secs(28)
		);
		for _ in 0..7 {
			tr.add_latency(4000, RequestType::Run);
		}
		assert_eq!(tr.latency_run.history.len(), 7);
		assert_eq!(tr.latency_run.sum, 28_000);
		assert_eq!(
			tr.get_average_latency(RequestType::Run),
			Some(Duration::from_secs(4))
		);
		assert_eq!(
			tr.get_time_out(RequestType::Run, Duration::from_secs(30)),
			Duration::from_secs(12)
		);
	}

	#[test]
	fn latency_fallbacks_prefer_the_most_specific_request_type() {
		// Zero samples do not initialize averages. Until actual samples arrive,
		// add eight seconds to Ping for Sync and one second for Run.
		let mut tr = Tracker::new();
		for kind in [RequestType::Ping, RequestType::Sync, RequestType::Run] {
			tr.add_latency(0, kind);
		}
		assert_eq!(tr.get_average_latency(RequestType::Run), None);
		tr.add_latency(200, RequestType::Ping);
		assert_eq!(
			tr.get_average_latency(RequestType::Sync),
			Some(Duration::from_millis(8200))
		);
		assert_eq!(
			tr.get_average_latency(RequestType::Run),
			Some(Duration::from_millis(1200))
		);
		tr.add_latency(300, RequestType::Sync);
		assert_eq!(
			tr.get_average_latency(RequestType::Run),
			Some(Duration::from_millis(300))
		);
		tr.add_latency(400, RequestType::Run);
		assert_eq!(
			tr.get_average_latency(RequestType::Run),
			Some(Duration::from_millis(400))
		);
		assert_eq!(
			tr.get_average_latency(RequestType::Sync),
			Some(Duration::from_millis(300))
		);
		assert_eq!(
			tr.get_average_latency(RequestType::Ping),
			Some(Duration::from_millis(200))
		);
	}

	#[test]
	fn separate_trackers_keep_independent_latency_and_timeout_history() {
		// Independent trackers, even for the same address, do not share samples.
		// Fresh trackers use the maximum; measured timeouts are capped by it.
		let mut fast = Tracker::new();
		let mut slow = Tracker::new();
		let fresh = Tracker::new();
		let maximum = Duration::from_secs(30);
		fast.add_latency(200, RequestType::Run);
		slow.add_latency(15_000, RequestType::Run);
		assert_eq!(
			fast.get_time_out(RequestType::Run, maximum),
			Duration::from_millis(4400)
		);
		assert_eq!(slow.get_time_out(RequestType::Run, maximum), maximum);
		assert_eq!(fresh.get_time_out(RequestType::Run, maximum), maximum);
		for _ in 0..30 {
			fast.add_latency(1, RequestType::Run);
		}
		assert_eq!(
			slow.get_average_latency(RequestType::Run),
			Some(Duration::from_secs(15))
		);
		assert_eq!(fresh.get_average_latency(RequestType::Run), None);
	}

	#[test]
	fn response_admission_checks_only_the_wire_type() {
		use crate::msg::{ArchiveHeaderData, SegmentRequest};
		use mwc_core::core::SegmentIdentifier;

		// Each request admits only its own response type. Looking twice must
		// leave both the exact key and latency measurement for the decoder.
		let hash = Hash::from_vec(&[1; 32]);
		let segment = SegmentRequest {
			block_hash: hash,
			identifier: SegmentIdentifier::new(1, 0),
		};
		let pairs = [
			(TrackerMessage::PingPong, Type::Pong),
			(TrackerMessage::PeerAddrs, Type::PeerAddrs),
			(TrackerMessage::Block(hash), Type::Block),
			(TrackerMessage::Transaction(hash), Type::Transaction),
			(TrackerMessage::Headers(hash), Type::Headers),
			(
				TrackerMessage::StartHeadersHash(10),
				Type::StartHeadersHashResponse,
			),
			(
				TrackerMessage::PibdSyncRequest(ArchiveHeaderData { hash, height: 10 }),
				Type::PibdSyncState,
			),
			(
				TrackerMessage::HeadersHashesSegment(segment.clone()),
				Type::OutputHeadersHashesSegment,
			),
			(
				TrackerMessage::OutputBitmapSegment(segment.clone()),
				Type::OutputBitmapSegment,
			),
			(
				TrackerMessage::OutputSegment(segment.clone()),
				Type::OutputSegment,
			),
			(
				TrackerMessage::RangeProofSegment(segment.clone()),
				Type::RangeProofSegment,
			),
			(TrackerMessage::KernelSegment(segment), Type::KernelSegment),
		];
		for (request, response) in &pairs {
			let mut tr = Tracker::new();
			tr.report_p2p_request(request.clone());
			for (_, kind) in &pairs {
				assert_eq!(tr.has_pending_response(*kind), kind == response);
			}
			assert!(tr.has_pending_response(*response));
			assert!(tr.get_average_latency(request.get_request_type()).is_none());
			assert!(tr.report_p2p_response(request.clone()));
			assert!(!tr.has_pending_response(*response));
		}
	}

	#[test]
	fn responses_match_type_and_hash_and_are_consumed_once() {
		// Wrong types and hashes must leave the real request pending. A matched
		// response records one Run sample; a duplicate cannot record another.
		let mut tr = Tracker::new();
		let hash = Hash::from_vec(&[1; 32]);
		let start = Instant::now().checked_sub(Duration::from_secs(1));
		assert!(start.is_some());
		let Some(start) = start else {
			return;
		};
		tr.record_request(TrackerMessage::Transaction(hash), start);
		assert!(!tr.report_p2p_response(TrackerMessage::Block(hash)));
		assert!(!tr.report_p2p_response(TrackerMessage::Transaction(Hash::from_vec(&[2; 32]))));
		assert_eq!(tr.p2p_requests.len(), 1);
		assert!(tr.report_p2p_response(TrackerMessage::Transaction(hash)));
		assert!(!tr.report_p2p_response(TrackerMessage::Transaction(hash)));
		assert_eq!(tr.latency_run.history.len(), 1);
		assert!(tr.latency_run.sum >= 1000);
		assert!(tr.latency_ping.history.is_empty());
		assert!(tr.latency_sync.history.is_empty());
	}

	#[test]
	fn header_latency_is_recorded_on_the_last_fragment() {
		let mut tr = Tracker::new();
		let peer = PeerAddr::Ip(([127, 0, 0, 1], 3414).into());
		let first = Hash::from_vec(&[1; 32]);
		let next = Hash::from_vec(&[3; 32]);
		tr.record_request(
			TrackerMessage::Headers(first),
			Instant::now() - Duration::from_secs(2),
		);
		assert!(tr.report_headers_response(first, Some(next), &peer));
		assert!(tr.latency_run.history.is_empty());
		assert!(tr.report_headers_response(next, None, &peer));
		assert_eq!(tr.latency_run.history.len(), 1);
		assert!(tr.latency_run.sum >= 2000);
		assert!(!tr.report_headers_response(first, None, &peer));
	}

	#[test]
	fn repeated_headers_count_messages_not_fragments() {
		let mut tr = Tracker::new();
		let peer = PeerAddr::Ip(([127, 0, 0, 1], 3414).into());
		let hash = |i| Hash::from_vec(&[i; 32]);
		for _ in 0..5 {
			tr.report_p2p_request(TrackerMessage::Headers(hash(0)));
		}
		for reply in 0..6 {
			for i in 0..16 {
				let next = (i < 15).then(|| hash(i + 1));
				assert_eq!(tr.report_headers_response(hash(i), next, &peer), reply < 5);
			}
			assert_eq!(tr.peer_events.len(), usize::from(reply == 5));
		}
		assert!(tr.latency_run.history.is_empty());
		assert!(tr.p2p_requests.is_empty());
	}

	#[test]
	fn locator_and_continuation_share_the_same_counter() {
		let mut tr = Tracker::new();
		let peer = PeerAddr::Ip(([127, 0, 0, 1], 3414).into());
		let first = Hash::from_vec(&[1; 32]);
		let next = Hash::from_vec(&[2; 32]);
		tr.report_p2p_request(TrackerMessage::Headers(first));
		tr.report_p2p_request(TrackerMessage::Headers(next));
		assert!(tr.report_headers_response(first, Some(next), &peer));
		assert!(tr.report_headers_response(next, None, &peer));
		assert!(tr.report_headers_response(next, None, &peer));
		assert!(!tr.report_headers_response(next, None, &peer));
	}

	#[test]
	fn block_request_can_be_retried_after_timeout_or_response() {
		let mut tr = Tracker::new();
		let hash = Hash::from_vec(&[42; 32]);
		let timeout = Duration::from_secs(30);
		tr.record_request(TrackerMessage::Block(hash), Instant::now() - timeout);
		assert!(!tr.block_request_pending(hash));
		tr.report_p2p_request(TrackerMessage::Block(hash));
		assert!(tr.block_request_pending(hash));
		assert!(tr.report_p2p_response(TrackerMessage::Block(hash)));
		assert!(!tr.block_request_pending(hash));
		// A retry can still return its own response after the first answer.
		assert!(tr.has_pending_response(Type::Block));
		assert!(tr.report_p2p_response(TrackerMessage::Block(hash)));
		assert!(!tr.has_pending_response(Type::Block));
		assert!(!tr.report_p2p_response(TrackerMessage::Block(hash)));
	}

	#[test]
	fn repeated_requests_count_all_replies_even_after_timeout() {
		let mut tr = Tracker::new();
		tr.record_request(
			TrackerMessage::PingPong,
			Instant::now() - Duration::from_secs(120),
		);
		for _ in 0..REQUEST_LIMIT {
			tr.report_p2p_request(TrackerMessage::PingPong);
		}
		assert_eq!(tr.p2p_requests.len(), 1);
		for _ in 0..=REQUEST_LIMIT {
			assert!(tr.report_p2p_response(TrackerMessage::PingPong));
		}
		assert!(!tr.report_p2p_response(TrackerMessage::PingPong));
		assert!(tr.latency_ping.history.is_empty());
	}

	#[test]
	fn request_cache_evicts_old_entries_at_capacity() {
		// Fill the 100-entry cache and add one more distinct request. The oldest
		// no longer matches; the newest still matches, and memory stays bounded.
		let mut tr = Tracker::new();
		for value in 0..=100u8 {
			tr.report_p2p_request(TrackerMessage::Block(Hash::from_vec(&[value; 32])));
		}
		assert_eq!(tr.p2p_requests.len(), 100);
		assert!(!tr.report_p2p_response(TrackerMessage::Block(Hash::from_vec(&[0; 32]))));
		assert!(tr.report_p2p_response(TrackerMessage::Block(Hash::from_vec(&[100; 32]))));
	}

	#[test]
	fn no_response_events_merge_only_inside_the_interval() {
		// Interleave a success between two nearby timeouts. The second timeout
		// still merges; one exactly at the interval boundary is retained.
		let mut tr = Tracker::new();
		let now = Instant::now();
		let later = now.checked_add(NO_RESPONSE_MERGE_INTERVAL);
		let peer_adr = PeerAddr::Ip("127.0.0.1:3414".parse().unwrap());
		assert!(later.is_some());
		let Some(later) = later else {
			return;
		};
		assert!(tr.add_event(
			Event {
				event: EventType::NoResponse("first".into()),
				time: now
			},
			&peer_adr
		));
		assert!(tr.add_event(
			Event {
				event: EventType::Success,
				time: now
			},
			&peer_adr
		));
		assert!(!tr.add_event(
			Event {
				event: EventType::NoResponse("duplicate".into()),
				time: now
			},
			&peer_adr
		));
		assert!(tr.add_event(
			Event {
				event: EventType::NoResponse("next".into()),
				time: later
			},
			&peer_adr
		));
		assert_eq!(tr.peer_events.len(), 3);
	}

	#[test]
	fn timeout_threshold_disconnects_and_errors_take_priority() {
		// Distinct timeout intervals avoid merging. Four timeouts remain healthy;
		// the fifth marks Defunct. Two bad responses instead require a ban.
		let mut tr = Tracker::new();
		let mut time = Instant::now();
		let peer_adr = PeerAddr::Ip("127.0.0.1:3414".parse().unwrap());
		for count in 1..=NO_RESPONSE_THRESHOLD {
			assert!(tr.add_event(
				Event {
					event: EventType::NoResponse("timeout".into()),
					time
				},
				&peer_adr
			));
			let expected = if count < NO_RESPONSE_THRESHOLD {
				crate::PeerState::Healthy
			} else {
				crate::PeerState::Defunct
			};
			assert_eq!(tr.check_status("test").0, expected);
			let next = time.checked_add(NO_RESPONSE_MERGE_INTERVAL);
			assert!(next.is_some());
			let Some(next) = next else {
				return;
			};
			time = next;
		}
		tr.add_event(
			Event {
				event: EventType::Error("bad response".into()),
				time,
			},
			&peer_adr,
		);
		assert_eq!(tr.check_status("test").0, crate::PeerState::Defunct);
		tr.add_event(
			Event {
				event: EventType::Error("bad response again".into()),
				time,
			},
			&peer_adr,
		);
		assert_eq!(tr.check_status("test").0, crate::PeerState::Banned);
	}

	#[test]
	fn pending_ban_survives_eviction_until_explicit_reset() {
		// Fill the queue with successes before cleanup. The ordinary error
		// should expire, while the original ban and its reason must survive.
		let peer_adr = PeerAddr::Ip("127.0.0.1:3414".parse().unwrap());
		let mut tr = Tracker::new();
		tr.add_event(EventType::Ban("invalid data".into()).into(), &peer_adr);
		tr.add_event(EventType::Error("old error".into()).into(), &peer_adr);
		for _ in 0..PEER_EVENTS_LENGTH_LIMIT {
			assert!(tr.add_event(EventType::Success.into(), &peer_adr));
		}
		assert_eq!(tr.peer_events.len(), PEER_EVENTS_LENGTH_LIMIT);
		let (state, reason) = tr.check_status("test");
		assert_eq!(state, crate::PeerState::Banned);
		assert_eq!(reason, "Ban: invalid data");

		// An explicit reset clears scoring while preserving requests and latency.
		tr.report_p2p_request(TrackerMessage::PingPong);
		tr.add_latency(200, RequestType::Ping);
		tr.reset_peer_events();
		assert!(tr.peer_events.is_empty());
		assert_eq!(tr.check_status("test").0, crate::PeerState::Healthy);
		assert_eq!(
			tr.get_average_latency(RequestType::Ping),
			Some(Duration::from_millis(200))
		);
		assert!(tr.report_p2p_response(TrackerMessage::PingPong));
	}

	#[test]
	fn full_ban_queue_preserves_all_original_reasons() {
		// Once every slot contains a ban, further events cannot displace any
		// of them or grow the queue while cleanup is pending.
		let addr = PeerAddr::Ip(([127, 0, 0, 1], 3414).into());
		let mut tr = Tracker::new();
		for i in 0..PEER_EVENTS_LENGTH_LIMIT {
			assert!(tr.add_event(EventType::Ban(i.to_string()).into(), &addr));
		}
		assert!(!tr.add_event(EventType::Success.into(), &addr));
		assert!(!tr.add_event(EventType::Ban("extra".into()).into(), &addr));
		assert_eq!(tr.peer_events.len(), PEER_EVENTS_LENGTH_LIMIT);
		for (i, event) in tr.peer_events.iter().enumerate() {
			assert!(matches!(&event.event, EventType::Ban(reason) if reason == &i.to_string()));
		}
		assert_eq!(tr.check_status("test").0, crate::PeerState::Banned);
	}

	#[test]
	fn sent_and_received_counters_are_independent() {
		// Two inbound messages and one outbound message must update separate
		// message counts and byte totals on a newly connected tracker.
		let mut tr = Tracker::new();
		assert!(matches!(tr.state, ConnectionState::Connected));
		tr.inc_received(10);
		tr.inc_received(20);
		tr.inc_sent(40);
		assert_eq!(tr.received_bytes.count_per_min(), 2);
		assert_eq!(tr.received_bytes.bytes_per_min(), 30);
		assert_eq!(tr.sent_bytes.count_per_min(), 1);
		assert_eq!(tr.sent_bytes.bytes_per_min(), 40);
	}
}
