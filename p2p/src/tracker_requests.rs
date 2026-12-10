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

//! Global request pacing prioritized by pending duration plus reservations whose
//! deadlines elapsed within the last ten seconds.
//! Synchronization, sleeping on response delay belong to the caller.

use crate::PeerAddr;
use std::collections::{HashMap, VecDeque};
use std::time::{Duration, Instant};

const HISTORY_WINDOW: Duration = Duration::from_secs(10);

#[derive(Clone)]
struct Grant {
	id: u64,
	expired: Instant,
	duration: Duration,
}

#[derive(Clone)]
struct PeerRequests {
	sum_request: Duration,
	pending: VecDeque<Grant>,
}

pub struct RequestScheduler {
	next_id: u64,
	//available_at: Instant,
	peers: HashMap<PeerAddr, PeerRequests>,
	window_requests: HashMap<PeerAddr, PeerRequests>,
}

impl RequestScheduler {
	pub fn new() -> Self {
		Self {
			next_id: 0,
			peers: HashMap::new(),
			window_requests: HashMap::new(),
		}
	}

	/// Register a request or recheck an existing ticket.
	///
	/// `Ok(None)` grants permission and consumes the ticket. `Ok(Some(...))`
	/// gives a provisional wake time: sleep outside the scheduler and recheck
	/// with the same ticket, peer, and duration.
	///
	/// When inserting a request, peer activity is the total pending duration plus
	/// the duration of reservations whose deadlines elapsed within the last ten
	/// seconds. The new request's duration is added after choosing its position.
	/// It waits behind its own pending requests and peers with lower or equal
	/// activity; later reservations belonging to other peers are shifted back.
	/// Thus a peer with no pending or recent activity can move ahead of a peer
	/// that already queued work, even if neither has started processing yet.
	/// The history window uses reservation deadlines, not actual processing times.
	///
	/// Caller assumption: duration must not exceed HISTORY_WINDOW (ten seconds).
	/// This is not enforced here. Older history is discarded, so durations longer
	/// than the window can receive immediate eligibility without a full duration
	/// of prior idle time; such durations are outside the intended usage.
	///
	/// Errors never register a new ticket or consume an existing one.
	///
	pub fn schedule(
		&mut self,
		id: &Option<u64>,
		peer: &PeerAddr,
		duration: &Duration,
	) -> Option<(u64, Instant)> {
		if duration.is_zero() {
			return None;
		}

		let now = Instant::now();
		// expire history. Note, history can be expired even some long term requests are still waiting for serving.
		// Intentional policy: pace reservations to mitigate sustained peer overload,
		// rather than enforce minimum spacing between actual processing starts.
		// Late callers may receive permission together after their deadlines pass;
		// temporary load peaks are acceptable, so we do not reserve another slot
		// when an elapsed ticket is rechecked.
		for (peer, requests) in &mut self.peers {
			while let Some(grant) = requests.pending.front() {
				if now < grant.expired {
					break;
				}
				requests.sum_request = requests.sum_request.saturating_sub(grant.duration);
				if let Some(gr) = requests.pending.pop_front() {
					match self.window_requests.get_mut(peer) {
						Some(wnd_req) => {
							wnd_req.sum_request = wnd_req.sum_request.saturating_add(gr.duration);
							wnd_req.pending.push_back(gr);
						}
						None => {
							self.window_requests.insert(
								peer.clone(),
								PeerRequests {
									sum_request: gr.duration,
									pending: VecDeque::from([gr]),
								},
							);
						}
					}
				}
			}
		}
		// Expire window_requests now
		let expiraiton_time = match now.checked_sub(HISTORY_WINDOW) {
			Some(t) => t,
			None => now,
		};
		for (_peer, requests) in &mut self.window_requests {
			while let Some(grant) = requests.pending.front() {
				if expiraiton_time < grant.expired {
					break;
				}
				requests.sum_request = requests.sum_request.saturating_sub(grant.duration);
				requests.pending.pop_front();
			}
		}

		// cleaning up empty
		self.peers
			.retain(|_addr, requests| !requests.pending.is_empty());
		self.window_requests
			.retain(|_addr, requests| !requests.pending.is_empty());

		// Processing existing request, it might need to wait more if PeerDelay was extended
		match self.peers.get(peer) {
			Some(my_requests) => {
				// peer is known, so we have all info about it...
				match id {
					Some(id) => {
						match my_requests.pending.front() {
							None => return None,                  // no pendings, so that id is expired
							Some(g) if *id < g.id => return None, // id is expired (ids are sorted)
							Some(_g) => {
								// Best-effort lookup: an outstanding ticket is expected to exist.
								// IDs and deadlines are ordered within this peer's queue. If an
								// ID is missing between entries, intentionally use the next higher
								// ID's deadline as a conservative wait, retaining the caller's ID.
								// This does not create a reservation for the missing ticket.
								// IDs before the first entry (handled above) or beyond the last
								// entry are treated as expired and granted permission immediately.
								let idx = my_requests.pending.partition_point(|item| item.id < *id);
								match my_requests.pending.get(idx) {
									Some(grant) => return Some((*id, grant.expired.clone())),
									None => return None,
								}
							}
						};
					}
					None => {
						let (next_id, overflow) = self.next_id.overflowing_add(1);
						self.next_id = next_id;
						if overflow {
							// need to reset everythign and restart. It is our best effort
							self.peers.clear();
							return self.schedule(id, peer, duration);
						}

						// It is a new request for the known peer.
						let my_peer_total_duration = my_requests.sum_request.saturating_add(
							self.window_requests
								.get(peer)
								.map_or(Duration::ZERO, |r| r.sum_request),
						);
						return self.schedule_new_event(
							peer,
							duration,
							next_id,
							my_peer_total_duration,
						);
					}
				}
			}
			None => {
				if id.is_some() {
					return None; // id is expired and this peer was cleaned up
				}

				// this peer is unknown.
				let (next_id, overflow) = self.next_id.overflowing_add(1);
				self.next_id = next_id;
				if overflow {
					// need to reset everythign and restart. It is our best effort
					self.peers.clear();
					return self.schedule(id, peer, duration);
				}

				let my_peer_total_duration = self
					.window_requests
					.get(peer)
					.map_or(Duration::ZERO, |r| r.sum_request);
				return self.schedule_new_event(peer, duration, next_id, my_peer_total_duration);
			}
		}
	}

	fn schedule_new_event(
		&mut self,
		peer: &PeerAddr,
		duration: &Duration,
		next_id: u64,
		my_peer_total_duration: Duration,
	) -> Option<(u64, Instant)> {
		// searching for time when my request can be started (after the latest lower priority peer and myself...)
		let start_event = Instant::now();
		// Start event starting a little ahead
		let mut start_event = start_event.checked_sub(*duration).unwrap_or(start_event);

		// Check requests from last windows first, needed because we apply the duration, using waiting from the past
		for (_p, req) in &self.window_requests {
			if let Some(g) = req.pending.back() {
				if start_event < g.expired {
					start_event = g.expired; // can start only after last myself
				}
			}
		}

		for (p, req) in &self.peers {
			if peer == p {
				if let Some(g) = req.pending.back() {
					if start_event < g.expired {
						start_event = g.expired; // can start only after last myself
					}
				}
				continue;
			}
			// it is higher priority...
			let window_duration = self
				.window_requests
				.get(p)
				.map_or(Duration::ZERO, |r| r.sum_request);
			if req.sum_request.saturating_add(window_duration) <= my_peer_total_duration {
				if let Some(g) = req.pending.back() {
					if start_event < g.expired {
						start_event = g.expired; // can start only after
					}
				}
			}
		}

		// Updating higher priority (making a room for my starting at start_event and has a duration)
		for (p, req) in &mut self.peers {
			if peer == p {
				continue;
			}
			for g in req.pending.iter_mut().rev() {
				if g.expired > start_event {
					// Best effort on Instant overflow: the requested later deadline
					// cannot be represented, so retain the existing deadline. This
					// deliberately relaxes pacing instead of failing the request.
					if let Some(exp) = g.expired.checked_add(*duration) {
						g.expired = exp;
					}
				}
			}
		}
		// Likewise, if the slot end cannot be represented, use start_event as the
		// fallback deadline. No exact deadline is available for this duration;
		// accepting reduced throttling is the intended best-effort policy.
		let end_event = start_event.checked_add(*duration).unwrap_or(start_event);
		// Now I can modify the my peer
		if let Some(my_requests) = self.peers.get_mut(peer) {
			my_requests.sum_request = my_requests.sum_request.saturating_add(*duration);
			my_requests.pending.push_back(Grant {
				id: next_id,
				expired: end_event.clone(),
				duration: duration.clone(),
			});
		} else {
			self.peers.insert(
				peer.clone(),
				PeerRequests {
					sum_request: duration.clone(),
					pending: VecDeque::from([Grant {
						id: next_id,
						expired: end_event.clone(),
						duration: duration.clone(),
					}]),
				},
			);
		}

		Some((next_id, end_event))
	}
}

#[cfg(test)]
mod tests {
	use super::*;
	use crate::Error;
	use std::net::{Ipv4Addr, SocketAddr};

	const BUDGET: Duration = Duration::from_millis(100);

	fn peer(port: u16) -> PeerAddr {
		PeerAddr::Ip(SocketAddr::from((Ipv4Addr::LOCALHOST, port)))
	}

	fn waiting(result: Option<(u64, Instant)>) -> Result<(u64, Instant), Error> {
		result.ok_or_else(|| Error::Internal("Expected a waiting ticket".into()))
	}

	fn future() -> Result<Instant, Error> {
		Instant::now()
			.checked_add(Duration::from_secs(3600))
			.ok_or_else(|| Error::Internal("Test deadline overflow".into()))
	}

	fn past(age: Duration) -> Result<Instant, Error> {
		Instant::now()
			.checked_sub(age)
			.ok_or_else(|| Error::Internal("Test timestamp underflow".into()))
	}

	fn requests(grants: Vec<Grant>) -> Result<PeerRequests, Error> {
		let mut total = Duration::ZERO;
		for grant in &grants {
			total = total
				.checked_add(grant.duration)
				.ok_or_else(|| Error::Internal("Test duration overflow".into()))?;
		}
		Ok(PeerRequests {
			sum_request: total,
			pending: grants.into(),
		})
	}

	fn pending<'a>(
		scheduler: &'a RequestScheduler,
		addr: &PeerAddr,
	) -> Result<&'a PeerRequests, Error> {
		scheduler
			.peers
			.get(addr)
			.ok_or_else(|| Error::Internal("Expected pending peer".into()))
	}

	fn history<'a>(
		scheduler: &'a RequestScheduler,
		addr: &PeerAddr,
	) -> Result<&'a PeerRequests, Error> {
		scheduler
			.window_requests
			.get(addr)
			.ok_or_else(|| Error::Internal("Expected peer history".into()))
	}

	#[test]
	fn zero_duration_does_not_allocate_a_ticket() {
		// Submit zero-duration work to an empty scheduler. It should grant
		// permission immediately without allocating a ticket or recording usage.
		let mut scheduler = RequestScheduler::new();
		assert!(scheduler
			.schedule(&None, &peer(1), &Duration::ZERO)
			.is_none());
		assert_eq!(scheduler.next_id, 0);
		assert!(scheduler.peers.is_empty());
		assert!(scheduler.window_requests.is_empty());
	}

	#[test]
	fn idle_request_is_due_immediately_and_recheck_accounts_once() -> Result<(), Error> {
		// Workflow: start with no reservations, register 100 ms of work, and
		// immediately recheck its ticket without sleeping.
		// Expected: the returned deadline is within the registration call; the
		// recheck grants permission and moves exactly one charge into history.
		// Rechecking the elapsed ticket again must not charge it twice.
		let mut scheduler = RequestScheduler::new();
		let addr = peer(1);
		let before = Instant::now();
		let (id, deadline) = waiting(scheduler.schedule(&None, &addr, &BUDGET))?;
		let after = Instant::now();
		assert_eq!(id, 1);
		assert!(deadline >= before && deadline <= after);
		assert!(scheduler.schedule(&Some(id), &addr, &BUDGET).is_none());
		assert!(scheduler.schedule(&Some(id), &addr, &BUDGET).is_none());
		assert!(scheduler.peers.is_empty());
		assert_eq!(history(&scheduler, &addr)?.sum_request, BUDGET);
		assert_eq!(history(&scheduler, &addr)?.pending.len(), 1);
		assert_eq!(scheduler.next_id, id);
		Ok(())
	}

	#[test]
	fn sufficient_idle_time_allows_immediate_work_for_any_peer() -> Result<(), Error> {
		// Workflow: another peer's last reservation ended two seconds ago;
		// request 100 ms of work, once from that peer and once from a new peer.
		// Expected: both independent scenarios return a deadline of now, since
		// the global idle gap covers the requested budget despite retained history.
		for addr in [peer(1), peer(2)] {
			let mut scheduler = RequestScheduler::new();
			scheduler.next_id = 1;
			scheduler.window_requests.insert(
				peer(1),
				requests(vec![Grant {
					id: 1,
					expired: past(Duration::from_secs(2))?,
					duration: BUDGET,
				}])?,
			);
			let before = Instant::now();
			let (id, deadline) = waiting(scheduler.schedule(&None, &addr, &BUDGET))?;
			assert!(deadline >= before && deadline <= Instant::now());
			assert!(scheduler.schedule(&Some(id), &addr, &BUDGET).is_none());
		}
		Ok(())
	}

	#[test]
	fn immediate_idle_request_prevents_a_second_free_start() -> Result<(), Error> {
		// Workflow: use the idle credit for one request, then immediately submit
		// another request from the same peer or a different peer.
		// Expected: the second request is anchored to the first request's deadline
		// plus its own budget. Idle credit is not independently available per peer.
		// A long second budget avoids sleeping or a narrow timing assertion.
		for second_peer in [peer(1), peer(2)] {
			let mut scheduler = RequestScheduler::new();
			let (first_id, first_deadline) = waiting(scheduler.schedule(&None, &peer(1), &BUDGET))?;
			assert!(scheduler
				.schedule(&Some(first_id), &peer(1), &BUDGET)
				.is_none());
			let budget = HISTORY_WINDOW;
			let expected = first_deadline
				.checked_add(budget)
				.ok_or_else(|| Error::Internal("Test deadline overflow".into()))?;
			let (_, second_deadline) = waiting(scheduler.schedule(&None, &second_peer, &budget))?;
			assert_eq!(second_deadline, expected);
			assert_eq!(history(&scheduler, &peer(1))?.sum_request, BUDGET);
		}
		Ok(())
	}

	#[test]
	fn insufficient_idle_time_uses_latest_global_reservation() -> Result<(), Error> {
		// Workflow: retain reservations from two peers, with different deadlines,
		// then submit work from a third peer. The latest deadline was one second
		// ago, less than the requested ten-second budget.
		// Expected: the new deadline is latest + budget, not now + budget and
		// not older + budget. The idle credit therefore applies globally.
		let mut scheduler = RequestScheduler::new();
		let latest = past(Duration::from_secs(1))?;
		let older = latest
			.checked_sub(Duration::from_secs(1))
			.ok_or_else(|| Error::Internal("Test timestamp underflow".into()))?;
		scheduler.next_id = 2;
		for (id, expired) in [(1, older), (2, latest)] {
			scheduler.window_requests.insert(
				peer(id as u16),
				requests(vec![Grant {
					id,
					expired,
					duration: BUDGET,
				}])?,
			);
		}
		let budget = HISTORY_WINDOW;
		let expected = latest
			.checked_add(budget)
			.ok_or_else(|| Error::Internal("Test deadline overflow".into()))?;
		let (id, deadline) = waiting(scheduler.schedule(&None, &peer(3), &budget))?;
		assert_eq!(deadline, expected);
		assert_eq!(
			waiting(scheduler.schedule(&Some(id), &peer(3), &budget))?,
			(id, expected)
		);
		Ok(())
	}

	#[test]
	fn returning_peer_history_and_equal_activity_keep_existing_peer_ahead() -> Result<(), Error> {
		// Workflow:
		// 1. Give one peer a pending 100 ms reservation.
		// 2. Give a returning peer history of 100 ms, then repeat with 200 ms.
		// 3. Submit a new 100 ms request from the returning peer.
		// Expected outcome: in both cases the returning peer waits until 100 ms
		// after the existing deadline. The older reservation and retained history
		// are unchanged. Equal activity therefore keeps the existing peer ahead.
		// Recent elapsed history contributes to priority without a future history anchor.
		for previous_usage in [BUDGET, Duration::from_millis(200)] {
			let mut scheduler = RequestScheduler::new();
			let existing = peer(1);
			let returning = peer(2);
			let deadline = future()?;
			scheduler.next_id = 10;
			scheduler.peers.insert(
				existing.clone(),
				requests(vec![Grant {
					id: 10,
					expired: deadline,
					duration: BUDGET,
				}])?,
			);
			scheduler.window_requests.insert(
				returning.clone(),
				requests(vec![Grant {
					id: 5,
					expired: Instant::now(),
					duration: previous_usage,
				}])?,
			);
			let (_, wake_at) = waiting(scheduler.schedule(&None, &returning, &BUDGET))?;
			assert_eq!(wake_at.duration_since(deadline), BUDGET);
			assert_eq!(
				waiting(scheduler.schedule(&Some(10), &existing, &BUDGET))?,
				(10, deadline)
			);
			assert_eq!(history(&scheduler, &returning)?.sum_request, previous_usage);
		}
		Ok(())
	}

	#[test]
	fn existing_peers_priority_includes_recent_history() -> Result<(), Error> {
		// Workflow:
		// 1. Give A 100 ms pending plus 300 ms history; give B 200 ms pending.
		// 2. Queue another 100 ms request for A.
		// Expected outcome: A's combined activity is 400 ms, so its new request
		// ends 100 ms after B's deadline. B's deadline is unchanged. Comparing only
		// pending usage would incorrectly prioritize A instead.
		// Pending deadlines remain in the future; history has already elapsed.
		let mut scheduler = RequestScheduler::new();
		let a = peer(1);
		let b = peer(2);
		let a_deadline = future()?;
		let b_deadline = a_deadline
			.checked_add(Duration::from_millis(200))
			.ok_or_else(|| Error::Internal("Test deadline overflow".into()))?;
		scheduler.next_id = 3;
		scheduler.peers.insert(
			a.clone(),
			requests(vec![Grant {
				id: 2,
				expired: a_deadline,
				duration: BUDGET,
			}])?,
		);
		scheduler.peers.insert(
			b.clone(),
			requests(vec![Grant {
				id: 3,
				expired: b_deadline,
				duration: Duration::from_millis(200),
			}])?,
		);
		scheduler.window_requests.insert(
			a.clone(),
			requests(vec![Grant {
				id: 1,
				expired: Instant::now(),
				duration: Duration::from_millis(300),
			}])?,
		);
		let (_, deadline) = waiting(scheduler.schedule(&None, &a, &BUDGET))?;
		assert_eq!(deadline.duration_since(b_deadline), BUDGET);
		assert_eq!(
			waiting(scheduler.schedule(&Some(3), &b, &BUDGET))?,
			(3, b_deadline)
		);
		Ok(())
	}

	#[test]
	fn missing_ticket_uses_next_deadline_or_grants_when_outside_range() -> Result<(), Error> {
		// Workflow:
		// 1. Seed pending IDs 10 and 30 with increasing deadlines.
		// 2. Recheck exact IDs, missing ID 20, IDs 9 and 31, and an unknown peer.
		// Expected outcome: exact IDs retain their deadlines; ID 20 returns its
		// own ID with ID 30's deadline. Out-of-range IDs and the unknown peer
		// receive None. No new reservation or ticket ID is allocated.
		let mut scheduler = RequestScheduler::new();
		let addr = peer(1);
		let first = future()?;
		let last = first
			.checked_add(BUDGET)
			.ok_or_else(|| Error::Internal("Test deadline overflow".into()))?;
		scheduler.next_id = 30;
		scheduler.peers.insert(
			addr.clone(),
			requests(vec![
				Grant {
					id: 10,
					expired: first,
					duration: BUDGET,
				},
				Grant {
					id: 30,
					expired: last,
					duration: BUDGET,
				},
			])?,
		);
		for (id, deadline) in [(10, first), (20, last), (30, last)] {
			assert_eq!(
				waiting(scheduler.schedule(&Some(id), &addr, &BUDGET))?,
				(id, deadline)
			);
		}
		for id in [9, 31] {
			assert!(scheduler.schedule(&Some(id), &addr, &BUDGET).is_none());
		}
		assert!(scheduler.schedule(&Some(10), &peer(2), &BUDGET).is_none());
		assert_eq!(pending(&scheduler, &addr)?.pending.len(), 2);
		assert_eq!(scheduler.next_id, 30);
		Ok(())
	}

	#[test]
	fn elapsed_reservations_move_to_history_using_their_own_duration() -> Result<(), Error> {
		// Workflow:
		// 1. Seed elapsed reservations of 100 ms and 200 ms, plus a future 400 ms
		//    reservation for the same peer.
		// 2. Recheck the first ticket using a different caller budget of 900 ms.
		// Expected outcome: None; history contains two entries totaling 300 ms,
		// and the only pending entry totals 400 ms. The caller's 900 ms argument
		// must not replace either elapsed reservation's recorded duration.
		let mut scheduler = RequestScheduler::new();
		let addr = peer(1);
		let old = Instant::now();
		scheduler.next_id = 3;
		scheduler.peers.insert(
			addr.clone(),
			requests(vec![
				Grant {
					id: 1,
					expired: old,
					duration: BUDGET,
				},
				Grant {
					id: 2,
					expired: old,
					duration: Duration::from_millis(200),
				},
				Grant {
					id: 3,
					expired: future()?,
					duration: Duration::from_millis(400),
				},
			])?,
		);
		assert!(scheduler
			.schedule(&Some(1), &addr, &Duration::from_millis(900))
			.is_none());
		assert_eq!(
			history(&scheduler, &addr)?.sum_request,
			Duration::from_millis(300)
		);
		assert_eq!(history(&scheduler, &addr)?.pending.len(), 2);
		assert_eq!(
			pending(&scheduler, &addr)?.sum_request,
			Duration::from_millis(400)
		);
		assert_eq!(pending(&scheduler, &addr)?.pending.len(), 1);
		assert_eq!(scheduler.next_id, 3);
		Ok(())
	}

	#[test]
	fn old_history_is_subtracted_and_empty_peers_are_removed() -> Result<(), Error> {
		// Workflow:
		// 1. Give A an expired 300 ms history entry plus a retained 100 ms entry.
		// 2. Give B only an expired 100 ms entry.
		// 3. Trigger housekeeping by rechecking an unknown ticket.
		// Expected outcome: None; A retains exactly one entry totaling 100 ms,
		// and B is removed from history entirely. A's retained entry has just elapsed.
		let mut scheduler = RequestScheduler::new();
		let a = peer(1);
		let b = peer(2);
		let old = past(HISTORY_WINDOW + Duration::from_secs(1))?;
		scheduler.window_requests.insert(
			a.clone(),
			requests(vec![
				Grant {
					id: 1,
					expired: old,
					duration: Duration::from_millis(300),
				},
				Grant {
					id: 3,
					expired: Instant::now(),
					duration: BUDGET,
				},
			])?,
		);
		scheduler.window_requests.insert(
			b.clone(),
			requests(vec![Grant {
				id: 2,
				expired: old,
				duration: BUDGET,
			}])?,
		);
		assert!(scheduler.schedule(&Some(99), &peer(3), &BUDGET).is_none());
		assert_eq!(history(&scheduler, &a)?.sum_request, BUDGET);
		assert_eq!(history(&scheduler, &a)?.pending.len(), 1);
		assert!(!scheduler.window_requests.contains_key(&b));
		Ok(())
	}

	#[test]
	fn late_callers_are_granted_together_without_new_reservations() -> Result<(), Error> {
		// Workflow:
		// 1. Seed one elapsed 100 ms reservation for each of two peers.
		// 2. Recheck both tickets consecutively without sleeping.
		// Expected outcome: both return None, the pending map becomes empty,
		// and each peer has 100 ms of history. No new ID or delay is allocated;
		// this explicitly preserves the intended tolerance for temporary bursts.
		let mut scheduler = RequestScheduler::new();
		let now = Instant::now();
		scheduler.next_id = 2;
		for id in 1..=2 {
			scheduler.peers.insert(
				peer(id as u16),
				requests(vec![Grant {
					id,
					expired: now,
					duration: BUDGET,
				}])?,
			);
		}
		for id in 1..=2 {
			assert!(scheduler
				.schedule(&Some(id), &peer(id as u16), &BUDGET)
				.is_none());
		}
		assert!(scheduler.peers.is_empty());
		assert_eq!(scheduler.next_id, 2);
		assert_eq!(history(&scheduler, &peer(1))?.sum_request, BUDGET);
		assert_eq!(history(&scheduler, &peer(2))?.sum_request, BUDGET);
		Ok(())
	}

	#[test]
	fn ticket_wrap_clears_pending_and_restarts_for_known_and_unknown_peers() -> Result<(), Error> {
		// Workflow:
		// 1. Set the ID counter to u64::MAX with an existing pending reservation
		//    and a separate peer's retained history.
		// 2. Submit a request from the known peer; repeat with an unknown peer.
		// Expected outcome: both branches clear old pending work and restart at
		// ID 1 with exactly one new reservation. Retained history is preserved.
		// The pending reservation is future-dated; retained history has just elapsed.
		for requesting_peer in [peer(1), peer(2)] {
			let mut scheduler = RequestScheduler::new();
			let deadline = future()?;
			scheduler.next_id = u64::MAX;
			scheduler.peers.insert(
				peer(1),
				requests(vec![Grant {
					id: u64::MAX,
					expired: deadline,
					duration: BUDGET,
				}])?,
			);
			scheduler.window_requests.insert(
				peer(3),
				requests(vec![Grant {
					id: 5,
					expired: Instant::now(),
					duration: BUDGET,
				}])?,
			);
			let (id, _) = waiting(scheduler.schedule(&None, &requesting_peer, &BUDGET))?;
			assert_eq!(id, 1);
			assert_eq!(scheduler.next_id, 1);
			assert_eq!(scheduler.peers.len(), 1);
			assert_eq!(pending(&scheduler, &requesting_peer)?.pending.len(), 1);
			assert_eq!(history(&scheduler, &peer(3))?.sum_request, BUDGET);
		}
		Ok(())
	}
}
