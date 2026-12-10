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

use crate::conn::MessageHandler;
use crate::{Capabilities, ReasonForBan};
use mwc_core::core::hash::Hashed;
use mwc_core::core::{CompactBlock, Segment};

use crate::msg::{
	ArchiveHeaderData, Consumed, Headers, HeadersHashSegmentResponse, Message, Msg,
	OutputBitmapSegmentResponse, OutputSegmentResponse, PeerAddrs, PibdSyncState, Pong,
	SegmentRequest, SegmentResponse, StartHeadersHashResponse, Type,
};
use crate::serv::Server;
use crate::tor::arti::is_valid_onion_v3;
use crate::tracker::EventType;
use crate::tracker_message::TrackerMessage;
use crate::types::{Error, NetAdapter, PeerAddr};
use crate::Peer;
use mwc_chain::txhashset::BitmapSegment;
use mwc_crates::log::{debug, error, info, trace, warn};
use mwc_crates::secp::Secp256k1;
use std::convert::TryFrom;
use std::sync::{Arc, Weak};
use std::time::{Duration, Instant};

pub struct Protocol {
	peer: Weak<Peer>,
	adapter: Arc<dyn NetAdapter>,
	server: Server,
}

impl Protocol {
	pub(super) fn new(peer: Weak<Peer>, adapter: Arc<dyn NetAdapter>, server: Server) -> Protocol {
		Protocol {
			peer,
			adapter,
			server,
		}
	}

	fn wait_for_scheduled_time(&self, peer: &PeerAddr, duration: Duration) {
		let mut id: Option<u64> = None;

		loop {
			let res = self.server.request_scheduler(&id, peer, &duration);
			match res {
				Some((new_id, expire)) => {
					let sleep_interval = expire.saturating_duration_since(Instant::now());
					if sleep_interval.is_zero() {
						return;
					}
					std::thread::sleep(sleep_interval);
					id = Some(new_id);
				}
				None => return,
			}
		}
	}
}

impl MessageHandler for Protocol {
	fn consume(&self, secp: &mut Secp256k1, message: Message) -> Result<Consumed, Error> {
		let adapter = &self.adapter;

		let Some(peer) = self.peer.upgrade() else {
			return Ok(Consumed::Disconnect);
		};
		let peer_info = peer.get_info();
		let tracker = peer.tracker();

		let block_extra = peer_info.is_block_extra();

		// If we received a msg from a banned peer then log and drop it.
		// If we are getting a lot of these then maybe we are not cleaning
		// banned peers up correctly?
		if adapter.is_banned(&peer_info.addr)? {
			debug!(
				"handler: consume: peer {:?} banned, received: {}, dropping.",
				peer_info.addr, message,
			);
			return Ok(Consumed::Disconnect);
		}

		let consumed = match message {
			Message::Attachment(_update, _) => {
				error!(
					"handle_payload: Message::Attachment received but we never requested it. It is disabled in this version of node"
				);
				adapter.ban_peer(
					&peer_info.addr,
					ReasonForBan::BadRequest,
					"Message::Attachment received but we never requested it",
				)?;
				return Err(Error::BadMessage("Unexpected Message::Attachment".into()));
			}

			Message::Ping(ping) => {
				self.wait_for_scheduled_time(&peer_info.addr, Duration::from_millis(10));
				peer_info.update(ping.height, ping.total_difficulty);
				let head = adapter.get_head()?;
				Consumed::Response(Msg::new(
					Type::Pong,
					Pong {
						total_difficulty: head.total_difficulty(),
						height: head.height,
					},
					peer_info.version,
					self.server.get_context_id(),
					block_extra,
				)?)
			}

			Message::Pong(pong) => {
				// Note, no waiting for expected response
				let mut tr = tracker.write();
				if !tr.report_p2p_response(TrackerMessage::PingPong) {
					tr.add_event(
						EventType::Error("Unexpected Pong message".into()).into(),
						&peer_info.addr,
					);
				}
				drop(tr);
				peer_info.update(pong.height, pong.total_difficulty);
				Consumed::None
			}

			Message::BanReason(ban_reason) => {
				error!("handle_payload: BanReason {:?}", ban_reason);
				Consumed::Disconnect
			}

			Message::TransactionKernel(h) => {
				self.wait_for_scheduled_time(&peer_info.addr, Duration::from_millis(20));
				debug!("handle_payload: received tx kernel: {}", h);
				tracker.write().add_received_by_hash(h);
				adapter.tx_kernel_received(h, peer_info)?;
				Consumed::None
			}

			Message::GetTransaction(h) => {
				debug!("handle_payload: GetTransaction: {}", h);
				self.wait_for_scheduled_time(&peer_info.addr, Duration::from_millis(40));
				let tx = adapter.get_transaction(h)?;
				if let Some(tx) = tx {
					Consumed::Response(Msg::new(
						Type::Transaction,
						tx,
						peer_info.version,
						self.server.get_context_id(),
						block_extra,
					)?)
				} else {
					Consumed::None
				}
			}

			Message::Transaction(tx) => {
				// Because mwc-node advertise Capabilities::TX_KERNEL_HASH, transaction can arrive by request only. Let's enforse it
				// Note, no waiting for expected response
				debug!("handle_payload: received tx");
				let kernel = tx.kernels().first().ok_or_else(|| {
					mwc_chain::Error::Transaction(mwc_core::core::transaction::Error::Generic(
						"received transaction with no kernels".into(),
					))
				})?;
				let hash = kernel
					.hash(self.server.get_context_id())
					.map_err(mwc_chain::Error::from)?;

				let mut tr = tracker.write();
				tr.add_received_by_hash(hash);
				let match_response = if !tr.report_p2p_response(TrackerMessage::Transaction(hash)) {
					tr.add_event(
						EventType::Error("Unexpected Transaction message".into()).into(),
						&peer_info.addr,
					);
					false
				} else {
					true
				};
				drop(tr);
				if match_response {
					adapter.transaction_received(secp, tx, false)?;
				}
				Consumed::None
			}

			Message::StemTransaction(tx) => {
				debug!("handle_payload: received stem tx");
				self.wait_for_scheduled_time(&peer_info.addr, Duration::from_millis(100));
				// Do not track stem transactions so fluff and embargo expiration still work.
				adapter.transaction_received(secp, tx, true)?;
				Consumed::None
			}

			Message::GetBlock(h) => {
				trace!("handle_payload: GetBlock: {}", h);
				self.wait_for_scheduled_time(&peer_info.addr, Duration::from_millis(50));
				let bo = adapter.get_block(secp, h, peer_info)?;
				if let Some(b) = bo {
					let response = Msg::new(
						Type::Block,
						&b,
						peer_info.version,
						self.server.get_context_id(),
						block_extra,
					)?;
					Consumed::Response(response)
				} else {
					Consumed::None
				}
			}

			Message::Block(b) => {
				// Note, no waiting for expected response
				let b: mwc_core::core::Block = b.into();
				let hash = b
					.hash(self.server.get_context_id())
					.map_err(mwc_chain::Error::from)?;
				debug!(
					"handle_payload: received block {}, {}",
					b.header.height, hash
				);

				let mut tr = tracker.write();
				tr.add_received_by_hash(hash);
				let match_response = if !tr.report_p2p_response(TrackerMessage::Block(hash)) {
					tr.add_event(
						EventType::Error("Unexpected Block message".into()).into(),
						&peer_info.addr,
					);
					false
				} else {
					true
				};
				drop(tr);

				if match_response {
					adapter.block_received(secp, b, &peer)?;
				}
				Consumed::None
			}

			Message::GetCompactBlock(h) => {
				self.wait_for_scheduled_time(&peer_info.addr, Duration::from_millis(150));
				if let Some(b) = adapter.get_block(secp, h, peer_info)? {
					let cb: CompactBlock = CompactBlock::from(b).map_err(|e| {
						Error::Internal(format!("Unable to build COmpact block, {}", e))
					})?;
					let response = Msg::new(
						Type::CompactBlock,
						&cb,
						peer_info.version,
						self.server.get_context_id(),
						block_extra,
					)?;
					Consumed::Response(response)
				} else {
					Consumed::None
				}
			}

			Message::CompactBlock(b) => {
				self.wait_for_scheduled_time(&peer_info.addr, Duration::from_millis(200));
				debug!("handle_payload: received compact block");
				let b: CompactBlock = b.into();
				let hash = b
					.hash(self.server.get_context_id())
					.map_err(mwc_chain::Error::from)?;

				tracker.write().add_received_by_hash(hash);
				adapter.compact_block_received(secp, b, &peer)?;
				Consumed::None
			}
			Message::TorAddress(tor_address) => {
				// Not used, keeping for backward compatibility
				debug!(
					"TorAddress received from {:?}, address = {:?} - Skipped",
					peer_info, tor_address
				);
				// Intentionally count this legacy announcement as NoResponse for scoring,
				// even though no request was left unanswered. A one-time announcement
				// from a legacy peer has little impact; repeated announcements from a
				// spammer accumulate penalties under the normal scoring rules.
				tracker.write().add_event(
					EventType::NoResponse("TorAddress request".into()).into(),
					&peer_info.addr,
				);
				Consumed::None
			}

			Message::GetHeaders(loc) => {
				self.wait_for_scheduled_time(&peer_info.addr, Duration::from_millis(100));
				// load headers from the locator
				let headers = adapter.locate_headers(&loc.hashes)?;

				// serialize and send all the headers over
				Consumed::Response(Msg::new(
					Type::Headers,
					Headers { headers },
					peer_info.version,
					self.server.get_context_id(),
					block_extra,
				)?)
			}

			// "header first" block propagation - if we have not yet seen this block
			// we can go request it from some of our peers
			Message::Header(header) => {
				self.wait_for_scheduled_time(&peer_info.addr, Duration::from_millis(100));
				let header: mwc_core::core::BlockHeader = header.into();
				let hash = header
					.hash(self.server.get_context_id())
					.map_err(mwc_chain::Error::from)?;
				tracker.write().add_received_by_hash(hash);
				adapter.header_received(header, &peer)?;
				Consumed::None
			}

			Message::Headers(data) => {
				let mut tr = tracker.write();

				// Each locator alternative is tracked separately. Matching one intentionally
				// leaves the unused alternatives in the bounded LRU cache; later insertions
				// eventually evict them. We do not explicitly clean up the whole locator.
				let match_response = match data.headers.first() {
					Some(h) => {
						if data.remaining > 0 {
							// partial response
							match tr
								.report_p2p_partial_response(TrackerMessage::Headers(h.prev_hash))
							{
								Some(start) => {
									// registeting the next event with original stating time
									if let Some(h) = data.headers.last() {
										let hash = h
											.hash(self.server.get_context_id())
											.map_err(mwc_chain::Error::from)?;
										tr.report_p2p_partial_request(
											TrackerMessage::Headers(hash),
											start,
										);
									}
									true
								}
								None => {
									tr.add_event(
										EventType::Error("Unexpected Headers message".into())
											.into(),
										&peer_info.addr,
									);
									false
								}
							}
						} else {
							// Last package with headers must be finally reported well
							if !tr.report_p2p_response(TrackerMessage::Headers(h.prev_hash)) {
								tr.add_event(
									EventType::Error("Unexpected Headers message".into()).into(),
									&peer_info.addr,
								);
								false
							} else {
								true
							}
						}
					}
					None => {
						// Intentional policy: we request headers from peers advertising greater
						// total difficulty, so we expect them to provide some headers. An empty
						// response therefore receives a penalty under that assumption.
						tr.add_event(
							EventType::Error("Empty Headers message".into()).into(),
							&peer_info.addr,
						);
						false
					}
				};
				drop(tr);

				if match_response {
					adapter.headers_received(&data.headers, data.remaining, &peer)?;
				} else if let Some(first) = data.headers.first() {
					info!(
						"Unmatched Headers fragment from {}, first height {}, prev {}, count {}, remaining {}",
						peer_info.addr,
						first.height,
						first.prev_hash,
						data.headers.len(),
						data.remaining
					);
				}
				Consumed::None
			}

			Message::GetPeerAddrs(get_peers) => {
				self.wait_for_scheduled_time(&peer_info.addr, Duration::from_millis(50));
				let mut peers =
					adapter.find_peer_addrs(get_peers.capabilities & !Capabilities::TOR_ADDRESS)?;

				// Loopbacks really not interesting for other peers. Loopbacks are possible because of the local setup
				peers.retain(|p| !p.is_loopback());

				// if this peer does not support TOR, do not send them the tor peers.
				// doing so will cause them to ban us because it's not part of the old protocol.
				let peers = if !get_peers.capabilities.contains(Capabilities::TOR_ADDRESS) {
					let mut peers_filtered = vec![];
					for peer in peers {
						match peer.clone() {
							PeerAddr::Onion(_) => {}
							_ => {
								peers_filtered.push(peer);
							}
						}
					}
					peers_filtered
				} else {
					peers
				};

				Consumed::Response(Msg::new(
					Type::PeerAddrs,
					PeerAddrs { peers },
					peer_info.version,
					self.server.get_context_id(),
					block_extra,
				)?)
			}

			Message::PeerAddrs(peer_addrs) => {
				let mut tr = tracker.write();
				let match_response = if !tr.report_p2p_response(TrackerMessage::PeerAddrs) {
					tr.add_event(
						EventType::Error("Unexpected PeerAddrs message".into()).into(),
						&peer_info.addr,
					);
					false
				} else {
					true
				};
				drop(tr);

				if match_response {
					let mut peers: Vec<PeerAddr> = Vec::new();
					let self_address = self.server.get_self_onion_address()?;
					for peer in peer_addrs.peers {
						match peer.clone() {
							PeerAddr::Onion(address) => {
								if is_valid_onion_v3(&address) {
									match &self_address {
										Some(self_address) => {
											if address != *self_address {
												debug!("Pushing peer address {:?}", peer);
												peers.push(peer);
											} else {
												debug!(
													"Not pushing self onion address = {}",
													address
												);
											}
										}
										None => {
											debug!("Pushing peer address {:?}", peer);
											peers.push(peer);
										}
									}
								} else {
									debug!("Skipping peer with invalid onion address {:?}", peer);
								}
							}
							PeerAddr::Ip(_) => {
								if peer.is_loopback() {
									debug!("Not pushing loopback addresse = {:?}", peer);
								} else {
									debug!("Pushing peer address {:?}", peer);
									peers.push(peer);
								}
							}
						}
					}
					adapter.peer_addrs_received(&peer_info.addr, peers);
				}
				Consumed::None
			}

			Message::TxHashSetRequest(_sm_req) => {
				warn!(
					"Get message TxHashSetRequest, it is dropped as old and open for DDOS attack protocol. mwc-node unable to request all chain any more."
				);
				adapter.ban_peer(
					&peer_info.addr,
					ReasonForBan::BadRequest,
					"txhashset archive requested",
				)?;
				return Err(Error::BadMessage("Unexpected TxHashSetRequest".into()));
			}

			Message::TxHashSetArchive(_sm_arch) => {
				error!(
					"handle_payload: txhashset archive received but we never requested it. It is disabled in this version of node"
				);
				adapter.ban_peer(
					&peer_info.addr,
					ReasonForBan::BadRequest,
					"txhashset archive received but we never requested it",
				)?;
				return Err(Error::BadMessage("Unexpected TxHashSetArchive".into()));
			}
			// PIBD/header-hash sync is best-effort. If we cannot prepare or serve
			// a requested segment, log the failure and let the peer retry or fall
			// back through normal sync. Bad received segments are reported to state
			// sync where peers are penalized, so keep this protocol layer coarse and
			// only split out cases that need a response, such as archive mismatch.
			Message::StartHeadersHashRequest(sm_req) => {
				self.wait_for_scheduled_time(&peer_info.addr, Duration::from_millis(400));
				debug!(
					"handle_payload: start Headers Hash request for archive hegiht {}",
					sm_req.archive_height
				);
				let archive_header = match self.adapter.txhashset_archive_header() {
					Ok(header) => header,
					Err(e) => {
						warn!(
							"Unable to read archive header for Headers Hash request {}. Error: {}",
							sm_req.archive_height, e
						);
						return Ok(Consumed::None);
					}
				};
				let archive_hash = archive_header.hash(self.server.get_context_id())?;
				if archive_header.height != sm_req.archive_height {
					return Ok(Consumed::Response(Msg::new(
						Type::HasAnotherArchiveHeader,
						&ArchiveHeaderData {
							height: archive_header.height,
							hash: archive_hash,
						},
						peer_info.version,
						self.server.get_context_id(),
						block_extra,
					)?));
				}
				match self.adapter.prepare_segmenter() {
					Ok(segmenter) => {
						let header = segmenter.header();
						if header.height == sm_req.archive_height {
							Consumed::Response(Msg::new(
								Type::StartHeadersHashResponse,
								&StartHeadersHashResponse {
									archive_height: header.height,
									headers_root_hash: segmenter.headers_root()?,
								},
								peer_info.version,
								self.server.get_context_id(),
								block_extra,
							)?)
						} else {
							Consumed::Response(Msg::new(
								Type::HasAnotherArchiveHeader,
								&ArchiveHeaderData {
									height: header.height,
									hash: header.hash(self.server.get_context_id())?,
								},
								peer_info.version,
								self.server.get_context_id(),
								block_extra,
							)?)
						}
					}
					Err(e) => {
						warn!(
							"Unable to prepare segmented Headers Hash request {}. Error: {}",
							sm_req.archive_height, e
						);
						Consumed::None
					}
				}
			}
			Message::StartHeadersHashResponse(sm_req) => {
				let mut tr = tracker.write();
				let match_response = if !tr.report_p2p_response(TrackerMessage::StartHeadersHash) {
					tr.add_event(
						EventType::Error("Unexpected StartHeadersHash message".into()).into(),
						&peer_info.addr,
					);
					false
				} else {
					true
				};
				drop(tr);

				if match_response {
					let StartHeadersHashResponse {
						archive_height,
						headers_root_hash,
					} = sm_req;
					debug!(
						"Received Headers Hash Response for {}, {}",
						archive_height, headers_root_hash
					);

					adapter.receive_headers_hash_response(
						&peer,
						archive_height,
						headers_root_hash,
					)?;
				}
				Consumed::None
			}
			Message::GetHeadersHashesSegment(req) => {
				self.wait_for_scheduled_time(&peer_info.addr, Duration::from_millis(150));
				let SegmentRequest {
					block_hash: header_hashes_root,
					identifier,
				} = req;

				match self
					.adapter
					.get_header_hashes_segment(header_hashes_root, identifier)
				{
					Ok(segment) => Consumed::Response(Msg::new(
						Type::OutputHeadersHashesSegment,
						HeadersHashSegmentResponse {
							headers_root_hash: header_hashes_root,
							response: SegmentResponse {
								block_hash: header_hashes_root,
								segment,
							},
						},
						peer_info.version,
						self.server.get_context_id(),
						block_extra,
					)?),
					Err(mwc_chain::Error::SegmenterHeaderMismatch(hash, height)) => {
						Consumed::Response(Msg::new(
							Type::HasAnotherArchiveHeader,
							&ArchiveHeaderData {
								height: height,
								hash: hash,
							},
							peer_info.version,
							self.server.get_context_id(),
							block_extra,
						)?)
					}
					Err(e) => {
						warn!(
							"Failed to process GetHeadersHashesSegment for header_hashes_root={} and identifier={:?}. Error: {}",
							header_hashes_root, identifier, e
						);
						Consumed::None
					}
				}
			}
			Message::OutputHeadersHashesSegment(req) => {
				let HeadersHashSegmentResponse {
					headers_root_hash,
					response,
				} = req;
				debug!(
					"Received Headers Hash Segment: {}, {}",
					headers_root_hash,
					response.segment.id()
				);

				let mut tr = tracker.write();
				let match_response = if !tr.report_p2p_response(
					TrackerMessage::HeadersHashesSegment(SegmentRequest {
						block_hash: headers_root_hash,
						identifier: response.segment.identifier().clone(),
					}),
				) {
					tr.add_event(
						EventType::Error("Unexpected OutputHeadersHashesSegment message".into())
							.into(),
						&peer_info.addr,
					);
					false
				} else {
					true
				};
				drop(tr);

				if match_response {
					self.adapter.receive_header_hashes_segment(
						&peer,
						headers_root_hash,
						response.segment.into(),
					)?;
				}
				Consumed::None
			}
			Message::StartPibdSyncRequest(sm_req) => {
				self.wait_for_scheduled_time(&peer_info.addr, Duration::from_millis(400));
				debug!(
					"handle_payload: start PIBD request for {} at {}",
					sm_req.hash, sm_req.height
				);
				let archive_header = match self.adapter.txhashset_archive_header() {
					Ok(header) => header,
					Err(e) => {
						warn!(
							"Unable to read archive header for PIBD request for {} at {}. Error: {}",
							sm_req.hash, sm_req.height, e
						);
						return Ok(Consumed::None);
					}
				};
				let archive_hash = archive_header.hash(self.server.get_context_id())?;
				if archive_hash != sm_req.hash || archive_header.height != sm_req.height {
					return Ok(Consumed::Response(Msg::new(
						Type::HasAnotherArchiveHeader,
						&ArchiveHeaderData {
							height: archive_header.height,
							hash: archive_hash,
						},
						peer_info.version,
						self.server.get_context_id(),
						block_extra,
					)?));
				}
				match self.adapter.prepare_segmenter() {
					Ok(segmenter) => {
						let header = segmenter.header();
						let header_hash = header.hash(self.server.get_context_id())?;
						if header_hash == sm_req.hash && header.height == sm_req.height {
							let bitmap_root_hash = match segmenter.bitmap_root() {
								Ok(hash) => hash,
								Err(e) => {
									warn!(
										"Unable to calculate bitmap root for PIBD request for {} at {}. Error: {}",
										sm_req.hash, sm_req.height, e
									);
									return Err(e.into());
								}
							};
							// we can start the sync process, let's prepare the segmenter
							Consumed::Response(Msg::new(
								Type::PibdSyncState,
								&PibdSyncState {
									header_height: header.height,
									header_hash: header_hash,
									output_bitmap_root: bitmap_root_hash,
								},
								peer_info.version,
								self.server.get_context_id(),
								block_extra,
							)?)
						} else {
							Consumed::Response(Msg::new(
								Type::HasAnotherArchiveHeader,
								&ArchiveHeaderData {
									height: header.height,
									hash: header_hash,
								},
								peer_info.version,
								self.server.get_context_id(),
								block_extra,
							)?)
						}
					}
					Err(e) => {
						warn!(
							"Unable to prepare segment for PIBD request for {} at {}. Error: {}",
							sm_req.hash, sm_req.height, e
						);
						Consumed::None
					}
				}
			}
			Message::GetOutputBitmapSegment(req) => {
				self.wait_for_scheduled_time(&peer_info.addr, Duration::from_millis(200));
				let SegmentRequest {
					block_hash,
					identifier,
				} = req;

				match self.adapter.get_bitmap_segment(block_hash, identifier) {
					Ok(segment) => Consumed::Response(Msg::new(
						Type::OutputBitmapSegment,
						OutputBitmapSegmentResponse {
							block_hash,
							segment: BitmapSegment::try_from(segment)?,
						},
						peer_info.version,
						self.server.get_context_id(),
						block_extra,
					)?),
					Err(mwc_chain::Error::SegmenterHeaderMismatch(hash, height)) => {
						Consumed::Response(Msg::new(
							Type::HasAnotherArchiveHeader,
							&ArchiveHeaderData {
								height: height,
								hash: hash,
							},
							peer_info.version,
							self.server.get_context_id(),
							block_extra,
						)?)
					}
					Err(e) => {
						warn!(
							"Failed to process GetOutputBitmapSegment for block_hash={} and identifier={:?}. Error: {}",
							block_hash, identifier, e
						);
						Consumed::None
					}
				}
			}
			Message::GetOutputSegment(req) => {
				self.wait_for_scheduled_time(&peer_info.addr, Duration::from_millis(100));
				let SegmentRequest {
					block_hash,
					identifier,
				} = req;

				match self.adapter.get_output_segment(block_hash, identifier) {
					Ok(segment) => Consumed::Response(Msg::new(
						Type::OutputSegment,
						OutputSegmentResponse {
							response: SegmentResponse {
								block_hash,
								segment,
							},
						},
						peer_info.version,
						self.server.get_context_id(),
						block_extra,
					)?),
					Err(mwc_chain::Error::SegmenterHeaderMismatch(hash, height)) => {
						Consumed::Response(Msg::new(
							Type::HasAnotherArchiveHeader,
							&ArchiveHeaderData {
								height: height,
								hash: hash,
							},
							peer_info.version,
							self.server.get_context_id(),
							block_extra,
						)?)
					}
					Err(e) => {
						warn!(
							"Failed to process GetOutputSegment for block_hash={} and identifier={:?}. Error: {}",
							block_hash, identifier, e
						);
						Consumed::None
					}
				}
			}
			Message::GetRangeProofSegment(req) => {
				self.wait_for_scheduled_time(&peer_info.addr, Duration::from_millis(100));
				let SegmentRequest {
					block_hash,
					identifier,
				} = req;
				match self.adapter.get_rangeproof_segment(block_hash, identifier) {
					Ok(segment) => Consumed::Response(Msg::new(
						Type::RangeProofSegment,
						SegmentResponse {
							block_hash,
							segment,
						},
						peer_info.version,
						self.server.get_context_id(),
						block_extra,
					)?),
					Err(mwc_chain::Error::SegmenterHeaderMismatch(hash, height)) => {
						Consumed::Response(Msg::new(
							Type::HasAnotherArchiveHeader,
							&ArchiveHeaderData {
								height: height,
								hash: hash,
							},
							peer_info.version,
							self.server.get_context_id(),
							block_extra,
						)?)
					}
					Err(e) => {
						warn!(
							"Failed to process GetRangeProofSegment for block_hash={} and identifier={:?}. Error: {}",
							block_hash, identifier, e
						);
						Consumed::None
					}
				}
			}
			Message::GetKernelSegment(req) => {
				self.wait_for_scheduled_time(&peer_info.addr, Duration::from_millis(100));
				let SegmentRequest {
					block_hash,
					identifier,
				} = req;

				match self.adapter.get_kernel_segment(block_hash, identifier) {
					Ok(segment) => Consumed::Response(Msg::new(
						Type::KernelSegment,
						SegmentResponse {
							block_hash,
							segment,
						},
						peer_info.version,
						self.server.get_context_id(),
						block_extra,
					)?),
					Err(mwc_chain::Error::SegmenterHeaderMismatch(hash, height)) => {
						Consumed::Response(Msg::new(
							Type::HasAnotherArchiveHeader,
							&ArchiveHeaderData {
								height: height,
								hash: hash,
							},
							peer_info.version,
							self.server.get_context_id(),
							block_extra,
						)?)
					}
					Err(e) => {
						warn!(
							"Failed to process GetKernelSegment for block_hash={} and identifier={:?}. Error: {}",
							block_hash, identifier, e
						);
						Consumed::None
					}
				}
			}
			Message::PibdSyncState(req) => {
				debug!(
					"Received PibdSyncState from peer {:?}. Header height={}, output_bitmap_root={}",
					peer_info.addr, req.header_height, req.output_bitmap_root
				);

				let mut tr = tracker.write();
				let match_response =
					if !tr.report_p2p_response(TrackerMessage::PibdSyncRequest(ArchiveHeaderData {
						hash: req.header_hash,
						height: req.header_height,
					})) {
						tr.add_event(
							EventType::Error("Unexpected PibdSyncState message".into()).into(),
							&peer_info.addr,
						);
						false
					} else {
						true
					};
				drop(tr);

				if match_response {
					if let Err(e) = self.adapter.recieve_pibd_status(
						&peer_info.addr,
						req.header_hash,
						req.header_height,
						req.output_bitmap_root,
					) {
						info!(
							"recieve_pibd_status will retry because it failed with error, {}",
							e
						)
					}
				}
				Consumed::None
			}
			Message::HasAnotherArchiveHeader(req) => {
				// We can't check if that request was asked, only can wait
				self.wait_for_scheduled_time(&peer_info.addr, Duration::from_millis(200));
				debug!(
					"Received HasAnotherArchiveHeader from peer {:?}. Has header at height {}",
					peer_info.addr, req.height
				);
				if let Err(e) = self.adapter.recieve_another_archive_header(
					&peer_info.addr,
					req.hash,
					req.height,
				) {
					info!(
						"recieve_another_archive_header will retry because it failed with error, {}",
						e
					)
				}
				Consumed::None
			}
			Message::OutputBitmapSegment(req) => {
				let OutputBitmapSegmentResponse {
					block_hash,
					segment,
				} = req;
				debug!(
					"Received Output Bitmap Segment: bh: {}, segment {}",
					block_hash, segment.identifier
				);

				let mut tr = tracker.write();
				let match_response = if !tr.report_p2p_response(
					TrackerMessage::OutputBitmapSegment(SegmentRequest {
						block_hash: block_hash.clone(),
						identifier: segment.identifier,
					}),
				) {
					tr.add_event(
						EventType::Error("Unexpected OutputBitmapSegment message".into()).into(),
						&peer_info.addr,
					);
					false
				} else {
					true
				};
				drop(tr);

				if match_response {
					adapter.receive_bitmap_segment(
						&peer,
						block_hash,
						Segment::try_from(segment)?,
					)?;
				}
				Consumed::None
			}
			Message::OutputSegment(req) => {
				let OutputSegmentResponse { response } = req;
				debug!(
					"Received Output Segment: bh {}, {}",
					response.block_hash,
					response.segment.id()
				);

				let mut tr = tracker.write();
				let match_response =
					if !tr.report_p2p_response(TrackerMessage::OutputSegment(SegmentRequest {
						block_hash: response.block_hash.clone(),
						identifier: response.segment.id().clone(),
					})) {
						tr.add_event(
							EventType::Error("Unexpected OutputSegment message".into()).into(),
							&peer_info.addr,
						);
						false
					} else {
						true
					};
				drop(tr);

				if match_response {
					adapter.receive_output_segment(&peer, response.block_hash, response.segment)?;
				}
				Consumed::None
			}
			Message::RangeProofSegment(req) => {
				let SegmentResponse {
					block_hash,
					segment,
				} = req;
				debug!(
					"Received Rangeproof Segment: bh {}, {}",
					block_hash,
					segment.id()
				);

				let mut tr = tracker.write();
				let match_response =
					if !tr.report_p2p_response(TrackerMessage::RangeProofSegment(SegmentRequest {
						block_hash: block_hash.clone(),
						identifier: segment.id().clone(),
					})) {
						tr.add_event(
							EventType::Error("Unexpected RangeProofSegment message".into()).into(),
							&peer_info.addr,
						);
						false
					} else {
						true
					};
				drop(tr);

				if match_response {
					adapter.receive_rangeproof_segment(&peer, block_hash, segment)?;
				}
				Consumed::None
			}
			Message::KernelSegment(req) => {
				let SegmentResponse {
					block_hash,
					segment,
				} = req;
				debug!(
					"Received Kernel Segment: bh {}, {}",
					block_hash,
					segment.id()
				);

				let mut tr = tracker.write();
				let match_response =
					if !tr.report_p2p_response(TrackerMessage::KernelSegment(SegmentRequest {
						block_hash: block_hash.clone(),
						identifier: segment.id().clone(),
					})) {
						tr.add_event(
							EventType::Error("Unexpected KernelSegment message".into()).into(),
							&peer_info.addr,
						);
						false
					} else {
						true
					};
				drop(tr);

				if match_response {
					adapter.receive_kernel_segment(&peer, block_hash, segment)?;
				}
				Consumed::None
			}
			Message::Unknown(_) => Consumed::None,
		};
		Ok(consumed)
	}
}
