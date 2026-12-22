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

// sync_utils contain banch of shared between mutiple sync modules routines
// Normally we would put that into the base class, but rust doesn't support that.

#[cfg(test)]
use super::sync_utils::TestPeerStatus;
use crate::mwc::sync::header_pibd_hashes_sync::{
	HeadersPibdHashResponseStatus, HeadersPibdHashSync,
};
use crate::mwc::sync::header_pibd_sync::HeaderPibdSync;
use crate::mwc::sync::peer_sync::PeerSync;
use crate::mwc::sync::state_sync::StateSync;
use crate::mwc::sync::sync_utils::{self, SyncRequestResponses, SyncResponse};
use mwc_chain::txhashset::BitmapChunk;
use mwc_chain::{Chain, ChainHeadReset, Error, NodeSyncStatus};
use mwc_core::core::hash::{Hash, Hashed};
use mwc_core::core::{Block, BlockHeader, OutputIdentifier, Segment, TxKernel};
use mwc_core::global::PibdArchive;
use mwc_crates::log::{debug, info};
use mwc_crates::parking_lot::RecursiveRwLock;
use mwc_crates::secp::pedersen::RangeProof;
use mwc_crates::secp::{ContextFlag, Secp256k1};
use mwc_p2p::{Capabilities, PeerAddr, Peers};
use mwc_util::StopState;
use std::sync::Arc;

const MIN_SYNC_TARGET_RESPONSES: usize = 2;
const MIN_HEADER_FALLBACK_PEERS: usize = 2;

/// Sync Manager is reponsible for coordination of all syncing process
pub struct SyncManager {
	chain: Arc<Chain>,
	headers_hashes: RecursiveRwLock<HeadersPibdHashSync>,
	pibd_headers: HeaderPibdSync,
	state: StateSync,
	peer_sync: PeerSync,
	sync_state: Arc<NodeSyncStatus>,
	stop_state: Arc<StopState>,
}

impl SyncManager {
	pub fn new(
		chain: Arc<Chain>,
		sync_state: Arc<NodeSyncStatus>,
		stop_state: Arc<StopState>,
	) -> Self {
		SyncManager {
			chain: chain.clone(),
			headers_hashes: RecursiveRwLock::new(HeadersPibdHashSync::new(chain.clone())),
			pibd_headers: HeaderPibdSync::new(chain.clone()),
			state: StateSync::new(chain.clone()),
			peer_sync: PeerSync::new(chain.clone()),
			sync_state,
			stop_state,
		}
	}

	/// Cancel requests owned by the previous connection before scheduling new ones.
	pub fn peer_connected(&self, peer: &PeerAddr) {
		self.headers_hashes.write().clear_peer_requests(peer);
		self.pibd_headers.clear_peer_requests(peer);
		self.peer_sync.clear_peer_requests(peer);
		self.state.clear_peer_requests(peer);
	}

	fn reset_peer_sync(&self) {
		self.peer_sync.reset();
	}

	pub fn sync_request(&self, peers: &Arc<Peers>) -> Result<SyncResponse, Error> {
		if !self.sync_state.is_state_ready() {
			self.reset_peer_sync();
		}
		if self.sync_state.get_status().is_txhashset_validation() {
			return Ok(SyncResponse::new(
				SyncRequestResponses::Syncing,
				Capabilities::PIBD_HIST,
				"Verifying state snapshot".into(),
			));
		}
		// Archive nodes and nodes with a verified state continue with PeerSync.
		if self.sync_state.is_state_ready() {
			return self.peer_sync.request(peers, &self.sync_state);
		}
		let context_id = peers.get_context_id();
		let sync_target_votes: Vec<(u64, u64)> = peers
			.iter()
			.outbound()
			.connected()
			.filter(|peer| peer.get_info().has_known_tip())
			.with_capabilities(Capabilities::HEADERS_HASH)
			.into_iter()
			.map(|peer| {
				let (height, _) = peer.get_info().get_height_and_difficulty();
				(PibdArchive::Current.height(context_id, height), height)
			})
			.collect();
		let required_responses = sync_target_votes.len() / 2 + 1;
		let best_height = match sync_utils::select_quorum(
			sync_target_votes.into_iter(),
			required_responses,
			MIN_SYNC_TARGET_RESPONSES,
			|(archive_height, _)| *archive_height,
		) {
			sync_utils::QuorumSelection::Selected {
				value: archive_height,
				items,
			} => {
				let height = items
					.iter()
					.map(|(_, height)| *height)
					.max()
					.unwrap_or(archive_height);
				debug!(
					"Selected sync target height {}, archive height {}",
					height, archive_height
				);
				height
			}
			sync_utils::QuorumSelection::NeedMoreResponses { responses } => {
				return Ok(SyncResponse::new(
					SyncRequestResponses::WaitingForPeers,
					Capabilities::HEADERS_HASH,
					format!(
						"Need more HEADERS_HASH peers to select sync target. Has peers: {}",
						responses
					),
				));
			}
			sync_utils::QuorumSelection::NoQuorum {
				responses,
				best_count,
			} => {
				return Ok(SyncResponse::new(
					SyncRequestResponses::WaitingForPeers,
					Capabilities::HEADERS_HASH,
					format!(
						"No quorum for sync target archive height. Has peers: {}, best target peers: {}",
						responses, best_count
					),
				));
			}
		};

		let r = self.headers_hashes.read().request_pre(best_height)?;
		let headers_hash_resp = match r {
			Some(resp) => resp,
			None => {
				self.headers_hashes
					.write()
					.request_impl(peers, &self.sync_state, best_height)?
			}
		};

		debug!("headers_hash_resp: {:?}", headers_hash_resp);
		match headers_hash_resp.response {
			SyncRequestResponses::WaitingForPeers => return Ok(headers_hash_resp),
			SyncRequestResponses::Syncing => return Ok(headers_hash_resp),
			SyncRequestResponses::HeadersPibdReady | SyncRequestResponses::HeadersHashReady => {}
			_ => {
				debug_assert!(false);
			}
		}

		let snapshot = self
			.headers_hashes
			.read()
			.snapshot_for_best_height(best_height);
		let headers = self
			.pibd_headers
			.request(peers, &self.sync_state, &snapshot, best_height)?;
		match headers.response {
			SyncRequestResponses::HeadersPibdReady | SyncRequestResponses::HeadersReady => {}
			SyncRequestResponses::WaitingForPeers => {
				// Losing suppliers says nothing about the validity of their checkpoint.
				self.headers_hashes
					.write()
					.reconsider_unavailable_root(peers);
				return Ok(headers);
			}
			_ => return Ok(headers),
		}
		self.request_chain(peers, best_height)
	}

	/// Hand off to PeerSync once the snapshot is ready for regular synchronization.
	fn request_chain(&self, peers: &Arc<Peers>, best_height: u64) -> Result<SyncResponse, Error> {
		let state = self.state.request(
			peers,
			self.sync_state.clone(),
			self.stop_state.clone(),
			best_height,
		)?;
		if state.response != SyncRequestResponses::StatePibdReady {
			self.reset_peer_sync();
			return Ok(state);
		}
		self.peer_sync.request(peers, &self.sync_state)
	}

	/// Release a header-only branch whose suppliers have disappeared. Leave room
	/// for a remaining peer's advertised work to start an ordinary header download.
	/// Runtime fallback requires at least two outbound peers with known tips,
	/// all advertising less work than our selected headers.
	/// Startup runs after local validation and before peer connections or PIBD,
	/// so it does not require this sync session to have established state readiness.
	pub fn truncate_header_head(&self, peers: &Arc<Peers>, startup: bool) -> Result<(), Error> {
		if self.sync_state.get_status().is_txhashset_validation()
			|| (!startup && !self.sync_state.is_state_ready())
		{
			return Ok(());
		}
		let headers = self.chain.header_head()?;
		let body = self.chain.head()?;
		if headers.last_block_h == body.last_block_h {
			return Ok(());
		}
		// Preserve genesis download progress except on archive startup.
		// Archive nodes skip PIBD and start PeerSync from the applied body tip.
		if body.height == 0 && !(startup && self.chain.archive_mode()) {
			return Ok(());
		}
		// A disconnect or an inbound advertisement is not enough evidence to
		// discard sync progress. Handshakes without a height cannot vote either.
		let peer_tips: Vec<_> = peers
			.iter()
			.connected()
			.filter(move |peer| {
				peer.get_info().has_known_tip() && (startup || peer.get_info().is_outbound())
			})
			.into_iter()
			.map(|peer| peer.get_info().get_height_and_difficulty())
			.collect();
		if !startup && peer_tips.len() < MIN_HEADER_FALLBACK_PEERS {
			return Ok(());
		}
		let best_tip = peer_tips
			.into_iter()
			.max_by_key(|(height, work)| (*work, *height));
		if best_tip.is_some_and(|(_, work)| work >= headers.total_difficulty) {
			return Ok(());
		}
		let mut target = self.chain.get_block_header(&body.last_block_h)?;
		if let Some((height, work)) = best_tip.filter(|(_, work)| *work > body.total_difficulty) {
			target = self.chain.get_block_header(&headers.last_block_h)?;
			// An exact height/work match on our body branch can start body sync
			// immediately. On a competing branch, or without an exact match, stop
			// below the peer's work so HeaderSync can discover its actual headers.
			let extends_body =
				self.chain.fork_point()?.hash(self.chain.get_context_id())? == body.last_block_h;
			while target.total_difficulty() > work
				|| (target.total_difficulty() == work && (target.height != height || !extends_body))
			{
				let previous = self.chain.get_previous_header(&target)?;
				if previous.height.checked_add(1) != Some(target.height)
					|| previous.total_difficulty() >= target.total_difficulty()
					|| previous.hash(self.chain.get_context_id())? != target.prev_hash
				{
					return Err(Error::InvalidPersistedChainState(
						"Invalid header ancestry while selecting truncation target".into(),
					));
				}
				target = previous;
			}
			if target.total_difficulty() <= body.total_difficulty {
				target = self.chain.get_block_header(&body.last_block_h)?;
			}
		}
		let secp = Secp256k1::with_caps(ContextFlag::Commit)?;
		if self.chain.reset_chain_head(
			&secp,
			&target,
			ChainHeadReset::Headers {
				expected_head: headers.last_block_h,
			},
		)? {
			info!(
				"Truncated unsupported header head from {} at {} to height {} with work {}; best peer tip {:?}",
				headers.last_block_h, headers.height, target.height, target.total_difficulty(), best_tip
			);
		}
		Ok(())
	}

	pub fn receive_headers_hash_response(
		&self,
		peer: &Arc<mwc_p2p::Peer>,
		archive_height: u64,
		headers_hash_root: Hash,
	) -> Result<(), Error> {
		match self.headers_hashes.write().receive_headers_hash_response(
			peer,
			archive_height,
			headers_hash_root,
		) {
			HeadersPibdHashResponseStatus::Accepted | HeadersPibdHashResponseStatus::Ignored => {
				Ok(())
			}
			HeadersPibdHashResponseStatus::Rejected(msg) => Err(Error::Other(msg)),
		}
	}

	pub fn receive_header_hashes_segment(
		&self,
		peer: &Arc<mwc_p2p::Peer>,
		header_hashes_root: Hash,
		segment: Segment<Hash>,
	) -> Result<(), Error> {
		self.headers_hashes
			.write()
			.receive_header_hashes_segment(peer, header_hashes_root, segment)
	}

	pub fn receive_headers(
		&self,
		peer: &Arc<mwc_p2p::Peer>,
		bhs: &[BlockHeader],
		remaining: u64,
		peers: Arc<Peers>,
	) -> Result<bool, Error> {
		if self.sync_state.get_status().is_txhashset_validation() {
			return Ok(false);
		}
		// A Headers page is a response. Single Header announcements are handled
		// by the network adapter, independently of either download.
		let result = if self.sync_state.is_state_ready() {
			self.peer_sync.receive_headers(peer, bhs, remaining)
		} else {
			let desegmenter = self.headers_hashes.read().get_headers_hash_desegmenter();
			self.pibd_headers.receive_headers(
				&peer.get_info().addr,
				bhs,
				remaining,
				desegmenter,
				&peers,
			)
		};
		result.map_err(|e| {
			info!(
				"receive_headers from {} failed: {}",
				peer.get_info().addr,
				e
			);
			e
		})
	}

	pub fn recieve_pibd_status(
		&self,
		peer: &PeerAddr,
		header_hash: Hash,
		header_height: u64,
		output_bitmap_root: Hash,
	) {
		self.state
			.recieve_pibd_status(peer, header_hash, header_height, output_bitmap_root);
	}

	pub fn recieve_another_archive_header(&self, peer: &mwc_p2p::Peer, header_height: u64) {
		if self.sync_state.is_state_ready() || !peer.is_connected() {
			return;
		}
		self.headers_hashes
			.read()
			.recieve_another_archive_header(peer, header_height);
	}

	pub fn receive_bitmap_segment(
		&self,
		peer: &Arc<mwc_p2p::Peer>,
		archive_header_hash: &Hash,
		segment: Segment<BitmapChunk>,
	) -> Result<(), Error> {
		self.state
			.receive_bitmap_segment(peer, archive_header_hash, segment)
	}

	pub fn receive_output_segment(
		&self,
		peer: &Arc<mwc_p2p::Peer>,
		bitmap_root_hash: &Hash,
		segment: Segment<OutputIdentifier>,
	) -> Result<(), Error> {
		self.state
			.receive_output_segment(peer, bitmap_root_hash, segment)
	}

	pub fn receive_rangeproof_segment(
		&self,
		peer: &Arc<mwc_p2p::Peer>,
		bitmap_root_hash: &Hash,
		segment: Segment<RangeProof>,
	) -> Result<(), Error> {
		self.state
			.receive_rangeproof_segment(peer, bitmap_root_hash, segment)
	}

	pub fn receive_kernel_segment(
		&self,
		peer: &Arc<mwc_p2p::Peer>,
		bitmap_root_hash: &Hash,
		segment: Segment<TxKernel>,
	) -> Result<(), Error> {
		self.state
			.receive_kernel_segment(peer, bitmap_root_hash, segment)
	}

	/// False leaves the block to the adapter's normal propagation path.
	pub fn receive_block(&self, block: &Block, peer: &mwc_p2p::Peer) -> Result<bool, Error> {
		self.peer_sync.receive_block(block, peer)
	}
}

#[cfg(test)]
mod pibd_successor_flow {
	use super::*;
	use mwc_chain::types::NoopAdapter;
	use mwc_chain::SyncStatus;
	use mwc_core::core::hash::Hashed;
	use mwc_core::core::TransactionBody;
	use mwc_core::libtx::reward;
	use mwc_core::libtx::ProofBuilder;
	use mwc_core::pow::Difficulty;
	use mwc_core::{consensus, global, pow};
	use mwc_crates::chrono;
	use mwc_crates::secp::{ContextFlag, Secp256k1};
	use mwc_crates::tempfile::TempDir;
	use mwc_keychain::{ExtKeychain, Keychain};
	use mwc_p2p::msg::Type;
	use mwc_p2p::{store::PeerDataStore, DummyAdapter, P2PConfig, Peers};
	use std::collections::HashSet;
	use std::net::{IpAddr, Ipv4Addr, SocketAddr};

	const ARCHIVE_HEIGHT: u64 = global::TESTING_TXHASHSET_ARCHIVE_INTERVAL;

	struct SyncManagerFixture {
		manager: SyncManager,
		chain: Arc<Chain>,
		block: Block,
		secp: Secp256k1,
		peers: Arc<Peers>,
		_chain_dir: TempDir,
		_peer_dir: TempDir,
	}

	fn peer(id: u8) -> PeerAddr {
		PeerAddr::Ip(SocketAddr::new(
			IpAddr::V4(Ipv4Addr::new(10, 1, 0, id)),
			3414,
		))
	}

	impl SyncManagerFixture {
		fn new(context_id: u32) -> Self {
			Self::build(context_id, ARCHIVE_HEIGHT, false, false)
		}

		fn build(
			context_id: u32,
			body_height: u64,
			with_genesis_output: bool,
			archive_mode: bool,
		) -> Self {
			global::set_local_chain_type(global::ChainTypes::AutomatedTesting);
			global::set_local_nrd_enabled(false);
			global::init_global_chain_type(context_id, global::ChainTypes::AutomatedTesting)
				.unwrap();
			global::init_global_nrd_enabled(context_id, false).unwrap();
			let mut secp = Secp256k1::with_caps(ContextFlag::Commit).unwrap();
			let mut genesis = global::get_genesis_block(&secp, context_id).unwrap();
			if with_genesis_output {
				// Snapshot application reserves the first leaf for genesis, as on
				// deployed networks. Keep test-sized PoW for this funded genesis.
				let test_pow = genesis.header.pow;
				genesis = mwc_core::genesis::genesis_floo(&secp, context_id);
				genesis.header.pow = test_pow;
				let difficulty = genesis.header.pow.total_difficulty;
				pow::pow_size(
					context_id,
					&mut genesis.header,
					difficulty,
					global::proofsize(context_id),
					global::min_edge_bits(context_id),
				)
				.unwrap();
			}
			let chain_dir = TempDir::new().unwrap();
			let chain = Arc::new(
				Chain::init(
					&secp,
					context_id,
					chain_dir.path().to_str().unwrap().to_string(),
					Arc::new(NoopAdapter {}),
					genesis,
					pow::verify_size,
					archive_mode,
					HashSet::new(),
					None,
					None,
					false,
				)
				.unwrap(),
			);
			let keychain = ExtKeychain::from_seed(&secp, &[42; 32], false).unwrap();
			let builder = ProofBuilder::new(&secp, &keychain).unwrap();
			// Mine the requested body chain and retain its next header for body sync.
			let block = loop {
				let parent = chain.head_header().unwrap();
				let height = parent.height + 1;
				let key = ExtKeychain::derive_key_id(1, height as u32, 0, 0, 0).unwrap();
				let binding = chain
					.coinbase_binding_for_template(&secp, &parent, &TransactionBody::empty())
					.unwrap();
				let (output, kernel, opening) = reward::output_s2c(
					context_id,
					&keychain,
					&builder,
					&key,
					0,
					height,
					&mut secp,
					binding.digest().unwrap(),
				)
				.unwrap();
				let reward = (output, kernel);
				let next = consensus::next_difficulty(
					context_id,
					height,
					chain.difficulty_iter().unwrap(),
					&mut consensus::DifficultyCache::new(),
				)
				.unwrap();
				let mut block =
					Block::new(context_id, &parent, &[], next.difficulty, reward, &secp).unwrap();
				block.coinbase_opening =
					consensus::is_coinbase_binding_enabled(context_id, height).then_some(opening);
				block.header.timestamp = parent.timestamp + chrono::Duration::seconds(60);
				block.header.pow.secondary_scaling = next.secondary_scaling;
				chain.set_txhashset_roots(&secp, &mut block).unwrap();
				pow::pow_size(
					context_id,
					&mut block.header,
					next.difficulty,
					global::proofsize(context_id),
					global::min_edge_bits(context_id),
				)
				.unwrap();
				if height == body_height + 1 {
					// Keep a fresh archive node at genesis until it receives header 1.
					if body_height > 0 {
						chain
							.process_block_header(&block.header, mwc_chain::Options::NONE)
							.unwrap();
					}
					break block;
				}
				chain
					.process_block(&mut secp, block, mwc_chain::Options::NONE, HashSet::new())
					.unwrap();
			};

			let manager = SyncManager::new(
				chain.clone(),
				Arc::new(NodeSyncStatus::new(archive_mode)),
				Arc::new(StopState::new()),
			);
			let peer_dir = TempDir::new().unwrap();
			let peers = Arc::new(Peers::new(
				PeerDataStore::new(context_id, peer_dir.path().to_str().unwrap()).unwrap(),
				Arc::new(DummyAdapter {}),
				&P2PConfig::default(),
				manager.sync_state.clone(),
			));
			Self {
				manager,
				chain,
				block,
				secp,
				peers,
				_chain_dir: chain_dir,
				_peer_dir: peer_dir,
			}
		}

		fn deliver(&mut self, id: u8, valid: bool) {
			let source = peer(id);
			let mut block = self.block.clone();
			if !valid {
				// Retain the exact requested header, but supply an invalid body.
				block.body.outputs[0].proof.proof[0] ^= 1;
			}
			let result = self.chain.process_block(
				&mut self.secp,
				block,
				mwc_chain::Options::NONE,
				HashSet::from([source.to_string()]),
			);
			if valid {
				assert!(result.as_ref().unwrap().is_some());
			} else {
				assert!(result.as_ref().unwrap_err().is_bad_data());
			}
		}

		fn poll(&self, archive_height: u64) -> SyncResponse {
			self.manager
				.state
				.request(
					&self.peers,
					self.manager.sync_state.clone(),
					self.manager.stop_state.clone(),
					archive_height
						+ u64::from(global::state_sync_threshold(
							self.chain.get_context_id(),
							PibdArchive::Current,
						)),
				)
				.unwrap()
		}
	}

	fn connect_sync_supplier(
		fixture: &SyncManagerFixture,
		id: u8,
		better: bool,
	) -> mwc_crates::crossbeam::channel::Receiver<mwc_p2p::msg::Msg> {
		connect_supplier(
			fixture,
			id,
			better,
			Capabilities::HEADER_HIST | Capabilities::BLOCK_EXTRA,
		)
	}

	fn connect_supplier(
		fixture: &SyncManagerFixture,
		id: u8,
		better: bool,
		capabilities: Capabilities,
	) -> mwc_crates::crossbeam::channel::Receiver<mwc_p2p::msg::Msg> {
		let tip = fixture.chain.header_head().unwrap();
		let difficulty = if better {
			(tip.total_difficulty + Difficulty::from_num(100)).unwrap()
		} else {
			tip.total_difficulty
		};
		let info = mwc_p2p::PeerInfo {
			capabilities,
			user_agent: "snapshot-gate-test".into(),
			version: mwc_core::ser::ProtocolVersion::local(),
			addr: peer(id),
			direction: mwc_p2p::types::Direction::Outbound,
			live_info: Arc::new(RecursiveRwLock::new(mwc_p2p::types::PeerLiveInfo::new(
				difficulty,
			))),
			tx_base_fee: 0,
		};
		info.update(tip.height + u64::from(better), difficulty);
		let (supplier, receiver) = mwc_p2p::Peer::connected_for_test(
			info,
			fixture.chain.get_context_id(),
			Arc::new(DummyAdapter {}),
		);
		fixture.peers.add_connected(Arc::new(supplier)).unwrap();
		receiver
	}

	#[test]
	fn reconnect_starts_fresh_and_sync_and_protocol_share_one_score() {
		let f = SyncManagerFixture::new(961_117);
		let addr = peer(1);
		let _old = connect_sync_supplier(&f, 1, true);
		f.peers
			.get_connected_peer(&addr)
			.unwrap()
			.report_event(mwc_p2p::EventType::Error("old connection".into()));
		f.peers.remove_connected(&addr).unwrap().stop();
		let _new = connect_sync_supplier(&f, 1, true);
		f.manager.peer_connected(&addr);
		f.peers
			.get_connected_peer(&addr)
			.unwrap()
			.report_event(mwc_p2p::EventType::Error("sync".into()));
		f.peers.apply_tracker_cleanup();
		assert!(!f.peers.is_banned(&addr).unwrap());
		let peer = f.peers.get_connected_peer(&addr).unwrap();
		peer.tracker()
			.write()
			.add_event(mwc_p2p::EventType::Error("protocol".into()).into(), &addr);
		f.peers.apply_tracker_cleanup();
		assert!(f.peers.is_banned(&addr).unwrap());
	}

	#[test]
	fn regular_headers_and_bodies_wait_for_verified_snapshot() {
		let fixture = SyncManagerFixture::new(961_109);
		let body_rx = connect_sync_supplier(&fixture, 1, false);
		let header_rx = connect_sync_supplier(&fixture, 2, true);
		// PIBD announcements do not create ordinary header tasks.
		assert!(header_rx.is_empty());
		fixture.manager.sync_request(&fixture.peers).unwrap();
		assert!(body_rx.is_empty());
		assert!(header_rx.is_empty());

		// The original supplier can leave before the verified snapshot is ready.
		fixture.peers.remove_connected(&peer(2));
		let replacement_rx = connect_sync_supplier(&fixture, 3, true);
		// The fixture already has the validated chain through the archive height.
		let best_height = ARCHIVE_HEIGHT
			+ u64::from(global::state_sync_threshold(
				fixture.chain.get_context_id(),
				PibdArchive::Current,
			));
		fixture
			.manager
			.request_chain(&fixture.peers, best_height)
			.unwrap();
		assert!(header_rx.is_empty());
		assert!(replacement_rx
			.try_iter()
			.map(|msg| msg.message_type_for_test())
			.eq([Type::GetHeaders]));
		assert!(body_rx
			.try_iter()
			.map(|msg| msg.message_type_for_test())
			.eq([Type::GetHeaders]));
		// A header request does not claim an advertised body from the same peer.
		let supplier = fixture.peers.get_connected_peer(&peer(1)).unwrap();
		assert!(!fixture
			.manager
			.receive_block(&fixture.block, &supplier)
			.unwrap());
		fixture
			.manager
			.peer_sync
			.receive_headers(&supplier, std::slice::from_ref(&fixture.block.header), 0)
			.unwrap();
		fixture
			.manager
			.request_chain(&fixture.peers, best_height)
			.unwrap();
		assert!(body_rx
			.try_iter()
			.map(|msg| msg.message_type_for_test())
			.eq([Type::GetBlock]));
		assert!(fixture
			.manager
			.receive_block(&fixture.block, &supplier)
			.unwrap());
		fixture
			.manager
			.request_chain(&fixture.peers, best_height)
			.unwrap();
		assert_eq!(
			fixture.chain.head().unwrap().height,
			fixture.block.header.height
		);
	}

	#[test]
	fn archive_sync_starts_from_genesis_with_one_history_peer() {
		let f = SyncManagerFixture::build(961_134, 0, false, true);
		// Even before activation, a peer without block extras cannot take a
		// download slot. Ask for a capable supplier before requesting headers.
		let legacy = connect_supplier(
			&f,
			2,
			true,
			Capabilities::HEADER_HIST | Capabilities::BLOCK_HIST,
		);
		let response = f.manager.sync_request(&f.peers).unwrap();
		assert_eq!(response.response, SyncRequestResponses::WaitingForPeers);
		assert_eq!(
			response.peers_capabilities,
			Capabilities::HEADER_HIST | Capabilities::BLOCK_EXTRA
		);
		assert!(legacy.is_empty());
		let rx = connect_supplier(
			&f,
			1,
			false,
			Capabilities::HEADER_HIST | Capabilities::BLOCK_HIST | Capabilities::BLOCK_EXTRA,
		);
		let supplier = f.peers.get_connected_peer(&peer(1)).unwrap();
		supplier
			.get_info()
			.update(f.block.header.height, f.block.header.total_difficulty());
		assert_eq!(f.chain.header_head().unwrap().height, 0);
		// One supplier without HEADERS_HASH or PIBD_HIST is enough. Exercise
		// the coordinator on every pass so a reset would lose the pending reply.
		assert_eq!(f.chain.head().unwrap().height, 0);
		f.manager.sync_request(&f.peers).unwrap();
		assert!(rx
			.try_iter()
			.map(|m| m.message_type_for_test())
			.eq([Type::GetHeaders]));
		assert!(f
			.manager
			.receive_headers(
				&supplier,
				std::slice::from_ref(&f.block.header),
				0,
				f.peers.clone()
			)
			.unwrap());
		f.manager.sync_request(&f.peers).unwrap();
		assert!(rx
			.try_iter()
			.map(|m| m.message_type_for_test())
			.eq([Type::GetBlock]));
		assert!(f.manager.receive_block(&f.block, &supplier).unwrap());
		f.manager.sync_request(&f.peers).unwrap();
		assert_eq!(f.chain.head().unwrap().height, 1);
	}

	#[test]
	fn archive_sync_uses_one_outbound_median_for_headers_and_blocks() {
		let f = SyncManagerFixture::build(961_133, ARCHIVE_HEIGHT, false, true);
		let poll = || f.manager.sync_request(&f.peers).unwrap();
		let regular_rx = connect_sync_supplier(&f, 1, false);
		let archive_rx = connect_supplier(
			&f,
			2,
			false,
			Capabilities::HEADER_HIST | Capabilities::BLOCK_HIST | Capabilities::BLOCK_EXTRA,
		);
		let regular = f.peers.get_connected_peer(&peer(1)).unwrap();
		let archive = f.peers.get_connected_peer(&peer(2)).unwrap();
		let tip = f.chain.header_head().unwrap();
		let boundary =
			tip.height + u64::from(global::cut_through_horizon(f.chain.get_context_id()));
		archive.get_info().update(
			boundary,
			(tip.total_difficulty + Difficulty::from_num(100)).unwrap(),
		);

		// The next block is exactly at the horizon, so both peers may start.
		assert_eq!(
			poll().peers_capabilities,
			Capabilities::HEADER_HIST | Capabilities::BLOCK_EXTRA
		);
		for rx in [&regular_rx, &archive_rx] {
			assert!(rx
				.try_iter()
				.map(|msg| msg.message_type_for_test())
				.eq([Type::GetHeaders]));
		}
		for supplier in [&regular, &archive] {
			assert!(f
				.manager
				.receive_headers(
					supplier,
					std::slice::from_ref(&f.block.header),
					0,
					f.peers.clone()
				)
				.unwrap());
		}

		// One more block moves both suppliers below the shared cutoff. A low
		// inbound tip would change the median if it were counted as a vote.
		archive.get_info().update(
			boundary + 1,
			(tip.total_difficulty + Difficulty::from_num(200)).unwrap(),
		);
		let mut info = regular.get_info().clone();
		info.addr = peer(3);
		info.direction = mwc_p2p::types::Direction::Inbound;
		let (inbound, inbound_rx) = mwc_p2p::Peer::connected_for_test(
			info,
			f.chain.get_context_id(),
			Arc::new(DummyAdapter {}),
		);
		f.peers.add_connected(Arc::new(inbound)).unwrap();
		assert_eq!(
			poll().peers_capabilities,
			Capabilities::HEADER_HIST | Capabilities::BLOCK_HIST | Capabilities::BLOCK_EXTRA
		);
		assert!(
			matches!(f.manager.sync_state.get_status(), SyncStatus::BodySync { highest_height, .. } if highest_height == boundary + 1)
		);
		assert!(archive_rx
			.try_iter()
			.map(|msg| msg.message_type_for_test())
			.eq([Type::GetBlock]));
		// The shared cutoff retired the regular peer's task. Only the
		// archive peer owns a request at this point.
		assert!(!f.manager.receive_block(&f.block, &regular).unwrap());
		assert!(regular_rx.is_empty() && inbound_rx.is_empty());

		// The remaining outbound tip is near. Both peers start fresh header
		// requests, including the previously ineligible regular peer.
		f.peers.remove_connected(&peer(2));
		assert_eq!(poll().response, SyncRequestResponses::SyncDone);
		for rx in [&regular_rx, &inbound_rx] {
			assert!(rx
				.try_iter()
				.map(|msg| msg.message_type_for_test())
				.eq([Type::GetHeaders]));
		}
		assert!(f
			.manager
			.receive_headers(
				&regular,
				std::slice::from_ref(&f.block.header),
				0,
				f.peers.clone()
			)
			.unwrap());
		poll();
		assert!(regular_rx
			.try_iter()
			.map(|msg| msg.message_type_for_test())
			.eq([Type::GetBlock]));

		// The inbound peer can serve the exact horizon without BLOCK_HIST.
		// Its height cannot set the shared target, even as the only peer.
		f.peers.remove_connected(&peer(1));
		let inbound = f.peers.get_connected_peer(&peer(3)).unwrap();
		inbound.get_info().update(
			boundary,
			(tip.total_difficulty + Difficulty::from_num(100)).unwrap(),
		);
		assert_eq!(poll().response, SyncRequestResponses::SyncDone);
		assert_eq!(f.manager.sync_state.get_status(), SyncStatus::NoSync);

		// After losing all peers, an inbound supplier can resume downloads
		// but cannot establish that the archive node has caught up.
		f.peers.remove_connected(&peer(3));
		assert_eq!(poll().response, SyncRequestResponses::WaitingForPeers);
		f.peers.add_connected(inbound.clone()).unwrap();
		assert_eq!(poll().response, SyncRequestResponses::WaitingForPeers);
		assert_eq!(f.manager.sync_state.get_status(), SyncStatus::AwaitingPeers);
		assert!(inbound_rx
			.try_iter()
			.map(|msg| msg.message_type_for_test())
			.eq([Type::GetHeaders]));

		// One block farther ahead, only this peer needs BLOCK_HIST.
		inbound.get_info().update(
			boundary + 1,
			(tip.total_difficulty + Difficulty::from_num(200)).unwrap(),
		);
		let response = poll();
		assert_eq!(response.response, SyncRequestResponses::WaitingForPeers);
		assert_eq!(
			response.peers_capabilities,
			Capabilities::HEADER_HIST | Capabilities::BLOCK_EXTRA
		);
		assert_eq!(f.manager.sync_state.get_status(), SyncStatus::AwaitingPeers);

		// Once the outbound archive peer returns, report its target again.
		f.peers.add_connected(archive).unwrap();
		assert_eq!(poll().response, SyncRequestResponses::Syncing);
		assert!(matches!(
			f.manager.sync_state.get_status(),
			SyncStatus::BodySync { highest_height, .. } if highest_height == boundary + 1
		));
	}

	#[test]
	fn unsupported_work_claim_cannot_displace_a_peer_at_our_tip() {
		let mut f = SyncManagerFixture::new(961_131);
		f.deliver(1, true);
		let tip = f.chain.head().unwrap();
		let poll = || {
			f.manager
				.peer_sync
				.request(&f.peers, &f.manager.sync_state)
				.unwrap()
				.response
		};
		let honest = connect_sync_supplier(&f, 1, false);
		assert_eq!(poll(), SyncRequestResponses::SyncDone);

		// A pruned peer claims more work but cannot supply our next block.
		// Its advertisement alone must not cause a five-second peer wait.
		let pruned = connect_sync_supplier(&f, 2, true);
		let horizon = u64::from(global::cut_through_horizon(f.chain.get_context_id()));
		f.peers
			.get_connected_peer(&peer(2))
			.unwrap()
			.get_info()
			.update(
				tip.height + horizon + 2,
				(tip.total_difficulty + Difficulty::from_num(200)).unwrap(),
			);
		assert_eq!(poll(), SyncRequestResponses::SyncDone);
		assert!(honest.is_empty() && pruned.is_empty());

		// A qualified peer gets a background request. While it stays silent,
		// the node continues following the tip with the honest peer.
		let silent = connect_sync_supplier(&f, 3, true);
		assert_eq!(poll(), SyncRequestResponses::SyncDone);
		assert!(silent
			.try_iter()
			.map(|msg| msg.message_type_for_test())
			.eq([Type::GetHeaders]));
		assert_eq!(poll(), SyncRequestResponses::SyncDone);
		assert!(silent.is_empty());

		// An invalid batch removes its supplier. Losing it or failing to queue
		// a request to another peer must not change the running status.
		let supplier = f.peers.get_connected_peer(&peer(3)).unwrap();
		let known = f.chain.get_header_by_height(tip.height - 1).unwrap();
		assert!(f
			.manager
			.peer_sync
			.receive_headers(&supplier, &[known.clone(), known], 0)
			.unwrap());
		assert_eq!(poll(), SyncRequestResponses::SyncDone);
		assert!(f.peers.is_banned(&peer(3)).unwrap());
		drop(connect_sync_supplier(&f, 4, true));
		assert_eq!(poll(), SyncRequestResponses::SyncDone);
		assert_eq!(f.manager.sync_state.get_status(), SyncStatus::NoSync);

		// Only the ineligible pruned peer remains.
		f.peers.remove_connected(&peer(1));
		assert_eq!(poll(), SyncRequestResponses::WaitingForPeers);
		assert_eq!(f.manager.sync_state.get_status(), SyncStatus::AwaitingPeers);

		// A peer at our tip cannot complete a fresh sync while the outbound
		// median is far ahead and no peer can supply the missing blocks.
		let _at_tip = connect_sync_supplier(&f, 1, false);
		assert_eq!(poll(), SyncRequestResponses::WaitingForPeers);
	}

	#[test]
	fn header_only_branch_does_not_displace_a_peer_at_our_body_tip() {
		let f = SyncManagerFixture::new(961_132);
		let body = f.chain.head_header().unwrap();
		let headers = f.chain.header_head().unwrap();
		assert!(f
			.chain
			.reset_chain_head(
				&f.secp,
				&body,
				ChainHeadReset::Headers {
					expected_head: headers.last_block_h
				},
			)
			.unwrap());
		let _at_tip = connect_sync_supplier(&f, 1, false);
		let poll = || {
			f.manager
				.peer_sync
				.request(&f.peers, &f.manager.sync_state)
				.unwrap()
				.response
		};
		assert_eq!(poll(), SyncRequestResponses::SyncDone);

		// A header without an available body does not invalidate the first peer.
		f.chain
			.process_block_header(&f.block.header, mwc_chain::Options::NONE)
			.unwrap();
		assert_eq!(poll(), SyncRequestResponses::SyncDone);
		// A supplier for the extra block can still start a download.
		let _supplier = connect_sync_supplier(&f, 2, false);
		assert_eq!(poll(), SyncRequestResponses::SyncDone);

		// A known prefix causes a deliberate delay. No request is in flight,
		// but the second peer remains eligible until it disconnects.
		let supplier = f.peers.get_connected_peer(&peer(2)).unwrap();
		let known = f.chain.get_header_by_height(body.height - 1).unwrap();
		assert!(f
			.manager
			.peer_sync
			.receive_headers(&supplier, &[known], 0)
			.unwrap());
		assert_eq!(poll(), SyncRequestResponses::SyncDone);
		f.peers.remove_connected(&peer(2));
		assert_eq!(poll(), SyncRequestResponses::SyncDone);
		f.peers.remove_connected(&peer(1));
		assert_eq!(poll(), SyncRequestResponses::WaitingForPeers);
	}

	#[test]
	fn peer_sync_uses_median_height_and_stays_running_across_task_reset() {
		let fixture = SyncManagerFixture::new(961_130);
		let header_rx = connect_sync_supplier(&fixture, 1, true);
		let tip = fixture.chain.header_head().unwrap();
		let body_height = fixture.chain.head().unwrap().height;
		// One unapplied body plus nine missing headers is exactly ten blocks.
		// Neither gap alone reaches the threshold, but together they must keep us syncing.
		assert_eq!(tip.height, body_height + 1);
		let supplier = fixture.peers.get_connected_peer(&peer(1)).unwrap();
		supplier.get_info().update(
			body_height + 10,
			(tip.total_difficulty + Difficulty::from_num(200)).unwrap(),
		);
		let best_height = ARCHIVE_HEIGHT
			+ u64::from(global::state_sync_threshold(
				fixture.chain.get_context_id(),
				PibdArchive::Current,
			));
		fixture
			.manager
			.sync_state
			.update_status(SyncStatus::AwaitingPeers)
			.unwrap();
		let poll = || {
			fixture
				.manager
				.request_chain(&fixture.peers, best_height)
				.unwrap()
		};
		assert_eq!(poll().response, SyncRequestResponses::Syncing);
		assert!(header_rx
			.try_iter()
			.map(|msg| msg.message_type_for_test())
			.eq([Type::GetHeaders]));
		// The header head is one block ahead. Even while requesting headers,
		// progress starts at the last applied block and targets the peer median.
		let downloading = SyncStatus::BodySync {
			archive_height: body_height,
			current_height: body_height,
			highest_height: body_height + 10,
		};
		assert_eq!(fixture.manager.sync_state.get_status(), downloading);

		// The highest advertisement must not change the median target while
		// the first body is being requested.
		let body_rx = connect_sync_supplier(&fixture, 2, false);
		let _outlier_rx = connect_sync_supplier(&fixture, 5, true);
		fixture
			.peers
			.get_connected_peer(&peer(5))
			.unwrap()
			.get_info()
			.update(
				tip.height + 50,
				(tip.total_difficulty + Difficulty::from_num(500)).unwrap(),
			);
		assert_eq!(poll().response, SyncRequestResponses::Syncing);
		assert_eq!(fixture.manager.sync_state.get_status(), downloading);
		assert!(body_rx
			.try_iter()
			.map(|msg| msg.message_type_for_test())
			.eq([Type::GetHeaders]));
		let body_peer = fixture.peers.get_connected_peer(&peer(2)).unwrap();
		assert!(fixture
			.manager
			.peer_sync
			.receive_headers(&body_peer, std::slice::from_ref(&fixture.block.header), 0)
			.unwrap());
		assert_eq!(poll().response, SyncRequestResponses::Syncing);
		// The header was already stored, but its missing body is useful work.
		assert!(body_rx
			.try_iter()
			.map(|msg| msg.message_type_for_test())
			.eq([Type::GetBlock]));
		assert!(header_rx.is_empty());
		assert_eq!(fixture.manager.sync_state.get_status(), downloading);
		fixture.peers.remove_connected(&peer(5));
		fixture.peers.remove_connected(&peer(1));

		// A total gap of nine blocks allows the node to start following the tip.
		let near_rx = connect_sync_supplier(&fixture, 3, true);
		fixture
			.peers
			.get_connected_peer(&peer(3))
			.unwrap()
			.get_info()
			.update(
				body_height + 9,
				(tip.total_difficulty + Difficulty::from_num(200)).unwrap(),
			);
		assert_eq!(poll().response, SyncRequestResponses::SyncDone);
		assert!(near_rx
			.try_iter()
			.map(|msg| msg.message_type_for_test())
			.eq([Type::GetHeaders]));
		assert_eq!(fixture.manager.sync_state.get_status(), SyncStatus::NoSync);
		// Crossing the threshold again while following the tip must not
		// put a running node back into initial sync.
		fixture
			.peers
			.get_connected_peer(&peer(3))
			.unwrap()
			.get_info()
			.update(
				tip.height + 20,
				(tip.total_difficulty + Difficulty::from_num(300)).unwrap(),
			);
		assert_eq!(poll().response, SyncRequestResponses::SyncDone);
		assert_eq!(fixture.manager.sync_state.get_status(), SyncStatus::NoSync);

		// Resetting tasks must preserve NoSync even when a peer advertises a higher tip.
		fixture.manager.reset_peer_sync();
		assert_eq!(fixture.manager.sync_state.get_status(), SyncStatus::NoSync);
		assert_eq!(poll().response, SyncRequestResponses::SyncDone);
		assert_eq!(fixture.manager.sync_state.get_status(), SyncStatus::NoSync);

		fixture.peers.remove_connected(&peer(3));
		let _near_rx = connect_sync_supplier(&fixture, 6, true);
		assert_eq!(poll().response, SyncRequestResponses::SyncDone);
		fixture.peers.remove_connected(&peer(2));
		fixture.peers.remove_connected(&peer(6));
		assert_eq!(poll().response, SyncRequestResponses::WaitingForPeers);
		assert_eq!(
			fixture.manager.sync_state.get_status(),
			SyncStatus::AwaitingPeers
		);
		// A failed header send cannot masquerade as an active download.
		drop(connect_sync_supplier(&fixture, 4, true));
		assert_eq!(poll().response, SyncRequestResponses::WaitingForPeers);
	}

	#[test]
	fn failed_header_send_does_not_stop_other_headers_or_body_sync() {
		let fixture = SyncManagerFixture::new(961_114);
		let body_rx = connect_sync_supplier(&fixture, 1, false);
		let failed_rx = connect_sync_supplier(&fixture, 2, true);
		let header_rx = connect_sync_supplier(&fixture, 3, true);
		let failed = fixture.peers.get_connected_peer(&peer(2)).unwrap();
		drop(failed_rx);
		let best_height = ARCHIVE_HEIGHT
			+ u64::from(global::state_sync_threshold(
				fixture.chain.get_context_id(),
				PibdArchive::Current,
			));
		let poll = || {
			fixture
				.manager
				.request_chain(&fixture.peers, best_height)
				.unwrap()
		};
		poll();
		assert!(header_rx
			.try_iter()
			.map(|msg| msg.message_type_for_test())
			.eq([Type::GetHeaders]));
		assert!(body_rx
			.try_iter()
			.map(|msg| msg.message_type_for_test())
			.eq([Type::GetHeaders]));

		// Only a queued request can own this response. Its supplier should
		// proceed to the body even when another peer's header send failed.
		let headers = std::slice::from_ref(&fixture.block.header);
		assert!(!fixture
			.manager
			.peer_sync
			.receive_headers(&failed, headers, 0)
			.unwrap());
		let supplier = fixture.peers.get_connected_peer(&peer(1)).unwrap();
		assert!(fixture
			.manager
			.peer_sync
			.receive_headers(&supplier, headers, 0)
			.unwrap());
		poll();
		assert!(body_rx
			.try_iter()
			.map(|msg| msg.message_type_for_test())
			.eq([Type::GetBlock]));
		assert!(header_rx.is_empty());
	}

	#[test]
	fn header_wait_keeps_checkpoint_and_resumes_with_a_replacement() {
		use mwc_core::core::pmmr::{ReadablePMMR, VecBackend, PMMR};

		let context_id = 961_138;
		let f = SyncManagerFixture::build(context_id, 0, false, false);
		let caps = Capabilities::HEADERS_HASH | Capabilities::HEADER_HIST;
		let tip = ARCHIVE_HEIGHT + u64::from(global::TESTING_STATE_SYNC_THRESHOLD);
		let connect = |id| {
			let rx = connect_supplier(&f, id, false, caps);
			let p = f.peers.get_connected_peer(&peer(id)).unwrap();
			p.get_info()
				.update(tip, f.chain.head().unwrap().total_difficulty);
			(p, rx)
		};
		let poll = || f.manager.sync_request(&f.peers).unwrap();
		let (first, first_rx) = connect(1);
		let (second, second_rx) = connect(2);

		// The first test archive has one checkpoint, the genesis hash.
		let mut backend = VecBackend::new(context_id);
		let mut mmr = PMMR::new(&mut backend);
		mmr.push(&f.chain.genesis().hash(context_id).unwrap())
			.unwrap();
		let root = mmr.root().unwrap();
		poll();
		for p in [&first, &second] {
			f.manager
				.receive_headers_hash_response(p, ARCHIVE_HEIGHT, root)
				.unwrap();
		}
		poll();
		let hashes = f
			.manager
			.headers_hashes
			.read()
			.get_headers_hash_desegmenter()
			.unwrap();
		let id = hashes.read().next_segments(0, 1).unwrap()[0];
		let segment = Segment::from_pmmr(
			id,
			&mmr.readonly_pmmr(),
			None,
			Hash::LEN,
			mwc_chain::pibd_params::PIBD_MESSAGE_SIZE_LIMIT,
		)
		.unwrap();
		let supplier = if first_rx
			.try_iter()
			.any(|m| m.message_type_for_test() == Type::GetHeadersHashesSegment)
		{
			&first
		} else {
			assert!(second_rx
				.try_iter()
				.any(|m| m.message_type_for_test() == Type::GetHeadersHashesSegment));
			&second
		};
		f.manager
			.receive_header_hashes_segment(supplier, root, segment)
			.unwrap();
		assert!(hashes.read().is_complete());
		assert_eq!(poll().response, SyncRequestResponses::Syncing);

		// Replacement peers can vote on height before they answer the root request.
		for id in [1, 2] {
			f.peers.remove_connected(&peer(id)).unwrap().stop();
		}
		let (replacement, rx) = connect(3);
		let (other, _other_rx) = connect(4);
		let wait = poll();
		assert_eq!(wait.response, SyncRequestResponses::WaitingForPeers);
		for id in [1, 2] {
			assert!(!f.peers.is_banned(&peer(id)).unwrap());
		}
		assert_eq!(wait.peers_capabilities, caps);
		assert_eq!(
			rx.try_recv().unwrap().message_type_for_test(),
			Type::StartHeadersHashRequest
		);
		// A single dissenting answer must not discard the checkpoint.
		f.manager
			.receive_headers_hash_response(&other, ARCHIVE_HEIGHT, crate::mwc::sync::test_hash(99))
			.unwrap();
		assert_eq!(poll().response, SyncRequestResponses::WaitingForPeers);
		f.manager
			.receive_headers_hash_response(&replacement, ARCHIVE_HEIGHT, root)
			.unwrap();
		assert_eq!(poll().response, SyncRequestResponses::Syncing);
		assert_eq!(
			rx.try_recv().unwrap().message_type_for_test(),
			Type::GetHeaders
		);
	}

	#[test]
	fn archive_mismatches_use_the_active_target_without_a_pending_request() {
		let context_id = 961_137;
		let interval = global::TESTING_TXHASHSET_ARCHIVE_INTERVAL;
		let target = 2 * interval;
		let tip = target + u64::from(global::TESTING_STATE_SYNC_THRESHOLD);
		let f = SyncManagerFixture::build(context_id, tip, true, false);
		let caps = Capabilities::HEADERS_HASH | Capabilities::PIBD_HIST;
		let connect = |id| {
			let rx = connect_supplier(&f, id, false, caps);
			(f.peers.get_connected_peer(&peer(id)).unwrap(), rx)
		};
		let reply = |peer, height| f.manager.recieve_another_archive_header(peer, height);

		let (first, first_rx) = connect(1);
		reply(&first, target + interval + 1);
		assert!(first.is_connected());
		f.manager
			.headers_hashes
			.write()
			.request_impl(&f.peers, &f.manager.sync_state, tip + 3 * interval)
			.unwrap();
		assert!(first_rx.is_empty());
		reply(&first, target + 4 * interval + 1);
		assert!(first.is_defunct());

		// Local headers cover the new target. Leave the earlier checkpoint target behind.
		f.chain
			.reset_pibd_chain(mwc_chain::PibdResetMode::Body)
			.unwrap();
		let (_second, _second_rx) = connect(2);
		let (_third, _third_rx) = connect(3);
		f.manager.sync_request(&f.peers).unwrap();
		let (nearby, rx) = connect(4);
		assert!(rx.is_empty());
		reply(&nearby, target + interval);
		assert!(nearby.is_connected());
		reply(&nearby, target - interval - 1);
		assert!(nearby.is_defunct());

		f.manager
			.sync_state
			.update_status(SyncStatus::NoSync)
			.unwrap();
		let (synced, _rx) = connect(5);
		reply(&synced, target + interval + 1);
		assert!(synced.is_connected());
		f.peers.apply_tracker_cleanup();
		assert_eq!(f.peers.restore_defunct_peers_since(0).unwrap(), 2);
	}

	#[test]
	fn incomplete_snapshot_does_not_start_either_regular_downloader() {
		let fixture = SyncManagerFixture::new(961_112);
		let body_rx = connect_sync_supplier(&fixture, 1, false);
		let header_rx = connect_sync_supplier(&fixture, 2, true);
		fixture.manager.state.reset_desegmenter_data();
		fixture
			.chain
			.reset_pibd_chain(mwc_chain::PibdResetMode::Body)
			.unwrap();
		let best_height = ARCHIVE_HEIGHT
			+ u64::from(global::state_sync_threshold(
				fixture.chain.get_context_id(),
				PibdArchive::Current,
			));
		let result = fixture
			.manager
			.request_chain(&fixture.peers, best_height)
			.unwrap();
		assert_ne!(result.response, SyncRequestResponses::SyncDone);
		assert!(!fixture.manager.sync_state.is_state_ready());
		assert!(body_rx.is_empty());
		assert!(header_rx.is_empty());
	}

	// A manual reset can start snapshot validation again. Outstanding body
	// requests from the previous sync must be discarded before the next poll.
	#[test]
	fn snapshot_validation_cancels_outstanding_body_requests() {
		let fixture = SyncManagerFixture::new(961_115);
		let rx = connect_sync_supplier(&fixture, 1, false);
		let best_height = ARCHIVE_HEIGHT
			+ u64::from(global::state_sync_threshold(
				fixture.chain.get_context_id(),
				PibdArchive::Current,
			));
		fixture
			.manager
			.request_chain(&fixture.peers, best_height)
			.unwrap();
		let supplier = fixture.peers.get_connected_peer(&peer(1)).unwrap();
		assert!(rx
			.try_iter()
			.map(|msg| msg.message_type_for_test())
			.eq([Type::GetHeaders]));
		fixture
			.manager
			.peer_sync
			.receive_headers(&supplier, std::slice::from_ref(&fixture.block.header), 0)
			.unwrap();
		fixture
			.manager
			.request_chain(&fixture.peers, best_height)
			.unwrap();
		assert!(rx
			.try_iter()
			.map(|msg| msg.message_type_for_test())
			.eq([Type::GetBlock]));
		let hash = fixture.block.hash(fixture.chain.get_context_id()).unwrap();
		let head = fixture.chain.head().unwrap();
		let validating = mwc_chain::SyncStatus::ValidatingKernelsHistory {
			headers: 0,
			headers_total: ARCHIVE_HEIGHT,
		};
		fixture.manager.sync_state.reset().unwrap();
		fixture
			.manager
			.sync_state
			.update_status(validating)
			.unwrap();
		fixture.manager.sync_request(&fixture.peers).unwrap();
		// Entering validation clears PeerSync. A late reply cannot advance the chain.
		assert!(!fixture
			.manager
			.receive_block(&fixture.block, &supplier)
			.unwrap());
		assert_eq!(fixture.chain.head().unwrap(), head);
		assert!(!fixture.chain.block_exists(&hash).unwrap());
		assert_eq!(fixture.manager.sync_state.get_status(), validating);
		assert_eq!(rx.try_iter().count(), 0);
	}

	#[test]
	fn regular_headers_and_bodies_start_only_after_validation() {
		let fixture = SyncManagerFixture::new(961_113);
		let best_height = ARCHIVE_HEIGHT
			+ u64::from(global::state_sync_threshold(
				fixture.chain.get_context_id(),
				PibdArchive::Current,
			));
		let header_rx = connect_sync_supplier(&fixture, 1, true);
		let body_rx = connect_sync_supplier(&fixture, 2, false);
		fixture
			.manager
			.sync_state
			.update_status(mwc_chain::SyncStatus::ValidatingKernelsHistory {
				headers: 0,
				headers_total: ARCHIVE_HEIGHT,
			})
			.unwrap();
		fixture.manager.sync_request(&fixture.peers).unwrap();
		assert!(!fixture.manager.sync_state.is_state_ready());
		assert!(header_rx.is_empty());
		assert!(body_rx.is_empty());

		fixture
			.manager
			.sync_state
			.update_status(SyncStatus::AwaitingPeers)
			.unwrap();
		// Leaving validation alone does not open the gate. StateSync must confirm readiness.
		assert!(!fixture.manager.sync_state.is_state_ready());
		fixture
			.manager
			.request_chain(&fixture.peers, best_height)
			.unwrap();
		assert!(fixture.manager.sync_state.is_state_ready());
		assert!(header_rx
			.try_iter()
			.map(|msg| msg.message_type_for_test())
			.eq([Type::GetHeaders]));
		assert_eq!(body_rx.try_iter().count(), 1);
	}

	fn snapshot_ready_for_validation(context_id: u32) -> SyncManagerFixture {
		use mwc_chain::txhashset::StateSegment;
		use mwc_core::core::SegmentType;
		use mwc_p2p::msg::Type;

		let best_height = ARCHIVE_HEIGHT + u64::from(global::TESTING_STATE_SYNC_THRESHOLD);
		let mut fixture = SyncManagerFixture::build(context_id, best_height, true, false);
		// Keep the first block after the snapshot for ordinary successor validation.
		let successor = fixture
			.chain
			.get_header_by_height(ARCHIVE_HEIGHT + 1)
			.unwrap();
		fixture.block = fixture.chain.get_block_for_header(&successor).unwrap();
		// Plan requests using a separate receiver. Starting PIBD clears its body.
		let (root, archive_hash, bitmap, output, rangeproof, kernel) = {
			let segmenter = fixture.chain.segmenter(PibdArchive::Current).unwrap();
			assert_eq!(segmenter.header().height, ARCHIVE_HEIGHT);
			let root = segmenter.bitmap_root().unwrap();
			let dir = TempDir::new().unwrap();
			let receiver = Chain::init(
				&fixture.secp,
				context_id,
				dir.path().to_str().unwrap().to_string(),
				Arc::new(NoopAdapter {}),
				fixture
					.chain
					.get_block_for_header(&fixture.chain.genesis())
					.unwrap(),
				pow::verify_size,
				false,
				HashSet::new(),
				None,
				None,
				false,
			)
			.unwrap();
			for height in 1..=ARCHIVE_HEIGHT {
				let header = fixture.chain.get_header_by_height(height).unwrap();
				receiver
					.process_block_header(&header, mwc_chain::Options::NONE)
					.unwrap();
			}
			let planner = receiver.init_desegmenter(ARCHIVE_HEIGHT, root).unwrap();
			let next_id = |kind| {
				let ids = planner.next_segments(&kind, 0, usize::MAX).unwrap();
				assert_eq!(ids.len(), 1);
				ids[0].identifier
			};
			let bitmap = segmenter
				.bitmap_segment(next_id(SegmentType::Bitmap))
				.unwrap();
			let validated = planner
				.validate_segment(StateSegment::Bitmap(bitmap.clone()))
				.unwrap();
			planner.apply_segment(&validated).unwrap();
			(
				root,
				segmenter
					.header()
					.hash(fixture.chain.get_context_id())
					.unwrap(),
				bitmap,
				segmenter
					.output_segment(next_id(SegmentType::Output))
					.unwrap(),
				segmenter
					.rangeproof_segment(next_id(SegmentType::RangeProof))
					.unwrap(),
				segmenter
					.kernel_segment(next_id(SegmentType::Kernel))
					.unwrap(),
			)
		};
		fixture.manager.state.reset_desegmenter_data();
		fixture
			.chain
			.reset_pibd_chain(mwc_chain::PibdResetMode::Body)
			.unwrap();
		let capabilities = Capabilities::HEADERS_HASH | Capabilities::PIBD_HIST;
		let first_rx = connect_supplier(&fixture, 1, false, capabilities);
		let second_rx = connect_supplier(&fixture, 2, false, capabilities);
		fixture.manager.sync_request(&fixture.peers).unwrap();
		for receiver in [&first_rx, &second_rx] {
			assert_eq!(
				receiver.try_recv().unwrap().message_type_for_test(),
				Type::StartPibdSyncRequest,
			);
		}
		for id in 1..=2 {
			fixture.manager.state.recieve_pibd_status(
				&peer(id),
				archive_hash,
				ARCHIVE_HEIGHT,
				root,
			);
		}
		fixture.manager.sync_request(&fixture.peers).unwrap();
		let state = &fixture.manager.state;
		state
			.receive_bitmap_segment(
				&fixture.peers.get_connected_peer(&peer(1)).unwrap(),
				&archive_hash,
				bitmap,
			)
			.unwrap();
		// The sync loop applies the buffered bitmap before requesting data streams.
		fixture.manager.sync_request(&fixture.peers).unwrap();
		state
			.receive_output_segment(
				&fixture.peers.get_connected_peer(&peer(1)).unwrap(),
				&archive_hash,
				output,
			)
			.unwrap();
		state
			.receive_rangeproof_segment(
				&fixture.peers.get_connected_peer(&peer(1)).unwrap(),
				&archive_hash,
				rangeproof,
			)
			.unwrap();
		state
			.receive_kernel_segment(
				&fixture.peers.get_connected_peer(&peer(1)).unwrap(),
				&archive_hash,
				kernel,
			)
			.unwrap();

		fixture
	}

	#[test]
	fn manual_head_reset_rechecks_the_same_snapshot_target() {
		let fixture = SyncManagerFixture::new(961_136);
		let header = fixture.chain.head_header().unwrap();
		assert_eq!(
			fixture.poll(ARCHIVE_HEIGHT).response,
			SyncRequestResponses::StatePibdReady
		);
		assert!(fixture.manager.sync_state.is_state_ready());

		// Rewind both heads as the owner API does, then learn the same header
		// again. The old completion must not authorize the rewound body.
		let previous = fixture.chain.get_block_header(&header.prev_hash).unwrap();
		fixture
			.chain
			.reset_chain_head(&fixture.secp, &previous, ChainHeadReset::Both)
			.unwrap();
		fixture.manager.sync_state.reset().unwrap();
		fixture
			.chain
			.process_block_header(&header, mwc_chain::Options::NONE)
			.unwrap();
		let response = fixture.poll(ARCHIVE_HEIGHT);
		assert_eq!(response.response, SyncRequestResponses::WaitingForPeers);
		assert_eq!(response.peers_capabilities, Capabilities::PIBD_HIST);
		assert!(!fixture.manager.sync_state.is_state_ready());
	}

	#[test]
	fn successful_import_stays_ready_when_the_archive_target_changes() {
		let fixture = snapshot_ready_for_validation(961_135);
		fixture
			.manager
			.request_chain(
				&fixture.peers,
				ARCHIVE_HEIGHT + u64::from(global::TESTING_STATE_SYNC_THRESHOLD),
			)
			.unwrap();
		assert!(fixture.manager.sync_state.is_state_ready());
		let imported = fixture.chain.head().unwrap();
		assert_eq!(imported.height, ARCHIVE_HEIGHT);

		// Before any successor arrives, a later archive target must leave the import intact.
		assert_eq!(
			fixture.poll(ARCHIVE_HEIGHT * 2).response,
			SyncRequestResponses::StatePibdReady
		);
		assert_eq!(fixture.chain.head().unwrap(), imported);

		// With both snapshot suppliers gone, PeerSync can still request ordinary headers.
		fixture.peers.remove_connected(&peer(1));
		fixture.peers.remove_connected(&peer(2));
		let headers = connect_sync_supplier(&fixture, 3, true);
		fixture.manager.sync_request(&fixture.peers).unwrap();
		assert!(fixture.manager.sync_state.is_state_ready());
		assert_eq!(
			headers.try_recv().unwrap().message_type_for_test(),
			Type::GetHeaders
		);
	}

	#[test]
	fn failed_snapshot_validation_allows_session_restart() {
		let fixture = snapshot_ready_for_validation(961_116);
		let best_height = ARCHIVE_HEIGHT + u64::from(global::TESTING_STATE_SYNC_THRESHOLD);
		let state = &fixture.manager.state;
		let scores = &fixture.peers;
		let capabilities = Capabilities::HEADERS_HASH | Capabilities::PIBD_HIST;
		// Cancellation deterministically fails the real validator after it has
		// published ValidatingKernelsHistory. Use a separate stop signal so the
		// coordinator remains running for the recovery check.
		let validation_stop = Arc::new(StopState::new());
		validation_stop.stop();
		let failed = state
			.request(
				&fixture.peers,
				fixture.manager.sync_state.clone(),
				validation_stop,
				best_height,
			)
			.unwrap();
		assert_eq!(failed.response, SyncRequestResponses::Syncing);
		assert_eq!(
			failed.message,
			format!(
				"Restarting because validate_complete_state failed with error {}",
				Error::Stopped
			),
		);
		assert!(!fixture
			.manager
			.sync_state
			.get_status()
			.is_txhashset_validation());
		assert!(fixture.manager.sync_state.get_status().is_syncing());
		assert!(!fixture.manager.sync_state.is_state_ready());

		// A normal coordinator poll must consume the queued reset and request
		// fresh root commitments from replacement peers.
		let replacements = [
			connect_supplier(&fixture, 3, false, capabilities),
			connect_supplier(&fixture, 4, false, capabilities),
		];
		let restarted = fixture.manager.sync_request(&fixture.peers).unwrap();
		assert_eq!(restarted.response, SyncRequestResponses::Syncing);
		for receiver in replacements {
			assert_eq!(
				receiver
					.try_iter()
					.map(|msg| msg.message_type_for_test())
					.collect::<Vec<_>>(),
				vec![Type::StartPibdSyncRequest],
			);
		}
		assert_eq!(scores.get_banned_peers(), HashSet::from([peer(1), peer(2)]));
		assert!(!fixture.manager.sync_state.is_state_ready());
	}

	#[test]
	fn invalid_successors_do_not_ban_snapshot_endorsers_or_reset_the_import() {
		let mut fixture = snapshot_ready_for_validation(961_101);
		assert_eq!(
			fixture.poll(ARCHIVE_HEIGHT).response,
			SyncRequestResponses::StatePibdReady
		);
		// Three different suppliers send invalid bodies for the first header
		// after import. Their failures say nothing about the snapshot voters.
		for id in [5, 6, 7] {
			fixture.deliver(id, false);
			assert_eq!(
				fixture.poll(ARCHIVE_HEIGHT).response,
				SyncRequestResponses::StatePibdReady
			);
			assert_eq!(fixture.chain.head().unwrap().height, ARCHIVE_HEIGHT);
		}
		fixture.peers.apply_tracker_cleanup();
		assert!(fixture.peers.get_banned_peers().is_empty());

		// A valid successor advances the head through ordinary block validation.
		fixture.deliver(8, true);
		assert_eq!(fixture.chain.head().unwrap().height, ARCHIVE_HEIGHT + 1);
		assert_eq!(
			fixture.poll(ARCHIVE_HEIGHT).response,
			SyncRequestResponses::StatePibdReady
		);
	}

	#[test]
	fn restart_still_validates_the_snapshot_successor() {
		let mut fixture = snapshot_ready_for_validation(961_104);
		assert_eq!(
			fixture.poll(ARCHIVE_HEIGHT).response,
			SyncRequestResponses::StatePibdReady
		);
		fixture.manager = SyncManager::new(
			fixture.chain.clone(),
			Arc::new(NodeSyncStatus::new(false)),
			Arc::new(StopState::new()),
		);

		// The chain retains the imported state and still rejects an invalid body.
		fixture.deliver(3, false);
		assert_eq!(fixture.chain.head().unwrap().height, ARCHIVE_HEIGHT);
		fixture.deliver(4, true);
		assert_eq!(fixture.chain.head().unwrap().height, ARCHIVE_HEIGHT + 1);
	}
}
