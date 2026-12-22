// Exercise compact/full block delivery through Peers, the production adapters,
// transaction pool, and chain validation. No network sockets are opened: tests
// inspect the queued full-block request and explicitly deliver the response.
// A receive call can return true while waiting for a full block or its parent,
// so assertions also check chain height, deferred body application, and persisted bans.
// Run these tests from the repository root with:
// cargo test -p mwc_servers --offline --lib compact_block_tests

use super::*;
use crate::mwc::sync::TestPeerStatus;
use mwc_chain::types::NoopAdapter;
use mwc_core::core::{transaction, KernelFeatures, OutputFeatures, Weighting};
use mwc_core::libtx::{build, reward, ProofBuilder};
use mwc_core::{consensus, pow};
use mwc_crates::chrono;
use mwc_crates::crossbeam::channel::Receiver;
use mwc_crates::secp::{ContextFlag, SecretKey};
use mwc_crates::tempfile::TempDir;
use mwc_keychain::{ExtKeychain, Keychain, SwitchCommitmentType};
use mwc_p2p::msg::{Msg, Type};
use mwc_p2p::store::PeerDataStore;
use mwc_p2p::types::{Direction, PeerLiveInfo};
use mwc_p2p::{Capabilities, P2PChainAdapter as _, P2PConfig, Peers};
use mwc_pool::types::{NoopPoolAdapter, PoolConfig};
use mwc_pool::{TransactionPool, TxSource};
use mwc_util::StopState;

type TestPool = TransactionPool<PoolToChainAdapter, NoopPoolAdapter>;

fn assert_messages(receiver: &Receiver<Msg>, expected: &[Type]) {
	let actual: Vec<_> = receiver
		.try_iter()
		.map(|msg| msg.message_type_for_test())
		.collect();
	assert_eq!(actual, expected);
}

// Each fixture has its own context and temporary chain/peer stores. It starts
// at height 3, with the height-1 coinbase mature enough to spend. Using the real
// chain adapter and PeerDataStore exposes bans from both chain rejection callbacks
// and the Peers wrapper's handling of a false receive result.
struct CompactBlockFixture {
	context: u32,
	secp: Secp256k1,
	keychain: ExtKeychain,
	chain: Arc<mwc_chain::Chain>,
	pool: Arc<RecursiveRwLock<TestPool>>,
	adapter: Arc<NetToChainAdapter<PoolToChainAdapter, NoopPoolAdapter>>,
	manager: Arc<SyncManager>,
	peers: Arc<Peers>,
	peer: Arc<mwc_p2p::Peer>,
	peer_messages: Receiver<Msg>,
	history: Vec<core::Block>,
	_chain_dir: TempDir,
	_peer_dir: TempDir,
}

impl CompactBlockFixture {
	fn new(context: u32) -> Self {
		global::init_global_chain_type(context, global::ChainTypes::AutomatedTesting).unwrap();
		global::init_global_nrd_enabled(context, false).unwrap();
		global::init_global_accept_fee_base(context, 1).unwrap();
		let secp = Secp256k1::with_caps(ContextFlag::Commit).unwrap();
		let keychain = ExtKeychain::from_seed(&secp, &[42; 32], false).unwrap();
		// Server restart requires an owner-only data directory, independently of
		// the test process's umask (TempDir::new() uses default permissions).
		#[cfg(unix)]
		let chain_dir = {
			use std::os::unix::fs::PermissionsExt;
			mwc_crates::tempfile::Builder::new()
				.permissions(std::fs::Permissions::from_mode(0o700))
				.tempdir()
				.unwrap()
		};
		#[cfg(not(unix))]
		let chain_dir = TempDir::new().unwrap();
		let peer_dir = TempDir::new().unwrap();
		let sync_state = Arc::new(NodeSyncStatus::new(false));
		sync_state.update_status(SyncStatus::NoSync).unwrap();
		let pool_chain = Arc::new(PoolToChainAdapter::new());
		let pool = Arc::new(RecursiveRwLock::new(TransactionPool::new(
			context,
			PoolConfig::default(),
			pool_chain.clone(),
			Arc::new(NoopPoolAdapter {}),
		)));
		let chain_adapter = Arc::new(ChainToPoolAndNetAdapter::new(
			pool.clone(),
			sync_state.clone(),
			vec![],
		));
		let chain = Arc::new(init_chain(
			context,
			&secp,
			&chain_dir,
			chain_adapter.clone(),
		));
		pool_chain.set_chain(chain.clone()).unwrap();
		let manager = Arc::new(SyncManager::new(
			chain.clone(),
			sync_state.clone(),
			Arc::new(StopState::new()),
		));
		let adapter = Arc::new(
			NetToChainAdapter::new(
				context,
				sync_state.clone(),
				chain.clone(),
				manager.clone(),
				pool.clone(),
				vec![],
			)
			.unwrap(),
		);
		let peers = Arc::new(Peers::new(
			PeerDataStore::new(context, peer_dir.path().to_str().unwrap()).unwrap(),
			adapter.clone(),
			&P2PConfig::default(),
			sync_state,
		));
		adapter.init(peers.clone()).unwrap();
		chain_adapter.init(peers.clone()).unwrap();
		let peer = PeerInfo {
			capabilities: Capabilities::BLOCK_EXTRA | Capabilities::HEADER_HIST,
			user_agent: "compact-block-test".into(),
			version: ProtocolVersion::local(),
			addr: PeerAddr::Ip("127.0.0.1:3414".parse().unwrap()),
			direction: Direction::Inbound,
			live_info: Arc::new(RecursiveRwLock::new(PeerLiveInfo::new(Difficulty::min()))),
			tx_base_fee: 1,
		};
		let (peer, peer_messages) = mwc_p2p::Peer::connected_for_test(peer, context, peers.clone());
		let mut fixture = Self {
			context,
			secp,
			keychain,
			chain,
			pool,
			adapter,
			manager,
			peers,
			peer: Arc::new(peer),
			peer_messages,
			history: vec![],
			_chain_dir: chain_dir,
			_peer_dir: peer_dir,
		};
		// Mature the first coinbase so both proof variants spend a real UTXO.
		for _ in 0..3 {
			let block = fixture.block(&[]);
			fixture
				.chain
				.process_block(
					&mut fixture.secp,
					block.clone(),
					Options::NONE,
					HashSet::new(),
				)
				.unwrap();
			fixture.history.push(block);
		}
		fixture
	}

	// PeerSync requests bodies only after receiving the supplier's header page.
	fn request_missing_bodies(&self, headers: &[core::BlockHeader]) -> Receiver<Msg> {
		self.peers.add_connected(self.peer.clone()).unwrap();
		self.manager.sync_request(&self.peers).unwrap();
		assert_messages(&self.peer_messages, &[Type::GetHeaders]);
		self.peers.headers_received(headers, 0, &self.peer).unwrap();
		self.manager.sync_request(&self.peers).unwrap();
		self.peer_messages.clone()
	}

	fn connect_peer_at(
		&self,
		port: u16,
		direction: Direction,
		tip: mwc_chain::Tip,
	) -> (Arc<mwc_p2p::Peer>, Receiver<Msg>) {
		let info = PeerInfo {
			addr: PeerAddr::Ip(([127, 0, 0, 1], port).into()),
			direction,
			live_info: Arc::new(RecursiveRwLock::new(PeerLiveInfo::new(
				tip.total_difficulty,
			))),
			..self.peer.get_info().clone()
		};
		info.update(tip.height, tip.total_difficulty);
		let (peer, messages) =
			mwc_p2p::Peer::connected_for_test(info, self.context, self.peers.clone());
		let peer = Arc::new(peer);
		self.peers.add_connected(peer.clone()).unwrap();
		(peer, messages)
	}

	fn block(&mut self, txs: &[Transaction]) -> core::Block {
		next_block(&self.chain, &mut self.secp, &self.keychain, txs)
	}

	// Return (mined, local) versions of the same spend. An output owner knows
	// the blinding key and can create different valid rangeproofs for the same
	// commitment. Only proof bytes change; both versions have the same kernel
	// and compact short ID, but produce different rangeproof MMR roots.
	// Validate both versions below so the scenario does not depend on admitting
	// an invalid transaction to the pool.
	fn proof_variants(&mut self) -> (Transaction, Transaction) {
		let input = ExtKeychain::derive_key_id(1, 1, 0, 0, 0).unwrap();
		let output = ExtKeychain::derive_key_id(3, 0, 0, 30, 0).unwrap();
		let value = consensus::calc_mwc_block_reward(self.context, 1);
		let fee = 20_000_000u64;
		let builder = ProofBuilder::new(&self.secp, &self.keychain).unwrap();
		let tx = build::transaction(
			self.context,
			&mut self.secp,
			KernelFeatures::Plain {
				fee: fee.try_into().unwrap(),
			},
			&[
				build::feature_input(value, OutputFeatures::Coinbase, input),
				build::height_tagged_output(value - fee, output.clone(), 1),
			],
			&self.keychain,
			&builder,
		)
		.unwrap();
		let mut variant = tx.clone();
		let blind = self
			.keychain
			.derive_key(
				&self.secp,
				value - fee,
				&output,
				SwitchCommitmentType::Regular,
			)
			.unwrap();
		let rewind = SecretKey::from_slice(&self.secp, &[17; 32]).unwrap();
		let private = SecretKey::from_slice(&self.secp, &[18; 32]).unwrap();
		variant.body.outputs[0].proof = self
			.secp
			.bullet_proof(value - fee, blind, rewind, private, None, None)
			.unwrap();
		for candidate in [&tx, &variant] {
			candidate
				.validate(self.context, Weighting::AsTransaction, &mut self.secp)
				.unwrap();
			self.chain.validate_tx(candidate).unwrap();
		}
		assert_ne!(tx.outputs()[0].proof, variant.outputs()[0].proof);
		assert_eq!(
			tx.kernels()[0].hash(self.context).unwrap(),
			variant.kernels()[0].hash(self.context).unwrap()
		);
		(tx, variant)
	}

	// Use normal pool admission so reconstruction retrieves an accepted transaction.
	fn add_transaction(&mut self, tx: Transaction) {
		TestPool::submit_to_pool(
			&self.pool,
			TxSource::Broadcast,
			tx,
			false,
			&self.chain.head_header().unwrap(),
			&mut self.secp,
		)
		.unwrap();
	}
}

impl Drop for CompactBlockFixture {
	fn drop(&mut self) {
		// Match server shutdown: drain Peers -> Peer -> Peers before removing
		// the temporary stores, so completed tests cannot retain open files.
		if let Err(error) = self.peers.stop() {
			eprintln!("Failed to stop compact-block fixture peers: {}", error);
		}
	}
}

// A connected peer routes callbacks through Peers, creating a strong-reference
// cycle until shutdown drains the peer collection. Dropping a fixture must
// release that whole graph, including its chain and open database handles.
#[test]
fn dropping_fixture_releases_connected_peers_and_chain() {
	let (peers, adapter, manager, chain) = {
		let fixture = CompactBlockFixture::new(970_019);
		fixture.peers.add_connected(fixture.peer.clone()).unwrap();
		(
			Arc::downgrade(&fixture.peers),
			Arc::downgrade(&fixture.adapter),
			Arc::downgrade(&fixture.manager),
			Arc::downgrade(&fixture.chain),
		)
	};
	assert!(
		peers.upgrade().is_none(),
		"fixture retained connected peers"
	);
	assert!(adapter.upgrade().is_none(), "fixture retained its adapter");
	assert!(manager.upgrade().is_none(), "fixture retained sync state");
	assert!(chain.upgrade().is_none(), "fixture retained chain storage");
}

fn init_chain(
	context: u32,
	secp: &Secp256k1,
	dir: &TempDir,
	adapter: Arc<dyn ChainAdapter + Send + Sync>,
) -> mwc_chain::Chain {
	mwc_chain::Chain::init(
		secp,
		context,
		dir.path().to_str().unwrap().into(),
		adapter,
		global::get_genesis_block(secp, context).unwrap(),
		pow::verify_size,
		false,
		HashSet::new(),
		None,
		None,
		false,
	)
	.unwrap()
}

// Build a valid next block with chain-derived roots, coinbase binding, and real
// proof of work at automated-testing difficulty. The caller controls when this
// block is accepted locally or delivered to another chain in the test.
fn next_block(
	chain: &mwc_chain::Chain,
	secp: &mut Secp256k1,
	keychain: &ExtKeychain,
	txs: &[Transaction],
) -> core::Block {
	let context = chain.get_context_id();
	let parent = chain.head_header().unwrap();
	let height = parent.height + 1;
	let key = ExtKeychain::derive_key_id(1, u32::try_from(height).unwrap(), 0, 0, 0).unwrap();
	let aggregate = transaction::aggregate(context, txs, secp).unwrap();
	let binding = chain
		.coinbase_binding_for_template(secp, &parent, &aggregate.body)
		.unwrap();
	let builder = ProofBuilder::new(secp, keychain).unwrap();
	let (output, kernel, opening) = reward::output_s2c(
		context,
		keychain,
		&builder,
		&key,
		aggregate.fee().unwrap(),
		height,
		secp,
		binding.digest().unwrap(),
	)
	.unwrap();
	let difficulty = consensus::next_difficulty(
		context,
		height,
		chain.difficulty_iter().unwrap(),
		&mut consensus::DifficultyCache::new(),
	)
	.unwrap();
	let mut block = core::Block::new(
		context,
		&parent,
		txs,
		difficulty.difficulty,
		(output, kernel),
		secp,
	)
	.unwrap();
	block.coinbase_opening =
		consensus::is_coinbase_binding_enabled(context, height).then_some(opening);
	block.header.timestamp = parent.timestamp + chrono::Duration::seconds(60);
	block.header.pow.secondary_scaling = difficulty.secondary_scaling;
	chain.set_txhashset_roots(secp, &mut block).unwrap();
	pow::pow_size(
		context,
		&mut block.header,
		difficulty.difficulty,
		global::proofsize(context),
		global::min_edge_bits(context),
	)
	.unwrap();
	block
}

#[test]
fn pibd_archive_requests_select_the_matching_snapshot() {
	let mut f = CompactBlockFixture::new(1_934_121);
	let current = global::txhashset_archive_interval(f.context);
	let threshold = global::state_sync_threshold(f.context, PibdArchive::Current);
	let tip = current + u64::from(threshold);
	let legacy = PibdArchive::Legacy.height(f.context, tip);
	assert!(current < legacy);

	// Genesis is empty. Each following block adds one kernel.
	while f.chain.head().unwrap().height < tip {
		let block = f.block(&[]);
		f.chain
			.process_block(&mut f.secp, block, Options::NONE, HashSet::new())
			.unwrap();
	}

	// Alternate clients. The handshake selects by height, then each body
	// segment must use the snapshot identified by the requested block hash.
	let id = SegmentIdentifier::new(5, 0);
	for (height, expected) in [
		(current, PibdArchive::Current),
		(legacy, PibdArchive::Legacy),
		(current, PibdArchive::Current),
	] {
		let (archive, header) = f.adapter.txhashset_archive_header(height).unwrap();
		assert_eq!(archive, expected);
		assert_eq!(header.height, height);
		let segmenter = f.adapter.prepare_segmenter(archive).unwrap();
		assert_eq!(segmenter.header(), &header);
		let hash = header.hash(f.context).unwrap();
		let kernels = f.adapter.get_kernel_segment(hash, id).unwrap();
		assert_eq!(kernels.leaf_iter().count() as u64, height);
		f.adapter.get_bitmap_segment(hash, id).unwrap();
		f.adapter.get_output_segment(hash, id).unwrap();
		f.adapter.get_rangeproof_segment(hash, id).unwrap();
		f.adapter
			.get_header_hashes_segment(segmenter.headers_root().unwrap(), id)
			.unwrap();
	}

	// Advertise the closest snapshot on a mismatch. At the midpoint prefer
	// the current one, and handle the full range of peer-supplied heights.
	let midpoint = current.midpoint(legacy);
	for (requested, expected, height) in [
		(0, PibdArchive::Current, current),
		(midpoint - 1, PibdArchive::Current, current),
		(midpoint, PibdArchive::Current, current),
		(midpoint + 1, PibdArchive::Legacy, legacy),
		(u64::MAX, PibdArchive::Legacy, legacy),
	] {
		let (archive, header) = f.adapter.txhashset_archive_header(requested).unwrap();
		assert_eq!((archive, header.height), (expected, height));
	}
	// A hash-only request gives us no height to compare.
	assert!(matches!(
		f.adapter.get_kernel_segment(Hash::default(), id),
		Err(mwc_chain::Error::SegmenterHeaderMismatch(_, height)) if height == current
	));
}

#[test]
fn peer_head_follows_body_progress_at_activation() {
	let mut f = CompactBlockFixture::new(1_934_005);
	let block = f.block(&[]);
	let activation = consensus::coinbase_binding_activation_height(f.context);
	assert_eq!(block.header.height, activation);
	f.chain
		.process_block_header(&block.header, Options::NONE)
		.unwrap();
	// Header validation alone must not advance the head used by Ping/Pong and
	// activation-based peer rotation. Both height and work come from the body head.
	assert_eq!(f.chain.header_head().unwrap().height, activation);
	let head = f.peers.get_head().unwrap();
	assert_eq!(head, f.chain.head_header().unwrap());
	assert_eq!(head.height, activation - 1);
	// Applying the body then publishes that complete header as the new head.
	f.chain
		.process_block(&mut f.secp, block.clone(), Options::NONE, HashSet::new())
		.unwrap();
	assert_eq!(f.peers.get_head().unwrap(), block.header);
}

#[test]
fn peer_head_stays_current_while_liveness_checks_are_deferred() {
	let mut f = CompactBlockFixture::new(1_934_032);
	let block = f.block(&[]);
	f.chain
		.process_block(&mut f.secp, block.clone(), Options::NONE, HashSet::new())
		.unwrap();

	// Validation defers peer eviction, but the advertised header still comes
	// directly from the committed body head, keeping its height and work paired.
	f.adapter.sync_state.reset().unwrap();
	f.adapter
		.sync_state
		.update_status(SyncStatus::TxHashsetKernelsValidation {
			kernels: 0,
			kernels_total: 1,
		})
		.unwrap();
	assert!(f.peers.is_chain_liveness_deferred());
	assert_eq!(f.peers.get_head().unwrap(), block.header);
	// The cleanup grace period does not make the advertised head stale.
	f.adapter
		.sync_state
		.update_status(SyncStatus::NoSync)
		.unwrap();
	assert!(f.peers.is_chain_liveness_deferred());
	assert_eq!(f.peers.get_head().unwrap(), block.header);
	// Expire the grace period without sleeping; peer liveness checks resume.
	*f.adapter.chain_liveness_deferred_until.write() =
		Some(Instant::now().checked_sub(Duration::from_secs(1)).unwrap());
	assert!(!f.peers.is_chain_liveness_deferred());
	assert_eq!(f.peers.get_head().unwrap(), block.header);
}

#[test]
fn pong_updates_tip_and_sync_loop_starts_header_download_during_body_sync() {
	let f = CompactBlockFixture::new(1_934_023);
	let head = f.chain.header_head().unwrap();
	let difficulty = (head.total_difficulty + Difficulty::from_num(100)).unwrap();
	let mut info = f.peer.get_info().clone();
	info.capabilities |= Capabilities::BLOCK_HIST;
	let (peer, receiver) = mwc_p2p::Peer::connected_for_test(info, f.context, f.peers.clone());
	assert!(peer
		.get_info()
		.capabilities
		.contains(Capabilities::HEADER_HIST));
	f.peers.add_connected(Arc::new(peer)).unwrap();
	f.adapter
		.sync_state
		.update_status(SyncStatus::AwaitingPeers)
		.unwrap();
	f.adapter
		.sync_state
		.update_status(SyncStatus::BodySync {
			archive_height: 0,
			current_height: head.height,
			highest_height: head.height + 100,
		})
		.unwrap();
	assert!(f.adapter.sync_state.get_status().is_syncing());

	// Ping/Pong updates the live tip shared with the connected Peer.
	f.peer.get_info().update(head.height + 100, difficulty);
	assert_eq!(
		f.peer.get_info().get_height_and_difficulty(),
		(head.height + 100, difficulty)
	);
	// Lower work and equal work at a different height must not replace the best pair.
	f.peer
		.get_info()
		.update(head.height + 101, head.total_difficulty);
	f.peer.get_info().update(head.height + 101, difficulty);
	assert_eq!(
		f.peer.get_info().get_height_and_difficulty(),
		(head.height + 100, difficulty)
	);
	assert!(receiver.is_empty());
	let response = f.manager.sync_request(&f.peers).unwrap();
	assert_messages(&receiver, &[Type::GetHeaders]);
	// The inbound peer can supply headers while we wait for an outbound height.
	assert_eq!(f.adapter.sync_state.get_status(), SyncStatus::AwaitingPeers);
	assert_eq!(
		response.peers_capabilities,
		Capabilities::HEADER_HIST | Capabilities::BLOCK_EXTRA
	);
	assert!(receiver.is_empty());
}

#[test]
fn sync_loop_selects_all_ahead_peers_after_pong_updates() {
	let f = CompactBlockFixture::new(1_934_027);
	let head = f.chain.header_head().unwrap();
	let mut suppliers = Vec::new();
	for (index, extra_work) in [0, 100, 200, 200].into_iter().enumerate() {
		// Convert the total: Difficulty::from_num(0) would add one unit of work.
		let work = Difficulty::from_num(head.total_difficulty.to_num() + extra_work);
		let mut info = f.peer.get_info().clone();
		info.capabilities |= Capabilities::BLOCK_HIST;
		info.addr = PeerAddr::Ip(([127, 0, 0, 1], 3530 + index as u16).into());
		info.live_info = Arc::new(RecursiveRwLock::new(PeerLiveInfo::new(work)));
		info.update(head.height + extra_work, work);
		let (peer, receiver) = mwc_p2p::Peer::connected_for_test(info, f.context, f.peers.clone());
		let peer = Arc::new(peer);
		f.peers.add_connected(peer.clone()).unwrap();
		suppliers.push((peer, receiver));
	}
	for (peer, _) in &suppliers {
		let (height, difficulty) = peer.get_info().get_height_and_difficulty();
		peer.get_info().update(height, difficulty);
	}
	assert!(suppliers.iter().all(|(_, receiver)| receiver.is_empty()));
	f.manager.sync_request(&f.peers).unwrap();
	for (index, (_, receiver)) in suppliers.iter().enumerate() {
		assert_messages(receiver, if index == 0 { &[] } else { &[Type::GetHeaders] });
	}
	f.manager.sync_request(&f.peers).unwrap();
	assert!(suppliers.iter().all(|(_, receiver)| receiver.is_empty()));

	// A peer that moves ahead is picked up on the next pass, preserving existing downloads.
	let announced = (head.total_difficulty + Difficulty::from_num(300)).unwrap();
	suppliers[0]
		.0
		.get_info()
		.update(head.height + 300, announced);
	assert!(suppliers[0].1.is_empty());
	f.manager.sync_request(&f.peers).unwrap();
	assert_messages(&suppliers[0].1, &[Type::GetHeaders]);
	for (_, receiver) in &suppliers[1..] {
		assert!(receiver.is_empty());
	}
}

// A peer supplies the strongest header fork and then disappears. Truncating
// strictly below the survivor's work must start its header download, replace
// the old body requests, and advance onto the survivor's branch.
#[test]
fn unsupported_headers_switch_to_the_remaining_peers_branch() {
	let mut f = CompactBlockFixture::new(1_934_040);
	let body = f.chain.head().unwrap();
	let strong_dir = TempDir::new().unwrap();
	let strong = init_chain(f.context, &f.secp, &strong_dir, Arc::new(NoopAdapter {}));
	let strong_keys = ExtKeychain::from_seed(&f.secp, &[43; 32], false).unwrap();
	let mut abandoned = Vec::new();
	for _ in 0..6 {
		let block = next_block(&strong, &mut f.secp, &strong_keys, &[]);
		abandoned.push(block.header.clone());
		strong
			.process_block(&mut f.secp, block, Options::NONE, HashSet::new())
			.unwrap();
	}
	f.chain
		.sync_block_headers(&abandoned, Options::NONE)
		.unwrap();
	let strong_tip = f.chain.header_head().unwrap();
	let other_dir = TempDir::new().unwrap();
	let other = init_chain(f.context, &f.secp, &other_dir, Arc::new(NoopAdapter {}));
	for block in &f.history {
		other
			.process_block(&mut f.secp, block.clone(), Options::NONE, HashSet::new())
			.unwrap();
	}
	let mut bodies = Vec::new();
	for _ in 0..2 {
		let block = next_block(&other, &mut f.secp, &f.keychain, &[]);
		other
			.process_block(&mut f.secp, block.clone(), Options::NONE, HashSet::new())
			.unwrap();
		bodies.push(block);
	}
	let other_tip = other.head().unwrap();
	assert_eq!(abandoned[4].total_difficulty(), other_tip.total_difficulty);
	let mut suppliers = Vec::new();
	for (port, tip) in [(3540, strong_tip), (3541, other_tip)] {
		let info = PeerInfo {
			addr: PeerAddr::Ip(([127, 0, 0, 1], port).into()),
			direction: Direction::Outbound,
			live_info: Arc::new(RecursiveRwLock::new(PeerLiveInfo::new(
				tip.total_difficulty,
			))),
			..f.peer.get_info().clone()
		};
		info.update(tip.height, tip.total_difficulty);
		let (peer, messages) = mwc_p2p::Peer::connected_for_test(info, f.context, f.peers.clone());
		let peer = Arc::new(peer);
		suppliers.push((peer, messages));
	}
	let (strong_peer, strong_messages) = &suppliers[0];
	let (other_peer, other_messages) = &suppliers[1];
	f.peers.add_connected(strong_peer.clone()).unwrap();
	// Mirror Syncer's ordering. Equality with a connected supplier keeps the tip.
	f.manager.truncate_header_head(&f.peers, false).unwrap();
	f.manager.sync_request(&f.peers).unwrap();
	assert_eq!(f.chain.header_head().unwrap(), strong_tip);
	assert_messages(strong_messages, &[Type::GetHeaders]);
	f.peers
		.headers_received(&abandoned, 0, strong_peer)
		.unwrap();
	f.manager.sync_request(&f.peers).unwrap();
	let requested = strong_messages
		.try_iter()
		.inspect(|msg| {
			assert_eq!(msg.message_type_for_test(), Type::GetBlock);
		})
		.count();
	assert!((1..=6).contains(&requested));
	assert_eq!(other_messages.try_iter().count(), 0);

	// An alternative joins after the original body requests were assigned.
	f.peers.add_connected(other_peer.clone()).unwrap();
	f.peers.remove_connected(&strong_peer.get_info().addr);
	f.manager.truncate_header_head(&f.peers, false).unwrap();
	assert_eq!(f.chain.header_head().unwrap(), strong_tip);
	let (_behind, _behind_messages) = f.connect_peer_at(3542, Direction::OutboundTor, body);
	f.manager.truncate_header_head(&f.peers, false).unwrap();
	f.manager.sync_request(&f.peers).unwrap();
	assert_eq!(f.chain.head().unwrap(), body);
	assert_eq!(f.chain.header_head().unwrap().height, 4);
	assert!(f.chain.header_head().unwrap().total_difficulty < other_tip.total_difficulty);
	assert_messages(&other_messages, &[Type::GetHeaders]);

	// The survivor is temporarily above our known headers. Another poll must
	// preserve both the selected prefix and its already outstanding request.
	let retained = f.chain.header_head().unwrap();
	f.manager.truncate_header_head(&f.peers, false).unwrap();
	f.manager.sync_request(&f.peers).unwrap();
	assert_eq!(f.chain.header_head().unwrap(), retained);
	assert_eq!(other_messages.try_iter().count(), 0);
	let response: Vec<_> = f
		.history
		.iter()
		.chain(bodies.iter())
		.map(|block| block.header.clone())
		.collect();
	f.peers.headers_received(&response, 0, &other_peer).unwrap();
	f.manager.sync_request(&f.peers).unwrap();
	assert_eq!(f.chain.header_head().unwrap(), other_tip);
	assert_messages(other_messages, &[Type::GetBlock; 2]);
	for block in bodies {
		assert!(f
			.peers
			.block_received(&mut f.secp, block, other_peer)
			.unwrap());
	}
	f.manager.sync_request(&f.peers).unwrap();
	assert_eq!(f.chain.head().unwrap(), other_tip);
	assert_eq!(f.chain.header_head().unwrap(), other_tip);
	// The disconnected peer's reply cannot enter the replacement download.
	let late = strong
		.get_block_for_header(&abandoned[requested - 1])
		.unwrap();
	assert!(!f.manager.receive_block(&late, strong_peer).unwrap());
	assert_eq!(f.chain.head().unwrap(), other_tip);
	assert_eq!(f.chain.header_head().unwrap(), other_tip);
	assert!(!f.peers.is_banned(&other_peer.get_info().addr).unwrap());
	assert!(f.chain.get_block_header(&strong_tip.last_block_h).is_ok());
}

// With no peer ahead of the accepted body, select that exact body tip even
// when the abandoned headers fork at genesis. Both PIBD gates must prevent
// this policy from changing the checkpoint chain before validation completes.
#[test]
fn unsupported_headers_fall_back_to_body_only_after_snapshot_validation() {
	for (context, connect_behind, equal_work) in [
		(1_934_041, false, false),
		(1_934_042, true, false),
		(1_934_043, false, true),
	] {
		let mut f = CompactBlockFixture::new(context);
		let dir = TempDir::new().unwrap();
		let fork = init_chain(f.context, &f.secp, &dir, Arc::new(NoopAdapter {}));
		let keys = ExtKeychain::from_seed(&f.secp, &[44; 32], false).unwrap();
		for _ in 0..4 {
			let block = next_block(&fork, &mut f.secp, &keys, &[]);
			fork.process_block(&mut f.secp, block.clone(), Options::NONE, HashSet::new())
				.unwrap();
			f.chain
				.process_block_header(&block.header, Options::NONE)
				.unwrap();
		}
		let abandoned = f.chain.header_head().unwrap();
		if equal_work {
			// A mined body can tie a previously selected header on another fork.
			// With two outbound peers below that work, select the body branch.
			let block = f.block(&[]);
			f.chain
				.process_block(&mut f.secp, block.clone(), Options::NONE, HashSet::new())
				.unwrap();
			f.history.push(block);
			assert_eq!(f.chain.header_head().unwrap(), abandoned);
			assert_eq!(
				f.chain.head().unwrap().total_difficulty,
				abandoned.total_difficulty
			);
		}
		let body = f.chain.head().unwrap();
		let advertised = if equal_work {
			mwc_chain::Tip::try_from_header(&f.history[2].header).unwrap()
		} else {
			body
		};
		let mut suppliers = Vec::new();
		if connect_behind {
			suppliers.push(f.connect_peer_at(3550, Direction::Outbound, advertised));
		}
		f.manager.truncate_header_head(&f.peers, false).unwrap();
		assert_eq!(f.chain.header_head().unwrap(), abandoned);
		while suppliers.len() < 2 {
			suppliers.push(f.connect_peer_at(
				3550 + suppliers.len() as u16,
				Direction::Outbound,
				advertised,
			));
		}
		let status = Arc::new(NodeSyncStatus::new(false));
		let pending = SyncManager::new(f.chain.clone(), status.clone(), Arc::new(StopState::new()));
		pending.truncate_header_head(&f.peers, false).unwrap();
		assert_eq!(f.chain.header_head().unwrap(), abandoned);
		status
			.update_status(SyncStatus::ValidatingKernelsHistory {
				headers: 0,
				headers_total: 4,
			})
			.unwrap();
		pending.truncate_header_head(&f.peers, false).unwrap();
		assert_eq!(f.chain.header_head().unwrap(), abandoned);

		f.manager.truncate_header_head(&f.peers, false).unwrap();
		f.manager.sync_request(&f.peers).unwrap();
		assert_eq!(f.chain.head().unwrap(), body);
		assert_eq!(f.chain.header_head().unwrap(), body);
		for block in &f.history {
			assert_eq!(
				f.chain.get_header_by_height(block.header.height).unwrap(),
				block.header
			);
		}
		assert!(f.chain.get_block_header(&abandoned.last_block_h).is_ok());
	}
}

#[test]
fn unsupported_headers_are_truncated_at_startup_before_state_readiness() {
	let mut f = CompactBlockFixture::new(1_934_044);
	let body = f.chain.head().unwrap();
	let block = f.block(&[]);
	f.chain
		.process_block_header(&block.header, Options::NONE)
		.unwrap();
	let abandoned = f.chain.header_head().unwrap();
	assert!(abandoned.height > body.height);

	// A fresh sync session has no peers and has not established state readiness.
	// The ordinary loop must still preserve headers while PIBD is pending.
	let status = Arc::new(NodeSyncStatus::new(false));
	status.update_status(SyncStatus::AwaitingPeers).unwrap();
	let manager = SyncManager::new(f.chain.clone(), status.clone(), Arc::new(StopState::new()));
	assert!(!status.is_state_ready());
	manager.truncate_header_head(&f.peers, false).unwrap();
	assert_eq!(f.chain.header_head().unwrap(), abandoned);

	// Even the startup call must not change headers during active validation.
	status
		.update_status(SyncStatus::ValidatingKernelsHistory {
			headers: 0,
			headers_total: abandoned.height,
		})
		.unwrap();
	manager.truncate_header_head(&f.peers, true).unwrap();
	assert_eq!(f.chain.header_head().unwrap(), abandoned);

	// Before peer discovery/PIBD begins, startup can release the unsupported tip.
	// It changes header selection, preserves bodies and stored headers, and does
	// not authorize ordinary downloads before the state-readiness checks run.
	status.update_status(SyncStatus::AwaitingPeers).unwrap();
	manager.truncate_header_head(&f.peers, true).unwrap();
	assert_eq!(f.chain.header_head().unwrap(), body);
	assert_eq!(f.chain.head().unwrap(), body);
	assert!(!status.is_state_ready());
	assert_eq!(
		f.chain.get_block_header(&abandoned.last_block_h).unwrap(),
		block.header
	);
	for accepted in &f.history {
		assert_eq!(
			f.chain
				.get_header_by_height(accepted.header.height)
				.unwrap(),
			accepted.header
		);
		assert!(f.chain.get_block_for_header(&accepted.header).is_ok());
	}
}

#[test]
fn server_creation_truncates_headers_before_peer_jobs_start() {
	for (context, skip_validation, archive_mode) in [
		(1_934_045, false, false),
		(1_934_046, true, false),
		(1_934_093, false, true),
	] {
		let mut f = CompactBlockFixture::new(context);
		let block = f.block(&[]);
		f.chain
			.process_block_header(&block.header, Options::NONE)
			.unwrap();
		if archive_mode {
			// At genesis a normal node retains its headers for PIBD. Reopen
			// the same database in archive mode to start from the body tip.
			f.chain.reset_chain_head_to_genesis().unwrap();
			assert_eq!(f.chain.head().unwrap().height, 0);
			f.manager.truncate_header_head(&f.peers, true).unwrap();
		}
		let body = f.chain.head().unwrap();
		assert!(f.chain.header_head().unwrap().height > body.height);

		// Force an index rebuild on restart. Its final validation status must
		// be cleared after Chain::init, or startup truncation silently skips work.
		{
			let store = f.chain.get_store_for_tests();
			let batch = store.batch_write().unwrap();
			batch
				.save_kernel_pos(
					&block.kernels()[0].excess,
					mwc_chain::types::KernelPos {
						pos: block.header.kernel_mmr_size,
						height: block.header.height,
					},
				)
				.unwrap();
			batch.commit().unwrap();
		}
		// Close the original chain while retaining its files for a real restart.
		let directory = std::mem::replace(&mut f._chain_dir, TempDir::new().unwrap());
		drop(f);
		let config = crate::ServerConfig {
			db_root: directory.path().to_str().unwrap().into(),
			archive_mode: Some(archive_mode),
			chain_type: global::ChainTypes::AutomatedTesting,
			tor_config: mwc_p2p::TorConfig::no_tor_config(),
			..crate::ServerConfig::default()
		};
		let secp = Secp256k1::with_caps(ContextFlag::Commit).unwrap();
		let server = crate::Server::create_server(
			&secp,
			context,
			config,
			Arc::new(StopState::new()),
			skip_validation,
		)
		.unwrap();

		// No listener, discovery or sync worker has started. Header selection
		// must already match the retained bodies, even when validation is skipped.
		assert!(!server.p2p.is_ready());
		assert_eq!(server.p2p.peers.get_number_connected_peers(), 0);
		assert_eq!(server.sync_state.get_status(), SyncStatus::AwaitingPeers);
		assert_eq!(server.chain.header_head().unwrap(), body);
		assert_eq!(server.chain.head().unwrap(), body);
		{
			let store = server.chain.get_store_for_tests();
			let batch = store.batch_read().unwrap();
			assert_eq!(
				batch.kernel_pos_count().unwrap(),
				batch.head_header().unwrap().kernel_mmr_count().unwrap()
			);
		}
		assert_eq!(
			server.p2p.peers.get_head().unwrap(),
			server.chain.head_header().unwrap()
		);
		// Truncation changes selection, preserving both stored headers and bodies.
		assert_eq!(
			server
				.chain
				.get_block_header(&block.hash(context).unwrap())
				.unwrap(),
			block.header
		);
		assert!(server
			.chain
			.get_block_for_header(&server.chain.head_header().unwrap())
			.is_ok());
		server.stop();
	}
}

#[test]
fn missing_ancestry_is_fetched_while_the_announced_body_is_pending() {
	for (context, full_block) in [(1_934_028, false), (1_934_029, true)] {
		let mut f = CompactBlockFixture::new(context);
		let producer_dir = TempDir::new().unwrap();
		let producer = init_chain(f.context, &f.secp, &producer_dir, Arc::new(NoopAdapter {}));
		for block in &f.history {
			producer
				.process_block(&mut f.secp, block.clone(), Options::NONE, HashSet::new())
				.unwrap();
		}
		let parent = next_block(&producer, &mut f.secp, &f.keychain, &[]);
		producer
			.process_block(&mut f.secp, parent.clone(), Options::NONE, HashSet::new())
			.unwrap();
		let child = next_block(&producer, &mut f.secp, &f.keychain, &[]);
		let (peer, receiver) = mwc_p2p::Peer::connected_for_test(
			f.peer.get_info().clone(),
			f.context,
			f.peers.clone(),
		);
		let peer = Arc::new(peer);
		f.peers.add_connected(peer.clone()).unwrap();
		if full_block {
			assert!(f
				.peers
				.block_received(&mut f.secp, child.clone(), &peer)
				.unwrap());
		} else {
			assert!(f
				.peers
				.header_received(child.header.clone(), &peer)
				.unwrap());
			assert_messages(&receiver, &[Type::GetBlock]);
		}
		assert_eq!(
			peer.get_info().get_height_and_difficulty(),
			(child.header.height, child.header.total_difficulty())
		);
		assert!(receiver.is_empty());
		f.manager.sync_request(&f.peers).unwrap();
		assert_messages(&receiver, &[Type::GetHeaders]);
		f.peers
			.headers_received(&[parent.header.clone(), child.header.clone()], 0, &peer)
			.unwrap();
		f.manager.sync_request(&f.peers).unwrap();
		assert_eq!(
			f.chain.header_head().unwrap().last_block_h,
			child.hash(f.context).unwrap()
		);
		// PeerSync schedules both missing bodies, even when the announcement
		// already triggered a request for the child on this connection.
		f.manager.sync_request(&f.peers).unwrap();
		assert_messages(&receiver, &[Type::GetBlock; 2]);
		assert!(f.peers.block_received(&mut f.secp, parent, &peer).unwrap());
		f.manager.sync_request(&f.peers).unwrap();
		assert_eq!(f.chain.head().unwrap().height, 4);
		assert!(!f
			.chain
			.block_exists(&child.hash(f.context).unwrap())
			.unwrap());
		assert!(!f.peers.is_banned(&peer.get_info().addr).unwrap());
		assert!(f.peers.block_received(&mut f.secp, child, &peer).unwrap());
		f.manager.sync_request(&f.peers).unwrap();
		assert_eq!(f.chain.head().unwrap().height, 5);
	}
}

// At equal work the advertised height stays unchanged. The validated
// header at height 4 still triggers a body request in both cases.
#[test]
fn validated_header_triggers_body_request_even_when_advertised_height_differs() {
	for (context, advertised_height) in [(1_934_050, 1), (1_934_051, 5)] {
		let mut f = CompactBlockFixture::new(context);
		let body = f.chain.head().unwrap();
		let block = f.block(&[]);
		f.chain
			.process_block_header(&block.header, Options::NONE)
			.unwrap();
		let tip = f.chain.header_head().unwrap();
		let mut headers: Vec<_> = f.history.iter().map(|block| block.header.clone()).collect();
		headers.push(block.header.clone());
		let info = PeerInfo {
			live_info: Arc::new(RecursiveRwLock::new(PeerLiveInfo::new(
				tip.total_difficulty,
			))),
			..f.peer.get_info().clone()
		};
		info.update(advertised_height, tip.total_difficulty);
		let (peer, messages) = mwc_p2p::Peer::connected_for_test(info, f.context, f.peers.clone());
		let peer = Arc::new(peer);
		f.peers.add_connected(peer.clone()).unwrap();

		// A fifth NoResponse would disconnect this supplier. A valid response
		// at a different height must not have that effect.
		for _ in 0..4 {
			peer.report_event(mwc_p2p::EventType::NoResponse("earlier timeout".into()));
			f.peers
				.elapse_no_response_merge_interval(&peer.get_info().addr);
		}
		f.manager.sync_request(&f.peers).unwrap();
		assert_messages(&messages, &[Type::GetHeaders]);
		f.peers.headers_received(&headers, 0, &peer).unwrap();
		f.manager.sync_request(&f.peers).unwrap();
		assert_eq!(
			peer.get_info().get_height_and_difficulty(),
			(advertised_height, tip.total_difficulty)
		);
		assert_messages(&messages, &[Type::GetBlock]);
		f.peers.apply_tracker_cleanup();
		assert!(peer.is_connected());
		assert_eq!(
			f.peers.get_peer(&peer.get_info().addr).unwrap().flags,
			mwc_p2p::PeerState::Healthy
		);
		assert_eq!(f.chain.header_head().unwrap(), tip);

		// Once this peer leaves, two outbound tips at the body head allow fallback.
		f.peers.remove_connected(&peer.get_info().addr);
		let (_first, _first_messages) = f.connect_peer_at(3553, Direction::Outbound, body);
		let (_second, _second_messages) = f.connect_peer_at(3554, Direction::Outbound, body);
		f.manager.truncate_header_head(&f.peers, false).unwrap();
		assert_eq!(f.chain.header_head().unwrap(), body);
		assert_eq!(f.chain.head().unwrap(), body);
		assert!(f.chain.get_block_header(&tip.last_block_h).is_ok());
	}
}

#[test]
fn zero_height_peers_cannot_pin_unsupported_headers() {
	for (context, higher_work) in [(1_934_053, false), (1_934_054, true)] {
		let mut f = CompactBlockFixture::new(context);
		let body = f.chain.head().unwrap();
		let block = f.block(&[]);
		f.chain
			.process_block_header(&block.header, Options::NONE)
			.unwrap();
		let tip = f.chain.header_head().unwrap();
		let work = if higher_work {
			(tip.total_difficulty + Difficulty::from_num(100)).unwrap()
		} else {
			tip.total_difficulty
		};
		let info = PeerInfo {
			direction: Direction::Outbound,
			live_info: Arc::new(RecursiveRwLock::new(PeerLiveInfo::new(work))),
			..f.peer.get_info().clone()
		};
		let (peer, messages) = mwc_p2p::Peer::connected_for_test(info, f.context, f.peers.clone());
		let peer = Arc::new(peer);
		f.peers.add_connected(peer.clone()).unwrap();
		for _ in 0..7 {
			// Repeated height-zero advertisements remain ineligible, without
			// creating requests or penalizing a normal handshake's missing height.
			peer.get_info().update(0, work);
			f.manager.sync_request(&f.peers).unwrap();
			assert_eq!(messages.try_iter().count(), 0);
			f.peers.apply_tracker_cleanup();
			assert!(!f.peers.is_banned(&peer.get_info().addr).unwrap());
		}
		// Unknown heights do not count toward the two outbound peers, and their
		// work does not prevent fallback once two known outbound tips exist.
		let (_first, _first_messages) = f.connect_peer_at(3555, Direction::Outbound, body);
		f.manager.truncate_header_head(&f.peers, false).unwrap();
		assert_eq!(f.chain.header_head().unwrap(), tip);
		let (_second, _second_messages) = f.connect_peer_at(3556, Direction::OutboundTor, body);
		f.manager.truncate_header_head(&f.peers, false).unwrap();
		assert_eq!(f.chain.header_head().unwrap(), body);
		assert_eq!(f.chain.head().unwrap(), body);
		assert!(f.chain.get_block_header(&tip.last_block_h).is_ok());
	}
}

#[test]
fn runtime_header_fallback_requires_two_known_outbound_tips() {
	let mut f = CompactBlockFixture::new(1_934_055);
	let body = f.chain.head().unwrap();
	let block = f.block(&[]);
	f.chain
		.process_block_header(&block.header, Options::NONE)
		.unwrap();
	let tip = f.chain.header_head().unwrap();
	let (_inbound_a, _inbound_a_messages) = f.connect_peer_at(3560, Direction::Inbound, tip);
	let (_inbound_b, _inbound_b_messages) = f.connect_peer_at(3561, Direction::Inbound, body);
	f.manager.truncate_header_head(&f.peers, false).unwrap();
	assert_eq!(f.chain.header_head().unwrap(), tip);
	let (_outbound, _outbound_messages) = f.connect_peer_at(3562, Direction::Outbound, body);
	let (_unknown, _unknown_messages) = f.connect_peer_at(
		3563,
		Direction::OutboundTor,
		mwc_chain::Tip { height: 0, ..tip },
	);
	f.manager.truncate_header_head(&f.peers, false).unwrap();
	assert_eq!(f.chain.header_head().unwrap(), tip);

	// One supporting outbound peer vetoes fallback, at equal or greater work.
	let (supporting, _supporting_messages) = f.connect_peer_at(3564, Direction::Outbound, tip);
	let (_second, _second_messages) = f.connect_peer_at(3565, Direction::OutboundTor, body);
	f.manager.truncate_header_head(&f.peers, false).unwrap();
	assert_eq!(f.chain.header_head().unwrap(), tip);
	supporting.get_info().update(
		tip.height + 1,
		(tip.total_difficulty + Difficulty::from_num(1)).unwrap(),
	);
	f.manager.truncate_header_head(&f.peers, false).unwrap();
	assert_eq!(f.chain.header_head().unwrap(), tip);

	// Once it disconnects, the two lower outbound tips permit fallback even
	// though an inbound peer and a height-zero outbound peer claim more work.
	f.peers.remove_connected(&supporting.get_info().addr);
	f.manager.truncate_header_head(&f.peers, false).unwrap();
	assert_eq!(f.chain.header_head().unwrap(), body);
	assert_eq!(f.chain.head().unwrap(), body);
	assert!(f.chain.get_block_header(&tip.last_block_h).is_ok());
}

#[test]
fn zero_height_peer_waits_for_advertisement_before_header_download() {
	let mut f = CompactBlockFixture::new(1_934_052);
	let block = f.block(&[]);
	let tip = mwc_chain::Tip::try_from_header(&block.header).unwrap();
	let info = PeerInfo {
		live_info: Arc::new(RecursiveRwLock::new(PeerLiveInfo::new(
			tip.total_difficulty,
		))),
		..f.peer.get_info().clone()
	};
	let (peer, messages) = mwc_p2p::Peer::connected_for_test(info, f.context, f.peers.clone());
	let peer = Arc::new(peer);
	f.peers.add_connected(peer.clone()).unwrap();
	assert_eq!(
		peer.get_info().get_height_and_difficulty(),
		(0, tip.total_difficulty)
	);
	f.manager.sync_request(&f.peers).unwrap();
	assert_eq!(messages.try_iter().count(), 0);
	// The same height/work update used by Ping/Pong makes this peer eligible.
	peer.get_info().update(tip.height, tip.total_difficulty);
	f.manager.sync_request(&f.peers).unwrap();
	assert_messages(&messages, &[Type::GetHeaders]);
	f.peers
		.headers_received(&[block.header.clone()], 0, &peer)
		.unwrap();
	f.manager.sync_request(&f.peers).unwrap();
	assert_eq!(f.chain.header_head().unwrap(), tip);
	assert_eq!(
		peer.get_info().get_height_and_difficulty(),
		(tip.height, tip.total_difficulty)
	);
	assert_messages(&messages, &[Type::GetBlock]);
	assert!(!f.peers.is_banned(&peer.get_info().addr).unwrap());
}

#[test]
fn header_progress_accepts_short_batches_and_known_duplicate_goals() {
	let mut f = CompactBlockFixture::new(1_934_020);
	let block = f.block(&[]);
	let mut headers: Vec<_> = f.history.iter().map(|block| block.header.clone()).collect();
	headers.push(block.header.clone());
	let last = headers.last().unwrap();
	let mut info = f.peer.get_info().clone();
	info.capabilities |= Capabilities::HEADER_HIST;
	info.update(last.height, last.total_difficulty());
	let (first, first_rx) =
		mwc_p2p::Peer::connected_for_test(info.clone(), f.context, f.peers.clone());
	let first = Arc::new(first);
	f.peers.add_connected(first.clone()).unwrap();
	info.addr = PeerAddr::Ip("127.0.0.1:3522".parse().unwrap());
	let (second, second_rx) = mwc_p2p::Peer::connected_for_test(info, f.context, f.peers.clone());
	let second = Arc::new(second);
	f.peers.add_connected(second.clone()).unwrap();
	f.manager.sync_request(&f.peers).unwrap();
	// One sync pass starts both peers tied for the best advertised work.
	assert_messages(&first_rx, &[Type::GetHeaders]);
	assert_messages(&second_rx, &[Type::GetHeaders]);
	f.manager.sync_request(&f.peers).unwrap();
	assert!(first_rx.is_empty());
	assert!(second_rx.is_empty());
	// The receiver only stages fragments. Both peers return a short,
	// already stored prefix, so the next poll starts their cooldown.
	for peer in [&first, &second] {
		f.peers.headers_received(&headers[..1], 1, peer).unwrap();
		f.manager.sync_request(&f.peers).unwrap();
		f.peers.headers_received(&headers[1..2], 0, peer).unwrap();
	}
	f.manager.sync_request(&f.peers).unwrap();
	assert!(first_rx.is_empty() && second_rx.is_empty());
	std::thread::sleep(Duration::from_millis(500));
	f.manager.sync_request(&f.peers).unwrap();
	for receiver in [&first_rx, &second_rx] {
		assert_messages(receiver, &[Type::GetHeaders]);
	}

	// The second continuation can complete after the first supplier's
	// response has advanced both heads. It must not fetch the same body.
	f.peers.headers_received(&headers[2..], 0, &first).unwrap();
	f.manager.sync_request(&f.peers).unwrap();
	assert_messages(&first_rx, &[Type::GetBlock]);
	assert!(second_rx.is_empty());
	assert!(f
		.peers
		.block_received(&mut f.secp, block.clone(), &first)
		.unwrap());
	f.manager.sync_request(&f.peers).unwrap();
	for receiver in [&first_rx, &second_rx] {
		assert_messages(receiver, &[Type::CompactBlock]);
	}
	f.peers.headers_received(&headers[2..], 0, &second).unwrap();
	f.manager.sync_request(&f.peers).unwrap();
	assert!(first_rx.is_empty() && second_rx.is_empty());
	assert_eq!(
		f.chain.head().unwrap().last_block_h,
		block.hash(f.context).unwrap()
	);
	f.peers.apply_tracker_cleanup();
	assert_eq!(
		f.chain.header_head().unwrap().last_block_h,
		block.hash(f.context).unwrap()
	);
}

#[test]
fn header_download_restarts_after_local_work_overtakes_its_target() {
	let mut f = CompactBlockFixture::new(1_934_026);
	let known: Vec<_> = f.history.iter().map(|block| block.header.clone()).collect();
	let fourth = f.block(&[]);
	let promised = fourth.header.total_difficulty();
	let mut info = f.peer.get_info().clone();
	info.capabilities |= Capabilities::HEADER_HIST;
	info.update(fourth.header.height, promised);
	let (peer, receiver) = mwc_p2p::Peer::connected_for_test(info, f.context, f.peers.clone());
	let peer = Arc::new(peer);
	f.peers.add_connected(peer.clone()).unwrap();
	f.manager.sync_request(&f.peers).unwrap();
	assert_messages(&receiver, &[Type::GetHeaders]);
	// Leave a fragmented response in flight while local work overtakes it.
	f.peers.headers_received(&known[..2], 4, &peer).unwrap();
	f.manager.sync_request(&f.peers).unwrap();
	assert!(receiver.is_empty());

	// Other block arrivals advance our chain past the original advertised target.
	let mut response = vec![known[2].clone(), fourth.header.clone()];
	f.chain
		.process_block(&mut f.secp, fourth, Options::NONE, HashSet::new())
		.unwrap();
	let fifth = f.block(&[]);
	response.push(fifth.header.clone());
	f.chain
		.process_block(&mut f.secp, fifth, Options::NONE, HashSet::new())
		.unwrap();
	assert!(f.chain.header_head().unwrap().total_difficulty > promised);
	let sixth = f.block(&[]);
	response.push(sixth.header.clone());
	// Discard broadcasts caused by locally accepting the two blocks.
	receiver.try_iter().for_each(drop);
	f.manager.sync_request(&f.peers).unwrap();
	assert!(receiver.is_empty());

	// The old task was retired. Its late fragments cannot advance the chain.
	f.peers.headers_received(&response[..2], 2, &peer).unwrap();
	f.manager.sync_request(&f.peers).unwrap();
	assert!(receiver.is_empty());
	f.peers.headers_received(&response[2..], 0, &peer).unwrap();
	assert!(receiver.is_empty());
	f.manager.sync_request(&f.peers).unwrap();
	assert_eq!(f.chain.header_head().unwrap(), f.chain.head().unwrap());
	assert!(receiver.is_empty());

	// Once the supplier advertises more work, request fresh headers from
	// the current body head and accept the new response.
	peer.get_info()
		.update(sixth.header.height, sixth.header.total_difficulty());
	f.manager.sync_request(&f.peers).unwrap();
	assert_messages(&receiver, &[Type::GetHeaders]);
	f.peers
		.headers_received(std::slice::from_ref(&sixth.header), 0, &peer)
		.unwrap();
	f.manager.sync_request(&f.peers).unwrap();
	assert_eq!(
		f.chain.header_head().unwrap().last_block_h,
		sixth.hash(f.context).unwrap()
	);
	// The peer's best validated tip should survive a lower Pong.
	assert_eq!(
		peer.get_info().get_height_and_difficulty(),
		(sixth.header.height, sixth.header.total_difficulty())
	);
	peer.get_info().update(sixth.header.height, promised);
	assert_eq!(
		peer.get_info().get_height_and_difficulty(),
		(sixth.header.height, sixth.header.total_difficulty())
	);
	f.manager.sync_request(&f.peers).unwrap();
	assert_messages(&receiver, &[Type::GetBlock]);
}

#[test]
fn header_continuation_handles_disconnect_and_failed_send_on_the_sync_poll() {
	for (context, disconnected) in [(1_934_024, false), (1_934_025, true)] {
		let f = CompactBlockFixture::new(context);
		let headers: Vec<_> = f.history.iter().map(|block| block.header.clone()).collect();
		let last = headers.last().unwrap();
		let promised = (last.total_difficulty() + Difficulty::from_num(100)).unwrap();
		let mut info = f.peer.get_info().clone();
		info.capabilities |= Capabilities::HEADER_HIST | Capabilities::BLOCK_HIST;
		info.update(last.height + 100, promised);
		let (peer, receiver) = mwc_p2p::Peer::connected_for_test(info, f.context, f.peers.clone());
		let peer = Arc::new(peer);
		f.peers.add_connected(peer.clone()).unwrap();
		f.manager.sync_request(&f.peers).unwrap();
		assert_messages(&receiver, &[Type::GetHeaders]);
		// The receive callback stages the prefix. A disconnect before the
		// next pass retires it, and a closed queue fails only on the next send.
		f.peers.headers_received(&headers[..2], 0, &peer).unwrap();
		if disconnected {
			peer.stop();
		}
		drop(receiver);
		f.manager.sync_request(&f.peers).unwrap();
		if !disconnected {
			assert!(peer.is_connected());
			std::thread::sleep(Duration::from_millis(500));
			f.manager.sync_request(&f.peers).unwrap();
		}
		assert!(!f.peers.is_banned(&peer.get_info().addr).unwrap());
		assert!(!peer.is_connected());
	}
}

#[test]
fn header_progress_advances_on_a_fork_before_it_becomes_head() {
	let mut f = CompactBlockFixture::new(1_934_022);
	let source_dir = TempDir::new().unwrap();
	let source = init_chain(f.context, &f.secp, &source_dir, Arc::new(NoopAdapter {}));
	let keychain = ExtKeychain::from_seed(&f.secp, &[43; 32], false).unwrap();
	let mut fork = Vec::new();
	for _ in 0..4 {
		let block = next_block(&source, &mut f.secp, &keychain, &[]);
		fork.push(block.header.clone());
		source
			.process_block(&mut f.secp, block, Options::NONE, HashSet::new())
			.unwrap();
	}
	let main_head = f.chain.header_head().unwrap();
	// A fork can add new headers without changing the selected head.
	assert!(!f.chain.sync_block_headers(&[], Options::NONE).unwrap());
	assert!(f
		.chain
		.sync_block_headers(&fork[..2], Options::NONE)
		.unwrap());
	assert_eq!(f.chain.header_head().unwrap(), main_head);
	let fork_tip = mwc_chain::Tip::try_from_header(&fork[1]).unwrap();
	let locator = f.chain.get_locator_hashes(fork_tip, &[2, 1, 0]).unwrap();
	assert_eq!(
		locator,
		vec![
			fork[1].hash(f.context).unwrap(),
			fork[0].hash(f.context).unwrap(),
			fork[0].prev_hash
		]
	);
	assert_eq!(f.chain.header_head().unwrap(), main_head);

	// A known prefix still supplies the next locator after the per-peer delay.
	let mut info = f.peer.get_info().clone();
	info.capabilities |= Capabilities::HEADER_HIST;
	info.update(fork[3].height, fork[3].total_difficulty());
	let (supplier, messages) = mwc_p2p::Peer::connected_for_test(info, f.context, f.peers.clone());
	let supplier = Arc::new(supplier);
	f.peers.add_connected(supplier.clone()).unwrap();
	f.manager.sync_request(&f.peers).unwrap();
	assert_messages(&messages, &[Type::GetHeaders]);
	let main_prefix = [f.history[0].header.clone(), f.history[1].header.clone()];
	f.peers
		.headers_received(&main_prefix, 0, &supplier)
		.unwrap();
	f.manager.sync_request(&f.peers).unwrap();
	assert!(matches!(
		messages.recv_timeout(std::time::Duration::from_millis(500)),
		Err(mwc_crates::crossbeam::channel::RecvTimeoutError::Timeout)
	));
	f.manager.sync_request(&f.peers).unwrap();
	assert_messages(&messages, &[Type::GetHeaders]);

	// The fork header is also known, but its missing body is requested immediately.
	f.peers.headers_received(&fork[..1], 0, &supplier).unwrap();
	f.manager.sync_request(&f.peers).unwrap();
	assert_messages(&messages, &[Type::GetBlock]);

	// Replaying the fork adds nothing. A mixed batch with one new header
	// returns true even though equal work leaves the main head unchanged.
	assert!(!f
		.chain
		.sync_block_headers(&fork[..2], Options::NONE)
		.unwrap());
	assert!(f
		.chain
		.sync_block_headers(&fork[1..3], Options::NONE)
		.unwrap());
	assert_eq!(
		f.chain
			.get_block_header(&fork[2].hash(f.context).unwrap())
			.unwrap(),
		fork[2]
	);
	assert_eq!(f.chain.header_head().unwrap(), main_head);

	let last_hash = fork[3].hash(f.context).unwrap();
	let mut invalid = fork[3].clone();
	invalid.timestamp = fork[2].timestamp;
	assert!(f
		.chain
		.sync_block_headers(&[invalid], Options::NONE)
		.is_err());
	assert!(f
		.chain
		.get_block_header(&last_hash)
		.unwrap_err()
		.is_not_found());
	assert_eq!(f.chain.header_head().unwrap(), main_head);

	// The final batch wins by work.
	assert!(f
		.chain
		.sync_block_headers(&fork[3..], Options::NONE)
		.unwrap());
	assert_eq!(f.chain.header_head().unwrap().last_block_h, last_hash);
	// Repeating the selected tip also adds nothing.
	assert!(!f
		.chain
		.sync_block_headers(&fork[3..], Options::NONE)
		.unwrap());
}

#[test]
fn reconnect_retires_old_header_requests_and_timeouts_through_the_adapter() {
	let f = CompactBlockFixture::new(1_934_080);
	let headers: Vec<_> = f.history.iter().map(|block| block.header.clone()).collect();
	let last = headers.last().unwrap();
	let promised = (last.total_difficulty() + Difficulty::from_num(100)).unwrap();
	let info = PeerInfo {
		capabilities: Capabilities::HEADER_HIST
			| Capabilities::BLOCK_HIST
			| Capabilities::BLOCK_EXTRA,
		live_info: Arc::new(RecursiveRwLock::new(PeerLiveInfo::new(promised))),
		..f.peer.get_info().clone()
	};
	info.update(last.height + 100, promised);
	let (peer, messages) = mwc_p2p::Peer::connected_for_test(info, f.context, f.peers.clone());
	let peer = Arc::new(peer);
	f.peers.add_connected(peer.clone()).unwrap();
	// Leave four timeouts and one pending download on the original connection.
	for _ in 0..4 {
		f.peers
			.elapse_no_response_merge_interval(&peer.get_info().addr);
		peer.report_event(mwc_p2p::EventType::NoResponse("header timeout".into()));
	}
	f.peers.apply_tracker_cleanup();
	assert!(peer.is_connected());
	f.manager.sync_request(&f.peers).unwrap();
	assert_messages(&messages, &[Type::GetHeaders]);
	peer.stop();
	f.peers.remove_connected(&peer.get_info().addr);
	let info = PeerInfo {
		live_info: Arc::new(RecursiveRwLock::new(PeerLiveInfo::new(promised))),
		..peer.get_info().clone()
	};
	let (replacement, messages) =
		mwc_p2p::Peer::connected_for_test(info, f.context, f.peers.clone());
	let replacement = Arc::new(replacement);
	f.peers.add_connected(replacement.clone()).unwrap();
	// A late reply for the old request must not trigger a continuation on the new connection.
	f.peers
		.headers_received(&headers[..2], 0, &replacement)
		.unwrap();
	assert!(messages.is_empty());
	f.manager.sync_request(&f.peers).unwrap();
	assert!(messages.is_empty());
	replacement.get_info().update(last.height + 100, promised);
	// A fresh request must be sent even though the old one never completed.
	// The first timeout here would disconnect the peer if the old four persisted.
	f.manager.sync_request(&f.peers).unwrap();
	assert_messages(&messages, &[Type::GetHeaders]);
	replacement.report_event(mwc_p2p::EventType::NoResponse("new timeout".into()));
	f.peers.apply_tracker_cleanup();
	assert!(!f.peers.is_banned(&replacement.get_info().addr).unwrap());
	assert!(replacement.is_connected());
}

#[test]
fn replies_ending_at_our_header_head_delay_the_next_request_without_a_fine() {
	let f = CompactBlockFixture::new(1_934_021);
	let headers: Vec<_> = f.history.iter().map(|block| block.header.clone()).collect();
	let last = headers.last().unwrap();
	let promised = (last.total_difficulty() + Difficulty::from_num(100)).unwrap();
	let mut info = f.peer.get_info().clone();
	info.capabilities |= Capabilities::HEADER_HIST | Capabilities::BLOCK_HIST;
	info.update(last.height + 100, promised);
	let (peer, receiver) = mwc_p2p::Peer::connected_for_test(info, f.context, f.peers.clone());
	let peer = Arc::new(peer);
	f.peers.add_connected(peer.clone()).unwrap();
	// Repeat beyond the no-response threshold, with a separate scoring interval
	// per reply. The sync poll delays each retry without fining the supplier.
	f.manager.sync_request(&f.peers).unwrap();
	for attempt in 0..6 {
		f.peers
			.elapse_no_response_merge_interval(&peer.get_info().addr);
		assert_messages(&receiver, &[Type::GetHeaders]);
		f.peers.headers_received(&headers, 0, &peer).unwrap();
		f.manager.sync_request(&f.peers).unwrap();
		assert!(receiver.is_empty());
		if attempt < 5 {
			std::thread::sleep(Duration::from_millis(500));
			f.manager.sync_request(&f.peers).unwrap();
		}
		f.peers.apply_tracker_cleanup();
		assert_eq!(
			f.peers.get_peer(&peer.get_info().addr).unwrap().flags,
			mwc_p2p::PeerState::Healthy
		);
		assert!(peer.is_connected());
	}
}

// Workflow: mine height 4 with one proof, put the other proof in the receiver's
// pool, and deliver the compact block twice. Then deliver an incorrect full
// body from another peer and the correct full body from the original sender.
// Expected: reconstruction queues a full-block request without accepting the
// guessed body or banning the sender; the repeat is suppressed by the cooldown.
// Only the peer supplying the incorrect full body is banned. The correct full
// response advances the chain from height 3 to 4.
#[test]
fn compact_proof_variant_requests_full_block_without_banning_sender() {
	let mut f = CompactBlockFixture::new(1_934_001);
	let (mined, local) = f.proof_variants();
	let block = f.block(&[mined]);
	let compact = CompactBlock::from(block.clone()).unwrap();
	let hash = compact.hash(f.context).unwrap();
	let hydrated = core::Block::hydrate_from(compact.clone(), &[local.clone()]).unwrap();
	// The old stateless precheck succeeds; only complete chain validation finds
	// that our pool's proof differs from the one committed by the mined header.
	hydrated
		.validate(
			f.context,
			&f.chain.head_header().unwrap().total_kernel_offset,
			&mut f.secp,
		)
		.unwrap();
	f.add_transaction(local);
	assert!(f
		.peers
		.compact_block_received(&mut f.secp, compact.clone(), &f.peer)
		.unwrap());
	assert_eq!(f.chain.head().unwrap().height, 3);
	assert!(!f.peers.is_banned(&f.peer.get_info().addr).unwrap());
	assert_messages(&f.peer_messages, &[Type::GetBlock]);
	// An immediate repeat must not start another reconstruction attempt. Its
	// cached completion timestamp must remain unchanged throughout the cooldown.
	let finished = f.adapter.compact_block_reconstruction_cache.read()[&hash];
	assert!(f
		.peers
		.compact_block_received(&mut f.secp, compact, &f.peer)
		.unwrap());
	assert_eq!(
		f.adapter.compact_block_reconstruction_cache.read()[&hash],
		finished
	);

	// Suppression applies only to reconstructed guesses. A different peer that
	// actually supplies this incorrect full body must still be penalized.
	let mut bad_peer = f.peer.get_info().clone();
	bad_peer.addr = PeerAddr::Ip("127.0.0.2:3414".parse().unwrap());
	let (bad_peer, _messages) =
		mwc_p2p::Peer::connected_for_test(bad_peer, f.context, f.peers.clone());
	let bad_peer = Arc::new(bad_peer);
	assert!(!f
		.peers
		.block_received(&mut f.secp, hydrated, &bad_peer)
		.unwrap());
	assert!(f.peers.is_banned(&bad_peer.get_info().addr).unwrap());
	// Complete the fallback with the exact mined body. The earlier failed local
	// guess must not prevent acceptance or leave the honest sender banned.
	assert!(f.peers.block_received(&mut f.secp, block, &f.peer).unwrap());
	assert_eq!(f.chain.head().unwrap().height, 4);
	assert!(!f.peers.is_banned(&f.peer.get_info().addr).unwrap());
}

// Workflow: mine height 4 and place that exact transaction, including its proof,
// in the receiver's pool before delivering the compact block.
// Expected: reconstruction passes full chain validation, advances the head to
// height 4, relays a compact block to an observer, and neither queues a full-block
// request nor bans the sender. A duplicate must not produce another relay.
#[test]
fn compact_matching_transaction_is_accepted_without_full_block_request() {
	let mut f = CompactBlockFixture::new(1_934_002);
	let (tx, _) = f.proof_variants();
	let block = f.block(&[tx.clone()]);
	let compact = CompactBlock::from(block).unwrap();
	f.add_transaction(tx);
	let mut observer_info = f.peer.get_info().clone();
	observer_info.addr = PeerAddr::Ip("127.0.0.2:3432".parse().unwrap());
	let (observer, broadcasts) =
		mwc_p2p::Peer::connected_for_test(observer_info, f.context, f.peers.clone());
	f.peers.add_connected(Arc::new(observer)).unwrap();
	assert!(f
		.peers
		.compact_block_received(&mut f.secp, compact.clone(), &f.peer)
		.unwrap());
	assert_eq!(f.chain.head().unwrap().height, 4);
	assert_messages(&broadcasts, &[Type::CompactBlock]);
	assert!(f
		.peers
		.compact_block_received(&mut f.secp, compact, &f.peer)
		.unwrap());
	assert_eq!(broadcasts.try_iter().count(), 0);
	assert!(f.peer_messages.is_empty());
	assert!(!f.peers.is_banned(&f.peer.get_info().addr).unwrap());
}

#[test]
fn a_batch_relays_only_its_final_body_head() {
	// Learn two headers before their bodies, then receive the child first.
	// Buffering sends nothing. Applying both blocks in one commit announces
	// only the child.
	let mut f = CompactBlockFixture::new(1_934_033);
	let producer_dir = TempDir::new().unwrap();
	let producer = init_chain(f.context, &f.secp, &producer_dir, Arc::new(NoopAdapter {}));
	for block in &f.history {
		producer
			.process_block(&mut f.secp, block.clone(), Options::NONE, HashSet::new())
			.unwrap();
	}
	let parent = next_block(&producer, &mut f.secp, &f.keychain, &[]);
	producer
		.process_block(&mut f.secp, parent.clone(), Options::NONE, HashSet::new())
		.unwrap();
	let child = next_block(&producer, &mut f.secp, &f.keychain, &[]);
	for block in [&parent, &child] {
		f.chain
			.process_block_header(&block.header, Options::NONE)
			.unwrap();
	}
	f.peer
		.get_info()
		.update(child.header.height, child.header.total_difficulty());
	let messages = f.request_missing_bodies(&[parent.header.clone(), child.header.clone()]);
	assert_messages(&messages, &[Type::GetBlock; 2]);
	assert!(f
		.peers
		.block_received(&mut f.secp, child.clone(), &f.peer)
		.unwrap());
	assert_eq!(messages.try_iter().count(), 0);
	assert!(f
		.peers
		.block_received(&mut f.secp, parent, &f.peer)
		.unwrap());
	f.manager.sync_request(&f.peers).unwrap();
	assert_eq!(
		f.chain.head().unwrap().last_block_h,
		child.hash(f.context).unwrap()
	);
	assert_messages(&messages, &[Type::CompactBlock]);
}

#[test]
fn initial_body_sync_suppresses_broadcasts_until_following_the_tip() {
	// Apply a historical block during catch-up. Its body must advance the
	// chain silently. Once running, the next commit should be announced.
	let mut f = CompactBlockFixture::new(1_934_092);
	let head = f.chain.head().unwrap();
	let (_observer, messages) = f.connect_peer_at(3594, Direction::Outbound, head);
	f.adapter
		.sync_state
		.update_status(SyncStatus::AwaitingPeers)
		.unwrap();
	f.adapter
		.sync_state
		.update_status(SyncStatus::BodySync {
			archive_height: head.height,
			current_height: head.height,
			highest_height: head.height + 100,
		})
		.unwrap();
	let block = f.block(&[]);
	f.chain
		.process_block(&mut f.secp, block, Options::NONE, HashSet::new())
		.unwrap();
	assert_eq!(f.chain.head().unwrap().height, head.height + 1);
	assert!(messages.is_empty());

	f.adapter
		.sync_state
		.update_status(SyncStatus::NoSync)
		.unwrap();
	let next = f.block(&[]);
	f.chain
		.process_block(&mut f.secp, next, Options::NONE, HashSet::new())
		.unwrap();
	assert_messages(&messages, &[Type::CompactBlock]);
}

#[test]
fn higher_work_announcement_requests_the_body_before_pong() {
	for (context, ahead) in [(1_934_081, false), (1_934_082, true)] {
		let mut f = CompactBlockFixture::new(context);
		let block = f.block(&[]);
		let handshake_work = if ahead {
			(block.header.total_difficulty() + Difficulty::from_num(100)).unwrap()
		} else {
			block.header.total_difficulty()
		};
		let info = PeerInfo {
			live_info: Arc::new(RecursiveRwLock::new(PeerLiveInfo::new(handshake_work))),
			..f.peer.get_info().clone()
		};
		let (peer, messages) = mwc_p2p::Peer::connected_for_test(info, context, f.peers.clone());
		let peer = Arc::new(peer);
		f.peers.add_connected(peer.clone()).unwrap();
		assert!(!peer.get_info().has_known_tip());
		// Normal propagation is allowed before a Ping/Pong supplies the height.
		assert!(f
			.peers
			.header_received(block.header.clone(), &peer)
			.unwrap());
		let hash = block.hash(context).unwrap();
		assert_eq!(f.chain.header_head().unwrap().last_block_h, hash);
		assert_eq!(peer.get_info().has_known_tip(), !ahead);
		if ahead {
			// The header supplies a block hash even when it cannot supply the
			// height corresponding to the greater handshake work.
			assert_eq!(
				peer.get_info().get_height_and_difficulty(),
				(0, handshake_work)
			);
		}
		assert_messages(&messages, &[Type::GetBlock]);
		f.peers.apply_tracker_cleanup();
		assert!(!f.peers.is_banned(&peer.get_info().addr).unwrap());
	}
}

#[test]
fn request_the_missing_block_from_each_announcing_peer() {
	// The first peer withholds the body. Its duplicate announcement should
	// not prevent a second peer from supplying the same block.
	let mut f = CompactBlockFixture::new(1_934_091);
	let block = f.block(&[]);
	let head = f.chain.head().unwrap();
	let (first, first_messages) = f.connect_peer_at(3591, Direction::Outbound, head);
	let (second, second_messages) = f.connect_peer_at(3592, Direction::Inbound, head);
	for peer in [&first, &first, &second] {
		assert!(f.peers.header_received(block.header.clone(), peer).unwrap());
	}
	assert_messages(&first_messages, &[Type::GetBlock]);
	assert_messages(&second_messages, &[Type::GetBlock]);
	assert!(f
		.peers
		.block_received(&mut f.secp, block.clone(), &second)
		.unwrap());
	assert_eq!(
		f.chain.head().unwrap().last_block_h,
		block.hash(f.context).unwrap()
	);

	// After a body rewind the block has more work than our head, but its
	// body is still stored. A new announcer should receive no request.
	let parent = f.chain.get_block_header(&head.last_block_h).unwrap();
	assert!(f
		.chain
		.reset_chain_head(&f.secp, &parent, mwc_chain::ChainHeadReset::Body)
		.unwrap());
	assert!(f
		.chain
		.block_exists(&block.hash(f.context).unwrap())
		.unwrap());
	let (third, messages) = f.connect_peer_at(3593, Direction::Outbound, head);
	assert!(f.peers.header_received(block.header, &third).unwrap());
	assert!(messages.is_empty());
}

#[test]
fn abandoned_header_fork_does_not_block_body_tip_announcements() {
	// Select a stronger fork without its bodies. A peer on our body branch
	// announces the next block twice. Request it once and relay it on acceptance.
	let mut f = CompactBlockFixture::new(1_934_090);
	let block = f.block(&[]);
	let dir = TempDir::new().unwrap();
	let fork = init_chain(f.context, &f.secp, &dir, Arc::new(NoopAdapter {}));
	let keys = ExtKeychain::from_seed(&f.secp, &[44; 32], false).unwrap();
	for _ in 0..5 {
		let other = next_block(&fork, &mut f.secp, &keys, &[]);
		fork.process_block(&mut f.secp, other.clone(), Options::NONE, HashSet::new())
			.unwrap();
		f.chain
			.process_block_header(&other.header, Options::NONE)
			.unwrap();
	}
	let abandoned = f.chain.header_head().unwrap();
	assert!(abandoned.total_difficulty > block.header.total_difficulty());
	let (peer, messages) = f.connect_peer_at(3590, Direction::Outbound, f.chain.head().unwrap());
	for _ in 0..2 {
		assert!(f
			.peers
			.header_received(block.header.clone(), &peer)
			.unwrap());
	}
	assert_messages(&messages, &[Type::GetBlock]);
	let hash = block.hash(f.context).unwrap();
	assert!(f.peers.block_received(&mut f.secp, block, &peer).unwrap());
	assert_eq!(f.chain.head().unwrap().last_block_h, hash);
	assert_eq!(f.chain.header_head().unwrap(), abandoned);
	assert_messages(&messages, &[Type::CompactBlock]);
}

#[test]
fn consecutive_header_announcements_request_both_bodies_before_the_parent_arrives() {
	// The parent body is still pending when the second peer announces the
	// child. Both peers should receive a request without waiting for PeerSync.
	let mut f = CompactBlockFixture::new(1_934_035);
	let producer_dir = TempDir::new().unwrap();
	let producer = init_chain(f.context, &f.secp, &producer_dir, Arc::new(NoopAdapter {}));
	for block in &f.history {
		producer
			.process_block(&mut f.secp, block.clone(), Options::NONE, HashSet::new())
			.unwrap();
	}
	let parent = next_block(&producer, &mut f.secp, &f.keychain, &[]);
	producer
		.process_block(&mut f.secp, parent.clone(), Options::NONE, HashSet::new())
		.unwrap();
	let child = next_block(&producer, &mut f.secp, &f.keychain, &[]);
	let head = f.chain.head().unwrap();
	let (first, first_messages) = f.connect_peer_at(3434, Direction::Inbound, head);
	let (second, second_messages) = f.connect_peer_at(3435, Direction::Inbound, head);
	assert!(f
		.peers
		.header_received(parent.header.clone(), &first)
		.unwrap());
	assert_messages(&first_messages, &[Type::GetBlock]);
	// An unsolicited Headers page cannot start a download.
	f.peers
		.headers_received(std::slice::from_ref(&child.header), 0, &second)
		.unwrap();
	assert!(second_messages.is_empty());
	assert!(f
		.peers
		.header_received(child.header.clone(), &second)
		.unwrap());
	assert_messages(&second_messages, &[Type::GetBlock]);
	assert_eq!(f.chain.header_head().unwrap().height, child.header.height);
	assert_eq!(
		second.get_info().get_height_and_difficulty(),
		(child.header.height, child.header.total_difficulty())
	);
	assert!(!f.manager.receive_block(&parent, &first).unwrap());
	assert!(f.peers.block_received(&mut f.secp, parent, &first).unwrap());
	// Separate commits each advance the body head. Knowing the child's
	// header must not delay the parent's broadcast.
	for messages in [&first_messages, &second_messages] {
		assert_messages(messages, &[Type::CompactBlock]);
	}
	assert!(f
		.peers
		.block_received(&mut f.secp, child.clone(), &second)
		.unwrap());
	assert_eq!(f.chain.head().unwrap(), f.chain.header_head().unwrap());
	assert_eq!(
		f.chain.head().unwrap().last_block_h,
		child.hash(f.context).unwrap()
	);
	for messages in [&first_messages, &second_messages] {
		assert_messages(messages, &[Type::CompactBlock]);
	}
	assert!(!f.peers.is_banned(&second.get_info().addr).unwrap());
}

#[test]
fn reorg_bodies_relay_only_when_the_new_branch_wins_by_work() {
	// Select a four-block fork while the body head stays on the old three-block
	// branch. Only the fourth block wins by work and triggers a relay.
	let mut f = CompactBlockFixture::new(1_934_036);
	let old_head = f.chain.head().unwrap();
	let source_dir = TempDir::new().unwrap();
	let source = init_chain(f.context, &f.secp, &source_dir, Arc::new(NoopAdapter {}));
	let keychain = ExtKeychain::from_seed(&f.secp, &[44; 32], false).unwrap();
	let mut fork = Vec::new();
	for _ in 0..4 {
		let block = next_block(&source, &mut f.secp, &keychain, &[]);
		source
			.process_block(&mut f.secp, block.clone(), Options::NONE, HashSet::new())
			.unwrap();
		f.chain
			.process_block_header(&block.header, Options::NONE)
			.unwrap();
		fork.push(block);
	}
	let target = f.chain.header_head().unwrap();
	f.peer
		.get_info()
		.update(target.height, target.total_difficulty);
	let headers: Vec<_> = fork.iter().map(|block| block.header.clone()).collect();
	let messages = f.request_missing_bodies(&headers);
	// Without a latency sample PeerSync starts with three slots, subject to the CPU cap.
	let limit = f
		.chain
		.get_pibd_params()
		.get_blocks_request_per_peer()
		.min(3);
	for batch in fork.chunks(limit) {
		assert_eq!(f.chain.head().unwrap(), old_head);
		assert_messages(&messages, &vec![Type::GetBlock; batch.len()]);
		for block in batch {
			assert!(f
				.peers
				.block_received(&mut f.secp, block.clone(), &f.peer)
				.unwrap());
		}
		assert!(messages.is_empty());
		f.manager.sync_request(&f.peers).unwrap();
	}
	assert_eq!(f.chain.head().unwrap(), target);
	assert_messages(&messages, &[Type::CompactBlock]);
}

#[test]
fn unsolicited_headers_and_blocks_wait_for_snapshot_validation() {
	// Deliver both header message formats and a full/compact body while snapshot
	// validation is active. None may move either head or send a body request.
	// After validation, the same header must schedule its body normally.
	let mut f = CompactBlockFixture::new(1_934_037);
	let block = f.block(&[]);
	let old_head = f.chain.header_head().unwrap();
	let (peer, messages) =
		mwc_p2p::Peer::connected_for_test(f.peer.get_info().clone(), f.context, f.peers.clone());
	let peer = Arc::new(peer);
	f.peers.add_connected(peer.clone()).unwrap();
	f.adapter.sync_state.reset().unwrap();
	f.adapter
		.sync_state
		.update_status(SyncStatus::ValidatingKernelsHistory {
			headers: 0,
			headers_total: old_head.height,
		})
		.unwrap();
	assert!(f
		.peers
		.header_received(block.header.clone(), &peer)
		.unwrap());
	f.peers
		.headers_received(&[block.header.clone()], 0, &peer)
		.unwrap();
	assert!(f
		.peers
		.block_received(&mut f.secp, block.clone(), &peer)
		.unwrap());
	assert!(f
		.peers
		.compact_block_received(
			&mut f.secp,
			CompactBlock::from(block.clone()).unwrap(),
			&peer
		)
		.unwrap());
	assert_eq!(f.chain.head().unwrap(), old_head);
	assert_eq!(f.chain.header_head().unwrap(), old_head);
	assert_eq!(messages.try_iter().count(), 0);
	f.adapter
		.sync_state
		.update_status(SyncStatus::NoSync)
		.unwrap();
	assert!(f
		.peers
		.header_received(block.header.clone(), &peer)
		.unwrap());
	assert_messages(&messages, &[Type::GetBlock]);
}

#[test]
fn accepted_fork_does_not_relay_while_existing_heads_match() {
	// Mine two competing children of the same parent. Relay the winning child,
	// then accept the equal-work fork: unchanged matching heads must not cause
	// that unrelated fork block to be announced.
	let mut f = CompactBlockFixture::new(1_934_034);
	let block = f.block(&[]);
	let fork_keychain = ExtKeychain::from_seed(&f.secp, &[43; 32], false).unwrap();
	let fork = next_block(&f.chain, &mut f.secp, &fork_keychain, &[]);
	assert_eq!(
		block.header.total_difficulty(),
		fork.header.total_difficulty()
	);
	assert_ne!(
		block.hash(f.context).unwrap(),
		fork.hash(f.context).unwrap()
	);
	let (observer, messages) =
		mwc_p2p::Peer::connected_for_test(f.peer.get_info().clone(), f.context, f.peers.clone());
	f.peers.add_connected(Arc::new(observer)).unwrap();
	f.chain
		.process_block(&mut f.secp, block.clone(), Options::MINE, HashSet::new())
		.unwrap();
	assert_messages(&messages, &[Type::CompactBlock]);
	// The competing body is missing, but equal work does not warrant a request.
	assert!(f
		.peers
		.header_received(fork.header.clone(), &f.peer)
		.unwrap());
	assert!(f.peer_messages.is_empty());
	assert!(f
		.peers
		.block_received(&mut f.secp, fork.clone(), &f.peer)
		.unwrap());
	assert!(!f
		.chain
		.block_exists(&fork.hash(f.context).unwrap())
		.unwrap());
	assert_eq!(messages.try_iter().count(), 0);
	// Exercise the chain callback directly: unsolicited fork bodies are now
	// ignored by network admission when they do not extend the current head.
	f.chain
		.process_block(&mut f.secp, fork.clone(), Options::NONE, HashSet::new())
		.unwrap();
	assert!(f
		.chain
		.block_exists(&fork.hash(f.context).unwrap())
		.unwrap());
	assert_eq!(
		f.chain.head().unwrap().last_block_h,
		block.hash(f.context).unwrap()
	);
	assert_eq!(f.chain.head().unwrap(), f.chain.header_head().unwrap());
	assert_eq!(messages.try_iter().count(), 0);
}

// Workflow: a second chain shares blocks 1..3 and produces parent 4 and child 5.
// The child announcement cannot advance without the parent. Sync then requests
// both bodies explicitly and buffers the full child until the parent arrives.
#[test]
fn compact_missing_parent_waits_for_requested_bodies() {
	let mut f = CompactBlockFixture::new(1_934_003);
	let (mined, local) = f.proof_variants();
	let producer_dir = TempDir::new().unwrap();
	let producer = init_chain(f.context, &f.secp, &producer_dir, Arc::new(NoopAdapter {}));
	for block in &f.history {
		producer
			.process_block(&mut f.secp, block.clone(), Options::NONE, HashSet::new())
			.unwrap();
	}
	let parent = next_block(&producer, &mut f.secp, &f.keychain, &[]);
	producer
		.process_block(&mut f.secp, parent.clone(), Options::NONE, HashSet::new())
		.unwrap();
	let child = next_block(&producer, &mut f.secp, &f.keychain, &[mined]);
	let compact = CompactBlock::from(child.clone()).unwrap();
	let hash = compact.hash(f.context).unwrap();
	// The child header is valid, but the body cannot extend the current head.
	f.chain
		.process_block_header(&parent.header, Options::NONE)
		.unwrap();
	f.add_transaction(local);
	assert!(f
		.peers
		.compact_block_received(&mut f.secp, compact, &f.peer)
		.unwrap());
	assert!(!f.chain.block_exists(&hash).unwrap());
	assert!(f.peer_messages.is_empty());
	let requests = f.request_missing_bodies(&[parent.header.clone(), child.header.clone()]);
	assert_messages(&requests, &[Type::GetBlock; 2]);
	assert!(!f.peers.is_banned(&f.peer.get_info().addr).unwrap());

	// The requested full response stays in its task until the parent arrives.
	// It must not be applied early or inherit the failed local reconstruction.
	assert!(f.peers.block_received(&mut f.secp, child, &f.peer).unwrap());
	assert!(!f.chain.block_exists(&hash).unwrap());
	assert_eq!(f.chain.head().unwrap().height, 3);
	// The sync poll applies both bodies in order.
	assert!(f
		.peers
		.block_received(&mut f.secp, parent, &f.peer)
		.unwrap());
	f.manager.sync_request(&f.peers).unwrap();
	assert_eq!(f.chain.head().unwrap().height, 5);
	assert!(!f.peers.is_banned(&f.peer.get_info().addr).unwrap());
}

#[test]
fn compact_announcement_cannot_replace_requested_full_body() {
	// The compact child uses a different local proof. Only the requested
	// full body may enter the sync task, even if the child arrives first.
	let mut f = CompactBlockFixture::new(1_934_038);
	let (mined, local) = f.proof_variants();
	let source_dir = TempDir::new().unwrap();
	let source = init_chain(f.context, &f.secp, &source_dir, Arc::new(NoopAdapter {}));
	for block in &f.history {
		source
			.process_block(&mut f.secp, block.clone(), Options::NONE, HashSet::new())
			.unwrap();
	}
	let parent = next_block(&source, &mut f.secp, &f.keychain, &[]);
	source
		.process_block(&mut f.secp, parent.clone(), Options::NONE, HashSet::new())
		.unwrap();
	let child = next_block(&source, &mut f.secp, &f.keychain, &[mined]);
	f.chain
		.process_block_header(&parent.header, Options::NONE)
		.unwrap();
	f.peer
		.get_info()
		.update(child.header.height, child.header.total_difficulty());
	let messages = f.request_missing_bodies(&[parent.header.clone(), child.header.clone()]);
	assert_messages(&messages, &[Type::GetBlock; 2]);
	f.add_transaction(local);
	assert!(f
		.peers
		.compact_block_received(
			&mut f.secp,
			CompactBlock::from(child.clone()).unwrap(),
			&f.peer
		)
		.unwrap());
	assert_eq!(f.chain.head().unwrap().height, 3);
	assert!(messages.is_empty());
	assert!(f
		.peers
		.block_received(&mut f.secp, child.clone(), &f.peer)
		.unwrap());
	assert!(f
		.peers
		.block_received(&mut f.secp, parent, &f.peer)
		.unwrap());
	f.manager.sync_request(&f.peers).unwrap();
	assert_eq!(
		f.chain.head().unwrap().last_block_h,
		child.hash(f.context).unwrap()
	);
	assert!(!f.peers.is_banned(&f.peer.get_info().addr).unwrap());
	assert_messages(&messages, &[Type::CompactBlock]);
}

#[test]
fn deferred_bad_block_bans_only_its_supplier() {
	for (context, count) in [(1_934_122, 1), (1_934_123, 2)] {
		let mut f = CompactBlockFixture::new(context);
		// Reuse the mined headers and request their bodies again from genesis.
		f.chain.reset_chain_head_to_genesis().unwrap();
		let blocks = &f.history[..count];
		let headers: Vec<_> = blocks.iter().map(|b| b.header.clone()).collect();
		let tip = mwc_chain::Tip::try_from_header(headers.last().unwrap()).unwrap();
		f.peer.get_info().update(tip.height, tip.total_difficulty);
		let messages = f.request_missing_bodies(&headers);
		assert_messages(&messages, &vec![Type::GetBlock; count]);
		let (other, requests) = f.connect_peer_at(3595, Direction::Outbound, tip);

		// Only the final body is invalid. Receipt succeeds before validation.
		for mut block in blocks.iter().cloned() {
			if block.header.height == tip.height {
				block.body.outputs[0].proof.proof[0] ^= 1;
			}
			assert!(f.peers.block_received(&mut f.secp, block, &f.peer).unwrap());
		}
		let addr = &f.peer.get_info().addr;
		assert!(!f.peers.is_banned(addr).unwrap());
		f.manager.sync_request(&f.peers).unwrap();
		assert_eq!(f.chain.head().unwrap().height, 0);
		assert!(f.peers.is_banned(addr).unwrap());
		assert_eq!(
			f.peers.get_peer(addr).unwrap().ban_reason,
			mwc_p2p::ReasonForBan::BadBlock
		);
		assert!(!f.peers.is_known(addr));

		// The same poll should start the replacement download.
		assert_messages(&requests, &[Type::GetHeaders]);
		f.peers.headers_received(&headers, 0, &other).unwrap();
		f.manager.sync_request(&f.peers).unwrap();
		assert_messages(&requests, &vec![Type::GetBlock; count]);
		for block in blocks.iter().cloned() {
			assert!(f.peers.block_received(&mut f.secp, block, &other).unwrap());
		}
		f.manager.sync_request(&f.peers).unwrap();
		assert_eq!(f.chain.head().unwrap(), tip);
		assert!(!f.peers.is_banned(&other.get_info().addr).unwrap());
	}
}

#[test]
fn deferred_block_does_not_penalize_supplier_when_local_chain_changes() {
	for (context, reset) in [(1_934_124, true), (1_934_125, false)] {
		let mut f = CompactBlockFixture::new(context);
		let block = f.block(&[]);
		f.peer
			.get_info()
			.update(block.header.height, block.header.total_difficulty());
		let messages = f.request_missing_bodies(std::slice::from_ref(&block.header));
		assert_messages(&messages, &[Type::GetBlock]);
		assert!(f
			.peers
			.block_received(&mut f.secp, block.clone(), &f.peer)
			.unwrap());

		if reset {
			// Losing the parent locally is retryable and must still reach the caller.
			f.chain.reset_chain_head_to_genesis().unwrap();
			assert!(matches!(
				f.manager.sync_request(&f.peers),
				Err(mwc_chain::Error::Orphan(_))
			));
		} else {
			// Another path committed the same block before the sync poll.
			f.chain
				.process_block(&mut f.secp, block, Options::NONE, HashSet::new())
				.unwrap();
			f.manager.sync_request(&f.peers).unwrap();
		}
		assert!(f.peers.is_known(&f.peer.get_info().addr));
		assert!(!f.peers.is_banned(&f.peer.get_info().addr).unwrap());
	}
}

// An unrelated peer cannot fill another supplier's pending child slot.
// Once the parent is applied, a bad direct extension implicates only its sender.
#[test]
fn unrelated_child_cannot_replace_a_sync_response() {
	let mut f = CompactBlockFixture::new(1_934_031);
	let producer_dir = TempDir::new().unwrap();
	let producer = init_chain(f.context, &f.secp, &producer_dir, Arc::new(NoopAdapter {}));
	for block in &f.history {
		producer
			.process_block(&mut f.secp, block.clone(), Options::NONE, HashSet::new())
			.unwrap();
	}
	let parent = next_block(&producer, &mut f.secp, &f.keychain, &[]);
	producer
		.process_block(&mut f.secp, parent.clone(), Options::NONE, HashSet::new())
		.unwrap();
	let child = next_block(&producer, &mut f.secp, &f.keychain, &[]);
	for block in [&parent, &child] {
		f.chain
			.process_block_header(&block.header, Options::NONE)
			.unwrap();
	}
	f.peer
		.get_info()
		.update(child.header.height, child.header.total_difficulty());
	let requests = f.request_missing_bodies(&[parent.header.clone(), child.header.clone()]);
	assert_messages(&requests, &[Type::GetBlock; 2]);
	let bad_peer = PeerInfo {
		addr: PeerAddr::Ip("127.0.0.2:3431".parse().unwrap()),
		live_info: Arc::new(RecursiveRwLock::new(PeerLiveInfo::new(
			child.header.total_difficulty(),
		))),
		..f.peer.get_info().clone()
	};
	let (bad_peer, _messages) =
		mwc_p2p::Peer::connected_for_test(bad_peer, f.context, f.peers.clone());
	let bad_peer = Arc::new(bad_peer);
	let mut invalid_child = child.clone();
	invalid_child.body.outputs[0].proof.proof[0] ^= 1;
	assert!(f
		.peers
		.block_received(&mut f.secp, invalid_child.clone(), &bad_peer)
		.unwrap());
	assert_eq!(f.chain.head().unwrap().height, 3);
	assert!(!f.peers.is_banned(&bad_peer.get_info().addr).unwrap());
	assert!(f
		.peers
		.block_received(&mut f.secp, parent, &f.peer)
		.unwrap());
	f.manager.sync_request(&f.peers).unwrap();
	assert_eq!(f.chain.head().unwrap().height, 4);
	// The parent was committed separately and is announced immediately.
	assert_messages(&requests, &[Type::CompactBlock]);
	assert!(!f.peers.is_banned(&bad_peer.get_info().addr).unwrap());
	assert!(!f
		.peers
		.block_received(&mut f.secp, invalid_child, &bad_peer)
		.unwrap());
	assert!(f.peers.is_banned(&bad_peer.get_info().addr).unwrap());
	assert!(requests.is_empty());
	assert!(f.peers.block_received(&mut f.secp, child, &f.peer).unwrap());
	f.manager.sync_request(&f.peers).unwrap();
	assert_eq!(f.chain.head().unwrap().height, 5);
	assert_messages(&requests, &[Type::CompactBlock]);
	assert!(!f.peers.is_banned(&f.peer.get_info().addr).unwrap());
}

// Receive an already-stored body, then a new body, then an older body. Both known
// and newly accepted blocks must raise the peer's best tip, while the old replay
// must leave the stronger tip intact.
#[test]
fn full_blocks_preserve_best_peer_tip() {
	let mut f = CompactBlockFixture::new(1_934_030);
	let known = f.history.last().unwrap().clone();
	assert!(f
		.peers
		.block_received(&mut f.secp, known.clone(), &f.peer)
		.unwrap());
	assert_eq!(
		f.peer.get_info().get_height_and_difficulty(),
		(known.header.height, known.header.total_difficulty())
	);

	let block = f.block(&[]);
	assert!(f
		.peers
		.block_received(&mut f.secp, block.clone(), &f.peer)
		.unwrap());
	assert_eq!(
		f.peer.get_info().get_height_and_difficulty(),
		(block.header.height, block.header.total_difficulty())
	);
	assert!(f
		.peers
		.block_received(&mut f.secp, f.history[0].clone(), &f.peer)
		.unwrap());
	assert_eq!(
		f.peer.get_info().get_height_and_difficulty(),
		(block.header.height, block.header.total_difficulty())
	);
}

// Workflow: construct a valid nonempty compact block, then change its header
// height without rebuilding the block or its proof of work and deliver it.
// Expected: reject the peer-supplied header before transaction reconstruction,
// return false, and persist a ban. Reconstruction fallback must preserve peer
// penalties for invalid data that the sender actually supplied.
#[test]
fn compact_invalid_header_still_bans_sender() {
	let mut f = CompactBlockFixture::new(1_934_004);
	let (tx, _) = f.proof_variants();
	let block = f.block(&[tx]);
	let mut compact = CompactBlock::from(block).unwrap();
	compact.header.height += 1;
	assert!(!f
		.peers
		.compact_block_received(&mut f.secp, compact, &f.peer)
		.unwrap());
	assert!(f.peers.is_banned(&f.peer.get_info().addr).unwrap());
	assert_eq!(
		f.peer.get_info().get_height_and_difficulty(),
		(0, Difficulty::min())
	);
}

#[test]
fn peer_cleanup_counts_incompatible_and_lagging_tips_independently() {
	// Exercise matching, lagging, incompatible and recovering peer advertisements.
	// Cleanup must count the two policies independently and preserve useful peers.
	let mut f = CompactBlockFixture::new(943_810);
	let blocks = f.history.clone();
	let header_only = f.block(&[]).header;
	f.chain
		.process_block_header(&header_only, Options::NONE)
		.unwrap();
	let mut receivers = Vec::new();
	let mut peer = |port: u16, inbound: bool, height: u64, work: Difficulty| {
		let info = PeerInfo {
			addr: PeerAddr::Ip(([127, 0, 0, 1], port).into()),
			direction: if inbound {
				Direction::Inbound
			} else {
				Direction::Outbound
			},
			live_info: Arc::new(RecursiveRwLock::new(PeerLiveInfo::new(work))),
			..f.peer.get_info().clone()
		};
		info.update(height, work);
		let (peer, receiver) =
			mwc_p2p::Peer::connected_for_test(info, f.context, Arc::new(mwc_p2p::DummyAdapter {}));
		receivers.push(receiver);
		let peer = Arc::new(peer);
		f.peers.add_connected(peer.clone()).unwrap();
		peer
	};
	let work = blocks[0].header.total_difficulty();
	let matching = peer(3491, false, 1, work);
	let wrong = peer(3492, false, 2, work);
	let inbound = peer(3493, true, 2, work);
	let progressing = peer(3494, false, 2, work);
	progressing
		.get_info()
		.update(3, blocks[1].header.total_difficulty());
	let better = peer(
		3495,
		false,
		4,
		(blocks[2].header.total_difficulty() + Difficulty::from_num(1)).unwrap(),
	);
	let equal = peer(3496, false, 1, blocks[2].header.total_difficulty());
	let one_behind = peer(3497, false, 2, blocks[1].header.total_difficulty());
	let lagging_inbound = peer(3498, true, 1, work);
	let lagging_outbound = peer(3499, false, 1, work);
	// The header-only lead must not change the cleanup baseline.
	let summary = f
		.peers
		.clean_peers(10, 10, Capabilities::UNKNOWN, P2PConfig::default());
	assert_eq!(summary.removed_peers, 0);
	for peer in [&wrong, &progressing, &matching, &inbound, &better, &equal] {
		assert!(f.peers.get_connected_peer(&peer.get_info().addr).is_some());
	}

	// Inject the tip changes directly to isolate cleanup counters: normal peer updates
	// now retain the best work/height pair rather than allowing these regressions.
	// Adapting to our branch resets this peer's first incompatible result.
	wrong.get_info().live_info.write().height = 1;
	let summary = f
		.peers
		.clean_peers(10, 10, Capabilities::UNKNOWN, P2PConfig::default());
	assert_eq!(summary.removed_peers, 1);
	assert!(f.peers.get_connected_peer(&wrong.get_info().addr).is_some());
	assert!(f
		.peers
		.get_connected_peer(&progressing.get_info().addr)
		.is_none());
	assert!(!f.peers.is_banned(&progressing.get_info().addr).unwrap());

	// A later mismatch needs two new consecutive cleanup results.
	wrong.get_info().live_info.write().height = 2;
	let summary = f
		.peers
		.clean_peers(10, 10, Capabilities::UNKNOWN, P2PConfig::default());
	assert_eq!(summary.removed_peers, 0);
	assert!(f.peers.get_connected_peer(&wrong.get_info().addr).is_some());
	let summary = f
		.peers
		.clean_peers(10, 10, Capabilities::UNKNOWN, P2PConfig::default());
	assert_eq!(summary.removed_peers, 1);
	assert!(f.peers.get_connected_peer(&wrong.get_info().addr).is_none());
	assert!(!f.peers.is_banned(&wrong.get_info().addr).unwrap());
	for peer in [&matching, &inbound, &better, &equal] {
		assert!(f.peers.get_connected_peer(&peer.get_info().addr).is_some());
	}

	// Four cleanup checks have elapsed. Moving within one block of our
	// body tip resets the outbound peer's lag count, despite the header lead.
	matching
		.get_info()
		.update(2, blocks[1].header.total_difficulty());
	for _ in 0..5 {
		let summary = f
			.peers
			.clean_peers(10, 10, Capabilities::UNKNOWN, P2PConfig::default());
		assert_eq!(summary.removed_peers, 0);
		assert!(f
			.peers
			.get_connected_peer(&lagging_inbound.get_info().addr)
			.is_some());
	}
	let summary = f
		.peers
		.clean_peers(10, 10, Capabilities::UNKNOWN, P2PConfig::default());
	assert_eq!(summary.removed_peers, 1);
	// The ten-check lag policy applies to outbound suppliers. Keep lagging
	// inbound peers connected so they can catch up from us.
	assert!(f
		.peers
		.get_connected_peer(&lagging_outbound.get_info().addr)
		.is_none());
	assert!(!f
		.peers
		.is_banned(&lagging_outbound.get_info().addr)
		.unwrap());
	assert!(f
		.peers
		.get_connected_peer(&lagging_inbound.get_info().addr)
		.is_some());

	// Falling behind again needs ten new consecutive checks, even on our branch.
	{
		let mut info = matching.get_info().live_info.write();
		info.height = 1;
		info.total_difficulty = work;
	}
	for _ in 0..9 {
		let summary = f
			.peers
			.clean_peers(10, 10, Capabilities::UNKNOWN, P2PConfig::default());
		assert_eq!(summary.removed_peers, 0);
		assert!(f
			.peers
			.get_connected_peer(&matching.get_info().addr)
			.is_some());
	}
	let summary = f
		.peers
		.clean_peers(10, 10, Capabilities::UNKNOWN, P2PConfig::default());
	assert_eq!(summary.removed_peers, 1);
	assert!(f
		.peers
		.get_connected_peer(&matching.get_info().addr)
		.is_none());
	assert!(!f.peers.is_banned(&matching.get_info().addr).unwrap());
	for peer in [&inbound, &better, &equal, &one_behind, &lagging_inbound] {
		assert!(f.peers.get_connected_peer(&peer.get_info().addr).is_some());
	}
}
