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

//! Mining Stratum Server

use mwc_crates::async_stream;
use mwc_crates::futures::channel::oneshot;
use mwc_crates::futures::{SinkExt, StreamExt, TryStreamExt};
use mwc_crates::serde::{self, Deserialize, Serialize};
use mwc_crates::serde_json;
use mwc_crates::tokio;
use mwc_crates::tokio::io::AsyncWriteExt;
use mwc_crates::tokio::net::TcpListener;
use mwc_crates::tokio_util::codec::{Framed, LinesCodec};

use mwc_crates::indexmap::IndexSet;
use mwc_crates::parking_lot::RecursiveRwLock;
use mwc_crates::rand::{rng, RngExt};
use mwc_crates::serde_json::Value;
use std::convert::TryFrom;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{mpsc as std_mpsc, Arc};
use std::time::{Duration, Instant};
use std::{cmp, thread};

use super::stratum_data::{WorkerRef, WorkersList, WORKER_RESPONSE_QUEUE_CAPACITY};
use crate::common::stats::{StratumStats, WorkerStats};
use crate::common::types::StratumServerConfig;
use crate::mining::mine_block;
use crate::Error;
use crate::ServerTxPool;
use mwc_api::client::HttpClient;
use mwc_chain::{self, NodeSyncStatus};
use mwc_core::core::hash::{Hash, Hashed};
use mwc_core::core::Block;
use mwc_core::global;
use mwc_core::stratum::connections;
use mwc_core::{pow, ser};
use mwc_crates::log::{debug, error, info, warn};
use mwc_crates::secp::{ContextFlag, Secp256k1};
use mwc_crates::tokio::sync::mpsc;
use mwc_util;
use mwc_util::ToHex;
use mwc_util::{global_runtime, run_global_async_block, secp_static, StopState};
use std::cmp::min;
// ----------------------------------------
// http://www.jsonrpc.org/specification
// RPC Methods

const MIN_IP_POOL_BAN_HISTORY_S: u64 = 10;
const IP_POOL_BAN_HISTORY_MS_FACTOR: u64 = 1000;
const MAX_STRATUM_LINE_LENGTH: usize = 64 * 1024;
const MAX_CURRENT_BLOCK_VERSIONS: usize = 100;
// A fixed upper bound shared by all workers and jobs for the current chain tip.
// At capacity, new shares replace a randomly selected hash. Duplicate detection
// only covers retained hashes; an evicted share can earn credit again.
const MAX_TRACKED_SHARES: usize = 1_000_000;
const STRATUM_ACCEPT_ERROR_INITIAL_BACKOFF_MS: u64 = 100;
const STRATUM_ACCEPT_ERROR_MAX_BACKOFF_MS: u64 = 1_000;

pub(crate) type StratumStartupStatusTx = std_mpsc::Sender<Result<(), String>>;

fn report_startup_status(
	startup_status_tx: &mut Option<StratumStartupStatusTx>,
	status: Result<(), String>,
) {
	if let Some(tx) = startup_status_tx.take() {
		if let Err(std_mpsc::SendError(status)) = tx.send(status) {
			warn!(
				"Failed to report stratum startup status; receiver disconnected: {:?}",
				status
			);
		}
	}
}

fn validate_ip_pool_ban_history_s(ip_pool_ban_history_s: u64) -> Result<(), Error> {
	if ip_pool_ban_history_s <= MIN_IP_POOL_BAN_HISTORY_S {
		return Err(Error::Config(format!(
			"Stratum ip_pool_ban_history_s must be greater than {} seconds, got {}",
			MIN_IP_POOL_BAN_HISTORY_S, ip_pool_ban_history_s
		)));
	}

	let ip_pool_history_ms = ip_pool_ban_history_ms(ip_pool_ban_history_s)?;
	let ip_pool_checking_period = Duration::from_millis(ip_pool_history_ms / 10);
	checked_instant_add(
		Instant::now(),
		ip_pool_checking_period,
		"ip_pool_ban_history_s checking period",
	)?;

	Ok(())
}

fn checked_instant_add(base: Instant, duration: Duration, context: &str) -> Result<Instant, Error> {
	base.checked_add(duration).ok_or_else(|| {
		Error::DataOverflow(format!(
			"Stratum {} duration {:?} is too large for Instant deadline",
			context, duration
		))
	})
}

fn ip_pool_ban_history_ms(ip_pool_ban_history_s: u64) -> Result<u64, Error> {
	ip_pool_ban_history_s
		.checked_mul(IP_POOL_BAN_HISTORY_MS_FACTOR)
		.ok_or_else(|| {
			Error::DataOverflow(format!(
				"Stratum ip_pool_ban_history_s {} seconds is too large to convert to milliseconds",
				ip_pool_ban_history_s
			))
		})
}

fn warn_ip_pool_accounting(
	action: &str,
	worker_id: usize,
	ip: &str,
	err: connections::StratumIpPoolError,
) {
	warn!(
		"Stratum {} accounting failed for worker {}, ip {}: {}",
		action, worker_id, ip, err
	);
}

fn cleanup_worker_registration(
	handler: &StratumHandler,
	ip_pool: &connections::StratumIpPool,
	worker_id: usize,
	ip: &String,
	action: &str,
) {
	handler.workers.remove_worker(worker_id);
	let report = ip_pool.delete_worker(ip);
	if let Err(e) = report {
		warn_ip_pool_accounting(action, worker_id, ip, e);
	}
	release_worker_connection(handler);
}

fn reserve_worker_connection(handler: &StratumHandler) -> bool {
	handler
		.worker_connections
		.try_update(Ordering::Relaxed, Ordering::Relaxed, |count| {
			if count >= handler.config.workers_connection_limit {
				None
			} else {
				Some(count.saturating_add(1))
			}
		})
		.is_ok()
}

fn release_worker_connection(handler: &StratumHandler) {
	let _ = handler
		.worker_connections
		.try_update(Ordering::Relaxed, Ordering::Relaxed, |count| {
			Some(count.saturating_sub(1))
		});
}

fn trigger_worker_shutdown(workers: &WorkersList) {
	for worker in workers.get_workers_list() {
		if let Err(e) = worker.trigger_kill_switch() {
			debug!(
				"Stratum worker {} already stopped during server shutdown: {}",
				worker.id, e
			);
		}
	}
}

async fn run_worker_io(
	read: impl std::future::Future<Output = Result<(), ()>>,
	write: impl std::future::Future<Output = Result<(), ()>>,
	kill_switch_receiver: oneshot::Receiver<()>,
) {
	// Own both futures so finishing either direction or receiving a kill signal
	// drops both socket halves before registration cleanup. Do not flush on
	// disconnect: a peer that stops reading must not hold a connection slot.
	tokio::select! {
		_ = read => {},
		_ = write => {},
		_ = kill_switch_receiver => {},
	}
}

/// Represents a compliant JSON RPC 2.0 id.
/// Valid id: Integer, String.
#[derive(Serialize, Deserialize, Debug, PartialEq)]
#[serde(crate = "serde")]
#[serde(untagged)]
enum JsonId {
	IntId(u32),
	StrId(String),
}

#[derive(Serialize, Deserialize, Debug, PartialEq)]
#[serde(crate = "serde")]
struct RpcRequest {
	id: JsonId,
	jsonrpc: String,
	method: String,
	params: Option<Value>,
}

#[derive(Serialize, Deserialize, Debug, PartialEq)]
#[serde(crate = "serde")]
struct RpcResponse {
	id: JsonId,
	jsonrpc: String,
	method: String,
	result: Option<Value>,
	error: Option<Value>,
}

fn rpc_request_log_metadata(request: &RpcRequest, worker_id: usize) -> String {
	format!(
		"get request: worker_id={}, method={:?}, id={:?}",
		worker_id, request.method, request.id
	)
}

#[derive(Serialize, Deserialize, Debug)]
#[serde(crate = "serde")]
struct RpcError {
	code: i32,
	message: String,
}

impl RpcError {
	pub fn internal_error(err: &str) -> Self {
		error!("Stratum internal RPC error: {}", err);
		RpcError {
			code: -32603,
			message: "Internal error".to_owned(),
		}
	}
	pub fn node_is_syncing() -> Self {
		RpcError {
			code: -32000,
			message: "Node is syncing - Please wait".to_owned(),
		}
	}
	pub fn method_not_found() -> Self {
		RpcError {
			code: -32601,
			message: "Method not found".to_owned(),
		}
	}
	pub fn too_late() -> Self {
		RpcError {
			code: -32503,
			message: "Solution submitted too late".to_string(),
		}
	}
	pub fn cannot_validate() -> Self {
		RpcError {
			code: -32502,
			message: "Failed to validate solution".to_string(),
		}
	}
	pub fn too_low_difficulty() -> Self {
		RpcError {
			code: -32501,
			message: "Share rejected due to low difficulty".to_string(),
		}
	}
	pub fn invalid_request() -> Self {
		RpcError {
			code: -32600,
			message: "Invalid Request".to_string(),
		}
	}
	pub fn worker_not_logged_in() -> Self {
		RpcError {
			code: -32504,
			message: "Worker not logged in".to_string(),
		}
	}
	pub fn duplicate_share() -> Self {
		RpcError {
			code: -32505,
			message: "Duplicate share".to_string(),
		}
	}
}

impl From<RpcError> for Value {
	fn from(e: RpcError) -> Self {
		let mut error = serde_json::Map::new();
		error.insert("code".to_string(), Value::from(e.code));
		error.insert("message".to_string(), Value::from(e.message));

		Value::Object(error)
	}
}

#[derive(Debug)]
enum BroadcastJobError {
	Rpc(RpcError),
	Workers(Vec<WorkerRef>),
}

impl From<RpcError> for BroadcastJobError {
	fn from(e: RpcError) -> Self {
		BroadcastJobError::Rpc(e)
	}
}

#[derive(Serialize, Deserialize, Debug)]
#[serde(crate = "serde")]
struct LoginParams {
	login: String,
	#[allow(dead_code)]
	// Password auth is not used by the default Stratum server. We intentionally
	// do not zeroize this field here because the raw JSON request and serde
	// intermediates can also contain password copies; deployments that customize
	// miner password auth must address zeroization end-to-end.
	pass: String,
	agent: String,
}

#[derive(Serialize, Deserialize, Debug)]
#[serde(crate = "serde")]
struct SubmitParams {
	height: u64,
	job_id: u64,
	nonce: u64,
	edge_bits: u32,
	pow: Vec<u64>,
}

#[derive(Serialize, Deserialize, Debug)]
#[serde(crate = "serde")]
pub struct JobTemplate {
	height: u64,
	job_id: u64,
	difficulty: u64,
	pre_pow: String,
}

#[derive(Serialize, Deserialize, Debug)]
#[serde(crate = "serde")]
pub struct WorkerStatus {
	id: String,
	height: u64,
	difficulty: u64,
	accepted: u64,
	rejected: u64,
	stale: u64,
}

struct StratumState {
	current_block_versions: Vec<Block>,
	current_block_versions_first_job_id: u64,
	next_job_id: u64,
	accepted_share_hashes: IndexSet<Hash>,
	// Reuse the coinbase key only while the candidate height and fees match.
	// A fee change needs a separate output because an older job can still win.
	current_block_fees: Option<mine_block::BlockFees>,
	current_difficulty: u64,       // scaled
	minimum_share_difficulty: u64, // unscaled
}

impl StratumState {
	pub fn new(minimum_share_difficulty: u64) -> Self {
		StratumState {
			current_block_versions: Vec::new(),
			current_block_versions_first_job_id: 0,
			next_job_id: 0,
			accepted_share_hashes: IndexSet::new(),
			current_block_fees: None,
			current_difficulty: 0,
			minimum_share_difficulty,
		}
	}

	fn latest_job_id(&self) -> Option<u64> {
		if self.current_block_versions.is_empty() {
			None
		} else {
			self.current_block_versions_first_job_id
				.checked_add((self.current_block_versions.len() - 1) as u64)
		}
	}

	fn get_block_version(&self, job_id: u64) -> Option<Block> {
		let offset = job_id.checked_sub(self.current_block_versions_first_job_id)?;
		let offset = usize::try_from(offset).ok()?;
		self.current_block_versions.get(offset).cloned()
	}

	fn clear_block_versions(&mut self) {
		self.current_block_versions.clear();
		self.current_block_versions_first_job_id = self.next_job_id;
		self.accepted_share_hashes.clear();
	}

	// Called only after validating a non-block share, under current_state.write().
	// Check and insert atomically across workers, and recheck the job because it
	// may have expired during validation. Retain history across template rebuilds
	// and job eviction, subject to random replacement at MAX_TRACKED_SHARES.
	fn record_share(&mut self, job_id: u64, share_hash: Hash) -> Result<(), RpcError> {
		if job_id < self.current_block_versions_first_job_id
			|| self.latest_job_id().map_or(true, |last| job_id > last)
		{
			return Err(RpcError::too_late());
		}
		if self.accepted_share_hashes.contains(&share_hash) {
			return Err(RpcError::duplicate_share());
		}
		if self.accepted_share_hashes.len() >= MAX_TRACKED_SHARES {
			let index = rng().random_range(0..self.accepted_share_hashes.len());
			// The index is in bounds. Swap removal avoids scanning a million hashes
			// or shifting entries while holding the shared state lock.
			let _ = self.accepted_share_hashes.swap_remove_index(index);
		}
		self.accepted_share_hashes.insert(share_hash);
		Ok(())
	}

	fn push_block_version(&mut self, block: Block) -> Result<(), Error> {
		let job_id = self.next_job_id;
		self.next_job_id = self.next_job_id.checked_add(1).ok_or_else(|| {
			Error::DataOverflow("State::push_block_version, next_job_id overflow".into())
		})?;

		if self.current_block_versions.is_empty() {
			self.current_block_versions_first_job_id = job_id;
		}
		self.current_block_versions.push(block);

		let excess = self
			.current_block_versions
			.len()
			.saturating_sub(MAX_CURRENT_BLOCK_VERSIONS);
		if excess > 0 {
			self.current_block_versions.drain(0..excess);
			self.current_block_versions_first_job_id = self
				.current_block_versions_first_job_id
				.checked_add(excess as u64)
				.ok_or_else(|| {
					Error::DataOverflow("State::push_block_version, first job id overflow".into())
				})?;
		}

		Ok(())
	}
}

fn login_worker(
	workers: &WorkersList,
	worker_id: &usize,
	params: LoginParams,
) -> Result<bool, RpcError> {
	let count_ok_login = workers
		.get_worker(worker_id)
		.map(|worker| worker.login.is_none())
		.unwrap_or(false);
	if !workers.login(worker_id, params.login, params.agent) {
		return Err(RpcError::internal_error(&format!(
			"Unable to login worker {}",
			worker_id
		)));
	}
	Ok(count_ok_login)
}

fn rpc_method_requires_login(method: &str) -> bool {
	matches!(method, "submit" | "keepalive" | "getjobtemplate" | "status")
}

fn ensure_rpc_method_authorized(
	workers: &WorkersList,
	config: &StratumServerConfig,
	method: &str,
	worker_id: usize,
	ip: &str,
) -> Result<(), RpcError> {
	if config.worker_login_timeout_ms <= 0
		|| config.ip_white_list.contains(ip)
		|| !rpc_method_requires_login(method)
	{
		return Ok(());
	}

	match workers.get_worker(&worker_id) {
		Some(worker) if worker.login.is_some() => Ok(()),
		Some(_) => Err(RpcError::worker_not_logged_in()),
		None => Err(RpcError::internal_error(&format!(
			"Unknown worker with id {}",
			worker_id
		))),
	}
}

struct StratumHandler {
	id: String,
	workers: Arc<WorkersList>,
	sync_state: Arc<NodeSyncStatus>,
	stop_state: Arc<StopState>,
	chain: Arc<mwc_chain::Chain>,
	current_state: Arc<RecursiveRwLock<StratumState>>,
	ip_pool: Arc<connections::StratumIpPool>,
	worker_connections: Arc<AtomicU32>,
	config: StratumServerConfig,
}

impl StratumHandler {
	pub fn from_stratum(stratum: &StratumServer) -> Result<Self, Error> {
		validate_ip_pool_ban_history_s(stratum.config.ip_pool_ban_history_s)?;

		Ok(StratumHandler {
			id: stratum.id.clone(),
			workers: Arc::new(WorkersList::new(stratum.stratum_stats.clone())),
			sync_state: stratum.sync_state.clone(),
			stop_state: stratum.stop_state.clone(),
			chain: stratum.chain.clone(),
			current_state: Arc::new(RecursiveRwLock::new(StratumState::new(
				stratum.config.minimum_share_difficulty,
			))),
			ip_pool: stratum.ip_pool.clone(),
			worker_connections: stratum.worker_connections.clone(),
			config: stratum.config.clone(),
		})
	}

	fn handle_rpc_requests(&self, request: RpcRequest, worker_id: usize, ip: &String) -> String {
		let RpcRequest {
			id,
			jsonrpc: _,
			method,
			params,
		} = request;
		if !self.workers.last_seen(worker_id) {
			let resp = RpcResponse {
				id,
				jsonrpc: String::from("2.0"),
				method,
				result: None,
				error: Some(
					RpcError::internal_error(&format!("Unknown worker with id {}", worker_id))
						.into(),
				),
			};
			return serde_json::to_string(&resp).unwrap_or("{}".to_string());
		}

		if let Err(rpc_error) =
			ensure_rpc_method_authorized(&self.workers, &self.config, &method, worker_id, ip)
		{
			let resp = RpcResponse {
				id,
				jsonrpc: String::from("2.0"),
				method,
				result: None,
				error: Some(rpc_error.into()),
			};
			return serde_json::to_string(&resp).unwrap_or("{}".to_string());
		}

		// Call the handler function for requested method
		let response = match method.as_str() {
			"login" => match self.handle_login(params, &worker_id) {
				Ok((r, count_ok_login)) => {
					if count_ok_login {
						if let Err(e) = self.ip_pool.report_ok_login(ip) {
							warn_ip_pool_accounting("ok-login", worker_id, ip, e);
						}
					}
					Ok(r)
				}
				Err(e) => {
					if let Err(accounting_err) = self.ip_pool.report_fail_login(ip) {
						warn_ip_pool_accounting("failed-login", worker_id, ip, accounting_err);
					}
					Err(e)
				}
			},
			"submit" => {
				secp_static::with_commit_mut(
					|_| RpcError::internal_error("unable create secp context"),
					|secp| {
						let res = self.handle_submit(secp, params, worker_id);
						// this key_id has been used now, reset
						let res = match res {
							Ok(ok) => {
								if let Err(accounting_err) = self.ip_pool.report_ok_shares(ip) {
									warn_ip_pool_accounting(
										"ok-share",
										worker_id,
										ip,
										accounting_err,
									);
								}
								Ok(ok)
							}
							Err(rpc_err) => {
								if rpc_err.code != RpcError::too_late().code {
									let report = self.ip_pool.report_fail_noise(ip);
									if let Err(accounting_err) = report {
										warn_ip_pool_accounting(
											"bad-traffic",
											worker_id,
											ip,
											accounting_err,
										);
									}
								};
								Err(rpc_err)
							}
						};
						if let Ok((_, true)) = res {
							self.current_state.write().current_block_fees = None;
						}
						res.map(|(v, _)| v)
					},
				)
			}
			"keepalive" => self.handle_keepalive(),
			"getjobtemplate" => {
				if self.sync_state.get_status().is_syncing() {
					Err(RpcError::node_is_syncing())
				} else {
					self.handle_getjobtemplate()
				}
			}
			"status" => self.handle_status(worker_id),
			_ => {
				if let Err(accounting_err) = self.ip_pool.report_fail_noise(ip) {
					warn_ip_pool_accounting("bad-traffic", worker_id, ip, accounting_err);
				}
				// Called undefined method
				Err(RpcError::method_not_found())
			}
		};

		// Package the reply as RpcResponse json
		let resp = match response {
			Err(rpc_error) => RpcResponse {
				id,
				jsonrpc: String::from("2.0"),
				method,
				result: None,
				error: Some(rpc_error.into()),
			},
			Ok(response) => RpcResponse {
				id,
				jsonrpc: String::from("2.0"),
				method,
				result: Some(response),
				error: None,
			},
		};
		serde_json::to_string(&resp).unwrap_or("{}".to_string())
	}

	fn handle_login(
		&self,
		params: Option<Value>,
		worker_id: &usize,
	) -> Result<(Value, bool), RpcError> {
		// Note !!!! self.workers.login HAS to be there.
		let params: LoginParams = parse_params(params)?;
		let count_ok_login = login_worker(&self.workers, worker_id, params)?;
		return Ok(("ok".into(), count_ok_login));
	}

	// Handle KEEPALIVE message
	fn handle_keepalive(&self) -> Result<Value, RpcError> {
		return Ok("ok".into());
	}

	fn handle_status(&self, worker_id: usize) -> Result<Value, RpcError> {
		// Return worker status in json for use by a dashboard or healthcheck.
		let stats = self
			.workers
			.get_stats(worker_id)
			.ok_or_else(|| RpcError::internal_error("Unknown worker"))?;

		let height = self
			.current_state
			.read()
			.current_block_versions
			.last()
			.ok_or_else(|| RpcError::internal_error("No blocks in task buffer"))?
			.header
			.height;

		let status = WorkerStatus {
			id: stats.id.clone(),
			height,
			difficulty: stats.pow_difficulty,
			accepted: stats.num_accepted,
			rejected: stats.num_rejected,
			stale: stats.num_stale,
		};
		let response = serde_json::to_value(&status).map_err(|e| {
			RpcError::internal_error(&format!("Unable to serialize worker status: {}", e))
		})?;
		Ok(response)
	}

	fn update_worker_stats(
		&self,
		worker_id: usize,
		f: impl FnOnce(&mut WorkerStats),
	) -> Result<(), RpcError> {
		if self.workers.update_stats(worker_id, f) {
			Ok(())
		} else {
			Err(RpcError::internal_error(&format!(
				"Unknown worker with id {}",
				worker_id
			)))
		}
	}

	// Handle GETJOBTEMPLATE message
	fn handle_getjobtemplate(&self) -> Result<Value, RpcError> {
		// Build a JobTemplate from a BlockHeader and return JSON
		let job_template = self.build_block_template()?;
		let response = serde_json::to_value(&job_template).map_err(|e| {
			RpcError::internal_error(&format!("Unable to serialize job template, {}", e))
		})?;
		debug!(
			"(Server ID: {}) sending block {} with id {} to single worker",
			self.id, job_template.height, job_template.job_id,
		);
		return Ok(response);
	}

	// Build and return a JobTemplate for mining the current block
	fn build_block_template(&self) -> Result<JobTemplate, RpcError> {
		let (bh, job_id, difficulty) = {
			let state = self.current_state.read();

			(
				state
					.current_block_versions
					.last()
					.ok_or_else(|| RpcError::internal_error("Empty block task buffer"))?
					.header
					.clone(),
				state
					.latest_job_id()
					.ok_or_else(|| RpcError::internal_error("Empty block task buffer"))?,
				state.minimum_share_difficulty,
			)
		};

		// Serialize the block header into pre and post nonce strings
		let mut header_buf = vec![];
		{
			let mut writer =
				ser::BinNetworkWriter::default(self.chain.get_context_id(), &mut header_buf, true);
			bh.write_pre_pow(&mut writer).map_err(|e| {
				RpcError::internal_error(&format!("Unable write into buffer, {}", e))
			})?;
			bh.pow.write_pre_pow(&mut writer).map_err(|e| {
				RpcError::internal_error(&format!("Unable write into buffer, {}", e))
			})?;
		}
		let pre_pow = mwc_util::to_hex(&header_buf);
		let job_template = JobTemplate {
			height: bh.height,
			job_id,
			difficulty,
			pre_pow,
		};
		return Ok(job_template);
	}
	// Handle SUBMIT message
	// params contains a solved block header
	// We accept and log valid shares of all difficulty above configured minimum
	// Accepted shares that are full solutions will also be submitted to the
	// network
	fn handle_submit(
		&self,
		secp: &mut Secp256k1,
		params: Option<Value>,
		worker_id: usize,
	) -> Result<(Value, bool), RpcError> {
		// Validate parameters
		let params: SubmitParams = parse_params(params)?;

		let (b, header_height, minimum_share_difficulty, current_difficulty) = {
			let state = self.current_state.read();

			(
				state.get_block_version(params.job_id),
				state
					.current_block_versions
					.last()
					.ok_or_else(|| RpcError::internal_error("Empty block task buffer"))?
					.header
					.height,
				state.minimum_share_difficulty,
				state.current_difficulty,
			)
		};

		// Find the correct version of the block to match this header
		if params.height != header_height || b.is_none() {
			// Return error status
			error!(
				"(Server ID: {}) Share at height {}, edge_bits {}, nonce {}, job_id {} submitted too late",
				self.id, params.height, params.edge_bits, params.nonce, params.job_id,
			);
			self.update_worker_stats(worker_id, |ws| {
				ws.num_stale = ws.num_stale.saturating_add(1)
			})?;
			return Err(RpcError::too_late());
		}

		let scaled_share_difficulty: u64;
		let unscaled_share_difficulty: u64;
		let mut share_is_block = false;

		let mut b: Block = b
			.ok_or_else(|| RpcError::internal_error("Unable to build a block"))?
			.clone();
		let context_id = self.chain.get_context_id();
		// Reconstruct the blocks header with this nonce and pow added
		let edge_bits_u8 = u8::try_from(params.edge_bits).map_err(|_| {
			error!(
				"(Server ID: {}) Invalid submit edge_bits {} from worker {}",
				self.id, params.edge_bits, worker_id,
			);
			RpcError::invalid_request()
		})?;
		b.header.pow.proof.edge_bits = edge_bits_u8;
		b.header.pow.nonce = params.nonce;
		b.header.pow.proof.nonces = params.pow;
		let block_hash = match b.hash(context_id) {
			Ok(hash) => hash,
			Err(e) => {
				error!(
					"(Server ID: {}) Failed to hash submitted share at height {}, edge_bits {}, nonce {}, job_id {}: {}",
					self.id, params.height, params.edge_bits, params.nonce, params.job_id, e,
				);
				self.update_worker_stats(worker_id, |worker_stats| {
					worker_stats.num_rejected = worker_stats.num_rejected.saturating_add(1)
				})?;
				return Err(RpcError::cannot_validate());
			}
		};

		if !b.header.pow.is_primary(context_id) && !b.header.pow.is_secondary() {
			// Return error status
			error!(
				"(Server ID: {}) Failed to validate solution at height {}, hash {}, edge_bits {}, nonce {}, job_id {}: cuckoo size too small",
				self.id, params.height, block_hash, params.edge_bits, params.nonce, params.job_id,
			);
			self.update_worker_stats(worker_id, |worker_stats| {
				worker_stats.num_rejected = worker_stats.num_rejected.saturating_add(1)
			})?;
			return Err(RpcError::cannot_validate());
		}

		// Get share difficulty values
		scaled_share_difficulty = match b.header.pow.to_difficulty(context_id, b.header.height) {
			Ok(difficulty) => difficulty.to_num(),
			Err(e) => {
				error!(
					"(Server ID: {}) Failed to calculate share difficulty at height {}, hash {}, edge_bits {}, nonce {}, job_id {}: {}",
					self.id,
					params.height,
					block_hash,
					params.edge_bits,
					params.nonce,
					params.job_id,
					e,
				);
				self.update_worker_stats(worker_id, |worker_stats| {
					worker_stats.num_rejected = worker_stats.num_rejected.saturating_add(1)
				})?;
				return Err(RpcError::cannot_validate());
			}
		};
		unscaled_share_difficulty = match b.header.pow.to_unscaled_difficulty() {
			Ok(difficulty) => difficulty.to_num(),
			Err(e) => {
				error!(
					"(Server ID: {}) Failed to calculate unscaled share difficulty at height {}, hash {}, edge_bits {}, nonce {}, job_id {}: {}",
					self.id,
					params.height,
					block_hash,
					params.edge_bits,
					params.nonce,
					params.job_id,
					e,
				);
				self.update_worker_stats(worker_id, |worker_stats| {
					worker_stats.num_rejected = worker_stats.num_rejected.saturating_add(1)
				})?;
				return Err(RpcError::cannot_validate());
			}
		};
		// If the difficulty is high enough, submit it (which also validates it)
		if scaled_share_difficulty >= current_difficulty {
			// This is a full solution, submit it to the network
			let res = self.chain.process_block(
				secp,
				b.clone(),
				mwc_chain::Options::MINE,
				std::collections::HashSet::new(),
			);
			if let Err(e) = res {
				// Return error status
				error!(
					"(Server ID: {}) Failed to validate solution at height {}, hash {}, edge_bits {}, nonce {}, job_id {}, {}",
					self.id,
					params.height,
					block_hash,
					params.edge_bits,
					params.nonce,
					params.job_id,
					e,
				);
				self.update_worker_stats(worker_id, |worker_stats| {
					worker_stats.num_rejected = worker_stats.num_rejected.saturating_add(1)
				})?;
				return Err(RpcError::cannot_validate());
			}
			share_is_block = true;
			self.update_worker_stats(worker_id, |worker_stats| {
				worker_stats.num_blocks_found = worker_stats.num_blocks_found.saturating_add(1)
			})?;
			self.workers.increment_block_found();
			// Log message to make it obvious we found a block
			let stats = self.workers.get_stats(worker_id).ok_or_else(|| {
				RpcError::internal_error(&format!("Unknown worker with id {}", worker_id))
			})?;
			warn!(
				"(Server ID: {}) Solution Found for block {}, hash {} - Yay!!! Worker ID: {}, blocks found: {}, shares: {}",
				self.id, params.height,
				block_hash,
				stats.id,
				stats.num_blocks_found,
				stats.num_accepted,
			);
		} else {
			// Note:  state.minimum_share_difficulty is unscaled
			//        state.current_difficulty is scaled
			// The minimum share difficulty only filters non-block shares.
			if unscaled_share_difficulty < minimum_share_difficulty {
				// Return error status
				error!(
					"(Server ID: {}) Share at height {}, hash {}, edge_bits {}, nonce {}, job_id {} rejected due to low difficulty: {}/{}",
					self.id, params.height, block_hash, params.edge_bits, params.nonce, params.job_id, unscaled_share_difficulty, minimum_share_difficulty,
				);
				self.update_worker_stats(worker_id, |worker_stats| {
					worker_stats.num_rejected = worker_stats.num_rejected.saturating_add(1)
				})?;
				return Err(RpcError::too_low_difficulty());
			}

			// Do some validation but dont submit
			let res = pow::verify_size(context_id, &b.header);
			if res.is_err() {
				// Return error status
				error!(
					"(Server ID: {}) Failed to validate share at height {}, hash {}, edge_bits {}, nonce {}, job_id {}. {:?}",
					self.id,
					params.height,
					block_hash,
					params.edge_bits,
					b.header.pow.nonce,
					params.job_id,
					res,
				);
				self.update_worker_stats(worker_id, |worker_stats| {
					worker_stats.num_rejected = worker_stats.num_rejected.saturating_add(1)
				})?;
				return Err(RpcError::cannot_validate());
			}

			// Only validated shares enter the bounded history. Full block solutions
			// above use the chain's duplicate-block checks.
			let recorded = self
				.current_state
				.write()
				.record_share(params.job_id, block_hash);
			if let Err(err) = recorded {
				self.update_worker_stats(worker_id, |worker_stats| {
					if err.code == RpcError::too_late().code {
						worker_stats.num_stale = worker_stats.num_stale.saturating_add(1);
					} else {
						worker_stats.num_rejected = worker_stats.num_rejected.saturating_add(1);
					}
				})?;
				return Err(err);
			}
		}
		// Log this as a valid share
		self.workers.update_edge_bits(edge_bits_u8 as u16);
		if let Some(worker) = self.workers.get_worker(&worker_id) {
			let submitted_by = match worker.login {
				None => worker.id.to_string(),
				Some(login) => login.clone(),
			};

			// The shared log encoder preserves newlines, so escape the miner's login here.
			info!(
				"(Server ID: {}) Got share at height {}, hash {}, edge_bits {}, nonce {}, job_id {}, difficulty {}/{}, submitted by {:?}",
				self.id,
				b.header.height,
				block_hash,
				b.header.pow.proof.edge_bits,
				b.header.pow.nonce,
				params.job_id,
				scaled_share_difficulty,
				current_difficulty,
				submitted_by,
			);
		}

		self.update_worker_stats(worker_id, |worker_stats| {
			worker_stats.num_accepted = worker_stats.num_accepted.saturating_add(1)
		})?;
		let submit_response = if share_is_block {
			format!("blockfound - {}", block_hash.to_hex())
		} else {
			"ok".to_string()
		};
		return Ok((
			serde_json::to_value(submit_response).unwrap_or(Value::Null),
			share_is_block,
		));
	} // handle submit a solution

	fn broadcast_job(&self) -> Result<(), BroadcastJobError> {
		debug!("broadcast job");
		// Package new block into RpcRequest
		let job_template = self.build_block_template()?;
		let job_template_value = serde_json::to_value(&job_template).map_err(|e| {
			RpcError::internal_error(&format!("Unable to serialize job template, {}", e))
		})?;
		let job_request = RpcRequest {
			id: JsonId::StrId(String::from("Stratum")),
			jsonrpc: String::from("2.0"),
			method: String::from("job"),
			params: Some(job_template_value),
		};
		let job_request_json = serde_json::to_string(&job_request).map_err(|e| {
			RpcError::internal_error(&format!("Unable to serialize job request, {}", e))
		})?;
		debug!(
			"(Server ID: {}) sending block {} with id {} to stratum clients",
			self.id, job_template.height, job_template.job_id,
		);
		self.workers
			.broadcast(job_request_json)
			.map_err(BroadcastJobError::Workers)
	}

	fn disconnect_workers(&self, worker_refs: Vec<WorkerRef>, reason: &str) {
		for worker_ref in worker_refs {
			match self.workers.get_worker(&worker_ref.id) {
				Some(worker) if worker.connection_id == worker_ref.connection_id => {
					warn!(
						"(Server ID: {}) Disconnecting worker {} connection {}: {}",
						self.id, worker_ref.id, worker_ref.connection_id, reason
					);
					if let Err(e) = worker.trigger_kill_switch() {
						error!(
							"(Server ID: {}) Failed to disconnect worker {} connection {}: {}",
							self.id, worker_ref.id, worker_ref.connection_id, e
						);
					}
				}
				Some(worker) => {
					debug!(
						"(Server ID: {}) Worker {} connection {} was replaced by connection {}; skipping disconnect: {}",
						self.id, worker_ref.id, worker_ref.connection_id, worker.connection_id, reason
					);
				}
				None => {
					debug!(
						"(Server ID: {}) Worker {} connection {} already disconnected: {}",
						self.id, worker_ref.id, worker_ref.connection_id, reason
					);
				}
			}
		}
	}

	pub fn run(&self, config: &StratumServerConfig, tx_pool: &ServerTxPool) -> Result<(), Error> {
		debug!("Run main loop");
		let mut block_rebuild_deadline = Instant::now();
		let head = self.chain.head().map_err(|e| {
			Error::ServerError(format!("StratumServer::run, unable to get head, {}", e))
		})?;
		let mut current_hash = head.prev_block_h;

		let worker_checking_period_ms = if self.config.worker_login_timeout_ms <= 0 {
			1000
		} else {
			min(1000, self.config.worker_login_timeout_ms as u64)
		};
		let worker_checking_period = Duration::from_millis(worker_checking_period_ms);
		let ip_pool_history_ms = ip_pool_ban_history_ms(self.config.ip_pool_ban_history_s)?;
		let ip_pool_history = Duration::from_millis(ip_pool_history_ms);
		let ip_pool_checking_period = Duration::from_millis(ip_pool_history_ms / 10);

		let mut next_worker_checking = checked_instant_add(
			Instant::now(),
			worker_checking_period,
			"worker checking period",
		)?;
		let mut next_ip_pool_checking = checked_instant_add(
			Instant::now(),
			ip_pool_checking_period,
			"ip pool checking period",
		)?;
		let mining_wallet_client =
			HttpClient::new(self.chain.get_context_id(), Duration::from_secs(5), None);

		let mut secp = Secp256k1::with_caps(ContextFlag::Commit).map_err(|e| {
			Error::ServerError(format!(
				"StratumServer::run, unable create secp instance, {}",
				e
			))
		})?;

		loop {
			if self.stop_state.is_stopped() {
				break;
			}

			// get the latest chain state
			let head = self.chain.head().map_err(|e| {
				Error::ServerError(format!("StratumServer::run, unable to get head, {}", e))
			})?;
			let latest_hash = head.last_block_h;

			// While syncing, skip new jobs but keep worker maintenance running.
			if !self.sync_state.get_status().is_syncing()
				&& (current_hash != latest_hash || Instant::now() >= block_rebuild_deadline)
			{
				{
					debug!("resend updated block");
					let wallet_listener_url = if !config.burn_reward {
						Some(config.wallet_listener_url.clone())
					} else {
						None
					};
					let current_block_fees = {
						let state = self.current_state.read();
						state.current_block_fees.clone()
					};
					// Build the new block (version)
					// get_block retries transient failures until a template is available or
					// shutdown is requested, delaying login-timeout and IP maintenance below.
					// This is an accepted availability tradeoff: persistent build failures
					// already prevent fresh mining jobs. The listener continues running but
					// independently enforces workers_connection_limit, bounding retained
					// connections, and maintenance resumes after recovery. This delay alone
					// does not establish a separate mining outage; independent maintenance
					// would be a responsiveness improvement.
					let built_block = match mine_block::get_block(
						&mut secp,
						&self.chain,
						tx_pool,
						current_block_fees,
						wallet_listener_url,
						&mining_wallet_client,
						&self.stop_state,
					) {
						Ok(built_block) => built_block,
						Err(e) => {
							error!("Build block error {}", e);
							if matches!(&e, crate::common::types::Error::WalletBinding(_)) {
								return Err(Error::ServerError(e.to_string()));
							}
							continue;
						}
					};
					let new_parent_hash = built_block.parent_hash;
					let clear_blocks = current_hash != new_parent_hash;

					let current_difficulty = {
						let mut state = self.current_state.write();

						// scaled difficulty
						state.current_difficulty = (built_block.block.header.total_difficulty()
							- built_block.parent_header.total_difficulty())
						.map_err(|e| {
							Error::DataOverflow(format!(
								"StratumServer::run, unable to find current_difficulty, {}",
								e
							))
						})?
						.to_num();

						state.current_block_fees = Some(built_block.fees.clone());

						current_hash = new_parent_hash;
						// set the minimum acceptable share unscaled difficulty for this block
						state.minimum_share_difficulty =
							cmp::min(config.minimum_share_difficulty, state.current_difficulty);

						state.current_difficulty
					};

					// set a new deadline for rebuilding with fresh transactions
					block_rebuild_deadline = checked_instant_add(
						Instant::now(),
						Duration::from_secs(u64::from(config.attempt_time_per_block)),
						"block rebuild deadline",
					)?;

					// Update the mining stats
					self.workers
						.update_block_height(built_block.block.header.height);
					self.workers.update_network_difficulty(current_difficulty);
					self.workers
						.update_network_hashrate(self.chain.get_context_id())
						.map_err(|e| {
							Error::ServerError(format!(
								"StratumServer::run, unable to update network hashrate, {}",
								e
							))
						})?;

					{
						let mut state = self.current_state.write();

						// If this is a new block we will clear the current_block version history
						if clear_blocks {
							state.clear_block_versions();
						}
						// Add this new block candidate onto our list of block versions for this height
						state.push_block_version(built_block.block)?;
					}
				}
				// Send this job to all connected workers
				match self.broadcast_job() {
					Ok(()) => {}
					Err(BroadcastJobError::Workers(worker_ids)) => {
						error!(
							"Stratum failed to broadcast job to workers {:?}; disconnecting",
							worker_ids
						);
						self.disconnect_workers(worker_ids, "job broadcast queue is unavailable");
					}
					Err(BroadcastJobError::Rpc(e)) => {
						// The caller has no useful recovery path for job build/serialization
						// failures here, so logging the error is sufficient.
						error!("Stratum failed to broadcast job, {:?}", e);
					}
				}
			}

			// Check workers login statuses and do IP pool maintaince
			let cur_time = Instant::now();

			if cur_time > next_worker_checking {
				next_worker_checking = checked_instant_add(
					cur_time,
					worker_checking_period,
					"worker checking period",
				)?;

				let enforce_login_timeout = self.config.worker_login_timeout_ms > 0;
				if config.ip_tracking || enforce_login_timeout {
					let mut banned_ips = if config.ip_tracking {
						self.ip_pool.get_banned_ips()
					} else {
						Default::default()
					};

					if config.ip_tracking {
						let mut extra_con = self
							.worker_connections
							.load(Ordering::Relaxed)
							.saturating_sub(self.config.workers_connection_limit);

						if extra_con > 0 {
							// we need to limit slash some connections.
							// Let's do that with least profitable IP adresses
							let mut ip_prof = self.ip_pool.get_ip_profitability();
							// Last to del first
							ip_prof.sort_by(|a, b| b.1.cmp(&a.1));

							while extra_con > 0 && !ip_prof.is_empty() {
								let prof = ip_prof.pop().ok_or_else(|| {
									Error::ServerError(
										"StratumServer::run, IP pool is empty".into(),
									)
								})?;
								warn!("Stratum need to clean {} connections. Will retire {} workers from IP {}", extra_con, prof.2, prof.0);
								extra_con = extra_con.saturating_sub(prof.2);
								banned_ips.insert(prof.0);
							}
						}
					}

					let login_timeout = if enforce_login_timeout {
						Duration::from_millis(self.config.worker_login_timeout_ms as u64)
					} else {
						Duration::ZERO
					};

					// we are working with a snapshot. Worker can be changed during the workflow.
					for mut w in self.workers.get_workers_list() {
						if self.config.ip_white_list.contains(&w.ip) {
							continue; // skipping all while listed workers. They can do whatever that want.
						}

						if enforce_login_timeout
							&& w.login.is_none()
							&& !w.authenticated
							&& w.create_time.elapsed() > login_timeout
						{
							let Some(w) = self
								.workers
								.mark_login_timeout_accounted(w.id, w.connection_id)
							else {
								continue;
							};
							// Mark the login timeout once before disconnect; cleanup only
							// removes active worker accounting.
							if config.ip_tracking {
								if let Err(e) = self.ip_pool.report_fail_login(&w.ip) {
									warn_ip_pool_accounting("login-timeout", w.id, &w.ip, e);
								}
							}
							warn!(
								"Worker id:{} ip:{} disconnected because of login timeout",
								w.id, w.ip
							);
							if let Err(e) = w.trigger_kill_switch() {
								error!(
									"Failed to disconnect worker {} after login timeout: {}",
									w.id, e
								);
							}
						} else if config.ip_tracking && banned_ips.contains(&w.ip) {
							// Cleaning all workers from the ban
							warn!(
								"Worker id:{} ip:{} banned because IP is in the kick out list",
								w.id, w.ip
							);

							// We don't want double ban just connected workers. Assume they are authenticated
							w.authenticated = true;
							if !self.workers.update_worker(&w) {
								error!("Stratum: failed to update worker {}", w.id);
							}

							if let Err(e) = w.trigger_kill_switch() {
								error!("Failed to disconnect worker {} after IP ban: {}", w.id, e);
							}
						}
					}
				}
			} else if cur_time > next_ip_pool_checking {
				next_ip_pool_checking = checked_instant_add(
					cur_time,
					ip_pool_checking_period,
					"ip pool checking period",
				)?;
				self.ip_pool.retire_old_events(ip_pool_history);
			}

			// sleep before restarting loop
			thread::sleep(Duration::from_millis(5));
		} // Main Loop
		info!("Stratum server exited");
		Ok(())
	}
}

// ----------------------------------------
// Worker Factory Thread Function
// Returned runtime must be kept for a server lifetime
fn accept_connections(
	stop_state: Arc<StopState>,
	listen_addr: SocketAddr,
	handler: Arc<StratumHandler>,
	startup_tx: std_mpsc::Sender<Result<(), String>>,
) {
	info!("Start tokio stratum server");

	if !handler.config.ip_white_list.is_empty() {
		warn!(
			"Stratum miners IP white list: {:?}",
			handler.config.ip_white_list
		);
	}
	if !handler.config.ip_black_list.is_empty() {
		warn!(
			"Stratum miners IP black list: {:?}",
			handler.config.ip_black_list
		);
	}

	if handler.config.ip_tracking {
		warn!("Stratum miners IP tracking is ACTIVE. Parameters - connection_limit:{} connection_pace(ms):{} ban_action_limit:{} shares_weight:{} login_timeout(ms):{} ban_history(ms):{}",
			  handler.config.workers_connection_limit,
			  handler.config.connection_pace_ms,
			  handler.config.ban_action_limit,
			  handler.config.shares_weight,
			  handler.config.worker_login_timeout_ms,
			  handler.config.ip_pool_ban_history_s,
		);
	} else {
		warn!("Stratum miners IP tracking is disabled. You might enable it if you are running public mining pool and expecting any attacks.");
	}

	let runtime_startup_tx = startup_tx.clone();
	let task = async move {
		let listener = match TcpListener::bind(&listen_addr).await {
			Ok(listener) => {
				let _ = startup_tx.send(Ok(()));
				listener
			}
			Err(e) => {
				let msg = format!("Failed to bind to listen address {}, {}", listen_addr, e);
				error!("Stratum: {}", msg);
				let _ = startup_tx.send(Err(msg));
				return;
			}
		};

		let mut accept_error_backoff_ms = STRATUM_ACCEPT_ERROR_INITIAL_BACKOFF_MS;
		let workers_for_shutdown = handler.workers.clone();
		let server = async_stream::stream! {
			loop {
				if stop_state.is_stopped() {
					trigger_worker_shutdown(&workers_for_shutdown);
					break;
				}

				match tokio::time::timeout(Duration::from_secs(1), listener.accept()).await {
					Ok(Ok((socket, peer_addr))) => {
						if stop_state.is_stopped() {
							drop(socket);
							trigger_worker_shutdown(&workers_for_shutdown);
							break;
						}
						accept_error_backoff_ms = STRATUM_ACCEPT_ERROR_INITIAL_BACKOFF_MS;
						yield (socket, peer_addr);
					}
					Ok(Err(e)) => {
						let backoff = Duration::from_millis(accept_error_backoff_ms);
						error!("accept error = {:?}; backing off for {:?}", e, backoff);
						tokio::time::sleep(backoff).await;
						accept_error_backoff_ms = accept_error_backoff_ms
							.saturating_mul(2)
							.min(STRATUM_ACCEPT_ERROR_MAX_BACKOFF_MS);
						continue;
					}
					Err(_) => {
						// timeout
						accept_error_backoff_ms = STRATUM_ACCEPT_ERROR_INITIAL_BACKOFF_MS;
						continue;
					}
				}
			}
		}
		.for_each(move |(socket, peer_addr)| {
			let ip = peer_addr.ip().to_string();

			let handler = handler.clone();

				async move {
					let config = &handler.config;

					// IP lists are expected to contain IPv4 addresses and use exact text matching.
					// For other address forms, users must explicitly list all required variants
					// as rendered by peer_addr.ip().to_string(), including IPv4-mapped IPv6.
					let ip_is_white_listed = config.ip_white_list.contains(&ip);
					let accepting_connection = if ip_is_white_listed {
						true
					} else if config.ip_black_list.contains(&ip) {
						warn!(
							"Stratum rejecting new connection for {}, it is in black list",
							ip
						);
						false
					} else if config.ip_tracking && handler.ip_pool.is_banned(&ip, true) {
						warn!("Rejecting connection from ip {} because ip_tracking is active and that ip is banned.", ip);
						false
					} else {
						true
					};

					if !accepting_connection {
						let mut socket = socket;
						let _ = socket.shutdown().await;
						return;
					}

					if !reserve_worker_connection(&handler) {
						warn!(
							"Stratum rejecting new connection from {} because workers_connection_limit {} is reached",
							ip, config.workers_connection_limit
						);
						let mut socket = socket;
						let _ = socket.shutdown().await;
						return;
					}

					if ip_is_white_listed {
						info!(
							"Stratum accepting new connection for {}, it is in white list",
							ip
						);
					} else {
						info!("Stratum accepting new connection for {}", ip);
					}

					let ip_pool = handler.ip_pool.clone();

					// Worker IO channels
					let (tx, mut rx) = mpsc::channel(WORKER_RESPONSE_QUEUE_CAPACITY);

					// Worker killer switch
					let (kill_switch, kill_switch_receiver) = oneshot::channel::<()>();

					let worker_id = match handler.workers.add_worker(ip.clone(), tx, kill_switch) {
						Ok(worker_id) => worker_id,
						Err(e) => {
							error!("Unable to register stratum worker for ip {}: {}", ip, e);
							release_worker_connection(&handler);
							let mut socket = socket;
							let _ = socket.shutdown().await;
							return;
						}
					};
					info!("Worker {} connected", worker_id);
					ip_pool.add_worker(&ip);

					let framed = Framed::new(
						socket,
						LinesCodec::new_with_max_length(MAX_STRATUM_LINE_LENGTH),
					);
                    let (mut writer, mut reader) = framed.split();

                    let h = handler.clone();
                    let workers = h.workers.clone();
                    let ip_clone = ip.clone();
                    let ip_clone2 = ip.clone();
                    let ip_pool_clone2 = ip_pool.clone();
                    let ip_pool_clone3 = ip_pool.clone();
                    let ip_disconnect = ip.clone();
                    let ip_pool_disconnect = ip_pool.clone();

					let read = async move {
						loop {
							let next = tokio::time::timeout(
								Duration::from_secs(300), // waiting any response from worker for 5 minutes. Should be enough
								reader.try_next(),
							)
							.await;

							match next {
								Ok(Ok(Some(line))) => {
									if !line.is_empty() {
										let request = serde_json::from_str(&line).map_err(|e| {
											let report = ip_pool_clone3.report_fail_noise(&ip_clone2);
											if let Err(accounting_err) = report {
												warn_ip_pool_accounting(
													"bad-traffic",
													worker_id,
													&ip_clone2,
													accounting_err,
												);
											}
											error!("error serializing line: {}", e)
										})?;
										debug!("{}", rpc_request_log_metadata(&request, worker_id));
										let resp = h.handle_rpc_requests(request, worker_id, &ip_clone);
										if !workers.send_to(&worker_id, resp) {
											warn!(
												"Unable to send response to worker {}; disconnecting",
												worker_id
											);
											break;
										}
									}
								}
								Ok(Ok(None)) => {
									// Peer closed
									break;
								}
								Ok(Err(e)) => {
									let report = ip_pool_clone2.report_fail_noise(&ip_clone2);
									if let Err(accounting_err) = report {
										warn_ip_pool_accounting(
											"bad-traffic",
											worker_id,
											&ip_clone2,
											accounting_err,
										);
									}
									error!("error processing request to stratum, {}", e);
									break;
								}
								Err(_) => {
									// Idle timeout, drop connection to avoid CLOSE_WAIT leaks
									warn!(
										"Stratum read idle timeout for worker {}, ip {}",
										worker_id, ip_clone2
									);
									break;
								}
							}
						}

						Result::<_, ()>::Ok(())
					};

					let write = async move {
						while let Some(line) = rx.recv().await {
							// No need to add line separator for the client, because
							// Frames with LinesCodec does that.
							tokio::time::timeout(
								Duration::from_secs(10),
								writer.send(line),
							)
								.await
								.map_err(|_| {
									error!(
										"stratum cannot send data to worker, send timed out"
									)
								})?
								.map_err(|e| {
									error!("stratum cannot send data to worker, {}", e)
								})?;
						}
						Result::<_, ()>::Ok(())
					};

					let task_handler = handler.clone();
					let task_ip_pool_disconnect = ip_pool_disconnect.clone();
					let task_ip_disconnect = ip_disconnect.clone();
					let task = async move {
						run_worker_io(read, write, kill_switch_receiver).await;
						cleanup_worker_registration(
							&task_handler,
							&task_ip_pool_disconnect,
							worker_id,
							&task_ip_disconnect,
							"worker disconnect",
						);
						info!("Worker {} disconnected", worker_id);
					};
					match global_runtime() {
						Ok(runtime) => {
							runtime.spawn(task);
						}
						Err(e) => {
							error!("Unable to spawn stratum worker task: {}", e);
							drop(task);
							cleanup_worker_registration(
								&handler,
								&ip_pool,
								worker_id,
								&ip,
								"worker spawn failure",
							);
						}
					}
                }
            });
		server.await
	};

	if let Err(e) = run_global_async_block(task) {
		let msg = format!("Unable to accept stratum connection, {}", e);
		error!("{}", msg);
		let _ = runtime_startup_tx.send(Err(msg));
	}
}

// ----------------------------------------
// Mwc Stratum Server

pub struct StratumServer {
	id: String,
	config: StratumServerConfig,
	chain: Arc<mwc_chain::Chain>,
	pub tx_pool: ServerTxPool,
	sync_state: Arc<NodeSyncStatus>,
	stop_state: Arc<StopState>,
	stratum_stats: Arc<StratumStats>,
	ip_pool: Arc<connections::StratumIpPool>,
	worker_connections: Arc<AtomicU32>,
	startup_status_tx: Option<StratumStartupStatusTx>,
}

impl StratumServer {
	/// Creates a new Stratum Server.
	pub fn new(
		config: StratumServerConfig,
		chain: Arc<mwc_chain::Chain>,
		tx_pool: ServerTxPool,
		stratum_stats: Arc<StratumStats>,
		ip_pool: Arc<connections::StratumIpPool>,
		sync_state: Arc<NodeSyncStatus>,
		stop_state: Arc<StopState>,
	) -> StratumServer {
		StratumServer {
			id: String::from("0"),
			config,
			chain,
			tx_pool,
			sync_state: sync_state,
			stratum_stats: stratum_stats,
			ip_pool,
			worker_connections: Arc::new(AtomicU32::new(0)),
			stop_state,
			startup_status_tx: None,
		}
	}

	fn join_listener_thread(&self, listener_th: thread::JoinHandle<()>) -> Result<(), Error> {
		let result = if let Err(panic) = listener_th.join() {
			let panic_msg = panic
				.downcast_ref::<&str>()
				.map(|msg| (*msg).to_string())
				.or_else(|| panic.downcast_ref::<String>().cloned())
				.unwrap_or_else(|| "unknown panic payload".to_string());
			error!("Stratum listener thread panicked: {}", panic_msg);
			self.stop_state.stop();
			Err(Error::ServerError(format!(
				"Stratum listener thread panicked: {}",
				panic_msg
			)))
		} else {
			Ok(())
		};

		self.stratum_stats
			.is_running
			.store(false, Ordering::Relaxed);
		result
	}

	pub(crate) fn set_startup_status_tx(&mut self, startup_status_tx: StratumStartupStatusTx) {
		self.startup_status_tx = Some(startup_status_tx);
	}

	/// "main()" - Starts the stratum-server. Creates a thread to listen for
	/// connections, then enters a loop, building a new block on top of the
	/// existing chain anytime required and sending that to the connected
	/// stratum miner, proxy, or pool, and accepts full solutions to be
	/// submitted.
	pub fn run_loop(&mut self, proof_size: usize) -> Result<(), Error> {
		let startup_status_tx = self.startup_status_tx.take();
		self.run_loop_impl(proof_size, startup_status_tx)
	}

	fn run_loop_impl(
		&mut self,
		proof_size: usize,
		mut startup_status_tx: Option<StratumStartupStatusTx>,
	) -> Result<(), Error> {
		info!(
			"(Server ID: {}) Starting stratum server with proof_size = {}",
			self.id, proof_size
		);

		let stratum_server_addr = match &self.config.stratum_server_addr {
			Some(adr) => adr.clone(),
			None => {
				let err =
					Error::Config("Invalid config. 'stratum_server_addr' is not defined.".into());
				error!("{}", err);
				report_startup_status(&mut startup_status_tx, Err(err.to_string()));
				return Err(err);
			}
		};

		let listen_addr = match stratum_server_addr.parse() {
			Ok(addr) => addr,
			Err(e) => {
				let err = Error::Config(format!(
					"Stratum: Incorrect address {}, exiting...  Error: {}",
					stratum_server_addr, e
				));
				error!("{}", err);
				report_startup_status(&mut startup_status_tx, Err(err.to_string()));
				return Err(err);
			}
		};

		let handler = match StratumHandler::from_stratum(&self) {
			Ok(handler) => Arc::new(handler),
			Err(e) => {
				error!("Invalid stratum config, exiting... {}", e);
				report_startup_status(&mut startup_status_tx, Err(e.to_string()));
				return Err(e);
			}
		};
		let h = handler.clone();

		let stop_state = self.stop_state.clone();
		let (startup_tx, startup_rx) = std_mpsc::channel();
		let listener_th = thread::Builder::new()
			.name("stratum_listener".to_string())
			.spawn(move || {
				accept_connections(stop_state, listen_addr, h, startup_tx);
			});

		let listener_th = match listener_th {
			Ok(thr) => thr,
			Err(e) => {
				let err =
					Error::ServerError(format!("Failed to start stratum listener thread, {}", e));
				error!("{}", err);
				report_startup_status(&mut startup_status_tx, Err(err.to_string()));
				return Err(err);
			}
		};

		match startup_rx.recv_timeout(Duration::from_secs(10)) {
			Ok(Ok(())) => {}
			Ok(Err(e)) => {
				let err = Error::ServerError(format!("Failed to start stratum listener, {}", e));
				error!("{}", err);
				report_startup_status(&mut startup_status_tx, Err(err.to_string()));
				self.stop_state.stop();
				self.join_listener_thread(listener_th)?;
				return Err(err);
			}
			Err(std_mpsc::RecvTimeoutError::Timeout) => {
				let err =
					Error::ServerError("Timed out waiting for stratum listener startup".into());
				error!("{}", err);
				report_startup_status(&mut startup_status_tx, Err(err.to_string()));
				self.stop_state.stop();
				self.join_listener_thread(listener_th)?;
				return Err(err);
			}
			Err(std_mpsc::RecvTimeoutError::Disconnected) => {
				let err = Error::ServerError(
					"Stratum listener exited before reporting startup status".into(),
				);
				error!("{}", err);
				report_startup_status(&mut startup_status_tx, Err(err.to_string()));
				self.stop_state.stop();
				self.join_listener_thread(listener_th)?;
				return Err(err);
			}
		}

		// We have started
		self.stratum_stats.is_running.store(true, Ordering::Relaxed);
		// Safe: min_edge_bits is a u8 consensus edge size; widening to u16 and
		// adding one stays far below u16::MAX.
		let edge_bits = u16::from(global::min_edge_bits(self.chain.get_context_id())) + 1;
		self.stratum_stats
			.edge_bits
			.store(edge_bits, Ordering::Relaxed);
		self.stratum_stats
			.minimum_share_difficulty
			.store(self.config.minimum_share_difficulty, Ordering::Relaxed);

		warn!("Stratum server started on {}", stratum_server_addr);
		report_startup_status(&mut startup_status_tx, Ok(()));

		// Initial Loop. Waiting node complete syncing
		while self.sync_state.get_status().is_syncing() && !self.stop_state.is_stopped() {
			thread::sleep(Duration::from_millis(50));
		}

		if let Err(e) = handler.run(&self.config, &self.tx_pool) {
			error!("Stratum exiting because of handler run error, {}", e);
			self.stop_state.stop();
			self.join_listener_thread(listener_th)?;
			return Err(e);
		}

		self.join_listener_thread(listener_th)
	} // fn run_loop()
} // StratumServer

// Utility function to parse a JSON RPC parameter object, returning a proper
// error if things go wrong.
fn parse_params<T>(params: Option<Value>) -> Result<T, RpcError>
where
	for<'de> T: serde::Deserialize<'de>,
{
	params
		.and_then(|v| serde_json::from_value(v).ok())
		.ok_or_else(RpcError::invalid_request)
}

#[cfg(test)]
mod tests {
	use super::*;
	use mwc_crates::futures::poll;
	use mwc_crates::tempfile::TempDir;
	use mwc_crates::tokio::io::AsyncReadExt;
	use mwc_keychain;
	use mwc_keychain::Keychain;
	use std::collections::HashSet;

	struct SubmitFixture {
		handler: StratumHandler,
		params: Value,
		_chain_dir: TempDir,
	}

	impl SubmitFixture {
		fn new() -> Self {
			global::set_local_chain_type(global::ChainTypes::AutomatedTesting);
			global::set_local_nrd_enabled(false);
			let mut secp = Secp256k1::with_caps(ContextFlag::Commit).unwrap();
			let chain_dir = TempDir::new().unwrap();
			let chain = Arc::new(
				mwc_chain::Chain::init(
					&secp,
					0,
					chain_dir.path().to_str().unwrap().into(),
					Arc::new(mwc_chain::types::NoopAdapter {}),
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
			// Mine a real block so the same fixture can exercise both the share
			// path and submission to the chain when share tracking is full.
			let parent = chain.head_header().unwrap();
			let keychain = mwc_keychain::ExtKeychain::from_seed(&secp, &[42; 32], false).unwrap();
			let builder = mwc_core::libtx::ProofBuilder::new(&secp, &keychain).unwrap();
			let key = mwc_keychain::ExtKeychain::derive_key_id(1, 1, 0, 0, 0).unwrap();
			let binding = chain
				.coinbase_binding_for_template(
					&secp,
					&parent,
					&mwc_core::core::TransactionBody::empty(),
				)
				.unwrap();
			let (output, kernel, _) = mwc_core::libtx::reward::output_s2c(
				0,
				&keychain,
				&builder,
				&key,
				0,
				1,
				&mut secp,
				binding.digest().unwrap(),
			)
			.unwrap();
			let next = mwc_core::consensus::next_difficulty(
				0,
				1,
				chain.difficulty_iter().unwrap(),
				&mut mwc_core::consensus::DifficultyCache::new(),
			)
			.unwrap();
			let mut block =
				Block::new(0, &parent, &[], next.difficulty, (output, kernel), &secp).unwrap();
			block.header.timestamp = parent.timestamp + mwc_crates::chrono::Duration::seconds(60);
			block.header.pow.secondary_scaling = next.secondary_scaling;
			chain.set_txhashset_roots(&secp, &mut block).unwrap();
			pow::pow_size(
				0,
				&mut block.header,
				next.difficulty,
				global::proofsize(0),
				global::min_edge_bits(0),
			)
			.unwrap();
			assert!(block.header.pow.to_difficulty(0, 1).unwrap().to_num() < u64::MAX);
			let params = serde_json::json!({
				"height": 1, "job_id": 0, "nonce": block.header.pow.nonce,
				"edge_bits": block.header.pow.proof.edge_bits, "pow": block.header.pow.proof.nonces,
			});
			let mut state = StratumState::new(1);
			state.current_difficulty = u64::MAX;
			state.push_block_version(block).unwrap();
			let mut config = StratumServerConfig::default();
			config.ip_tracking = true;
			let handler = StratumHandler {
				id: "share-test".into(),
				workers: Arc::new(WorkersList::new(Arc::new(StratumStats::default()))),
				sync_state: Arc::new(NodeSyncStatus::new(false)),
				stop_state: Arc::new(StopState::new()),
				chain,
				current_state: Arc::new(RecursiveRwLock::new(state)),
				ip_pool: Arc::new(connections::StratumIpPool::new(5, 5, -1)),
				worker_connections: Arc::new(AtomicU32::new(0)),
				config,
			};
			Self {
				handler,
				params,
				_chain_dir: chain_dir,
			}
		}

		fn add_worker(&self, ip: &String) -> usize {
			self.handler.ip_pool.add_worker(ip);
			add_test_worker(&self.handler.workers, ip)
		}

		fn submit(&self, worker_id: usize, ip: &String, params: Value, id: u32) -> Value {
			let request = RpcRequest {
				id: JsonId::IntId(id),
				jsonrpc: "2.0".into(),
				method: "submit".into(),
				params: Some(params),
			};
			serde_json::from_str(&self.handler.handle_rpc_requests(request, worker_id, ip)).unwrap()
		}
	}

	#[test]
	fn submit_replay_does_not_credit_worker_or_ip() {
		let fixture = SubmitFixture::new();
		let ip = "192.0.2.1".to_string();
		let worker = fixture.add_worker(&ip);
		assert_eq!(
			fixture.submit(worker, &ip, fixture.params.clone(), 1)["result"],
			"ok"
		);
		for id in 2..=12 {
			let response = fixture.submit(worker, &ip, fixture.params.clone(), id);
			assert_eq!(response["error"]["code"], RpcError::duplicate_share().code);
		}
		let other_ip = "192.0.2.2".to_string();
		let other_worker = fixture.add_worker(&other_ip);
		let response = fixture.submit(other_worker, &other_ip, fixture.params.clone(), 13);
		assert_eq!(response["error"]["code"], RpcError::duplicate_share().code);
		assert_eq!(
			fixture
				.handler
				.workers
				.get_stats(worker)
				.unwrap()
				.num_accepted,
			1
		);
		assert_eq!(
			fixture
				.handler
				.workers
				.get_stats(worker)
				.unwrap()
				.num_rejected,
			11
		);
		assert_eq!(
			fixture
				.handler
				.workers
				.get_stats(other_worker)
				.unwrap()
				.num_accepted,
			0
		);
		assert_eq!(
			fixture.handler.ip_pool.get_ip_info(&ip).unwrap().ok_shares,
			1
		);
		assert_eq!(
			fixture
				.handler
				.ip_pool
				.get_ip_info(&other_ip)
				.unwrap()
				.ok_shares,
			0
		);
		for _ in 0..40 {
			fixture.handler.ip_pool.report_fail_noise(&ip).unwrap();
		}
		assert!(fixture.handler.ip_pool.is_banned(&ip, false));
	}

	#[test]
	fn invalid_share_does_not_reserve_hash() {
		let fixture = SubmitFixture::new();
		let ip = "192.0.2.1".to_string();
		let worker = fixture.add_worker(&ip);
		let mut block = fixture
			.handler
			.current_state
			.read()
			.get_block_version(0)
			.unwrap();
		let original_hash = block.hash(0).unwrap();
		loop {
			block.header.pow.nonce = block.header.pow.nonce.wrapping_add(1);
			if pow::verify_size(0, &block.header).is_err() {
				break;
			}
		}
		// Header hashes identify the proof; changing the header nonce alone
		// must not let an invalid submission reserve a valid miner's proof hash.
		assert_eq!(block.hash(0).unwrap(), original_hash);
		let mut invalid = fixture.params.clone();
		invalid["nonce"] = block.header.pow.nonce.into();
		let response = fixture.submit(worker, &ip, invalid, 1);
		assert_eq!(response["error"]["code"], RpcError::cannot_validate().code);
		assert!(fixture
			.handler
			.current_state
			.read()
			.accepted_share_hashes
			.is_empty());
		assert_eq!(
			fixture.submit(worker, &ip, fixture.params.clone(), 2)["result"],
			"ok"
		);
	}

	#[test]
	fn concurrent_submissions_credit_share_once() {
		let fixture = SubmitFixture::new();
		let workers: Vec<_> = (1..=8)
			.map(|n| {
				let ip = format!("192.0.2.{}", n);
				(fixture.add_worker(&ip), ip)
			})
			.collect();
		let barrier = std::sync::Barrier::new(workers.len());
		let responses = thread::scope(|scope| {
			let handles: Vec<_> = workers
				.iter()
				.map(|(worker, ip)| {
					let fixture = &fixture;
					let barrier = &barrier;
					scope.spawn(move || {
						global::set_local_chain_type(global::ChainTypes::AutomatedTesting);
						global::set_local_nrd_enabled(false);
						barrier.wait();
						fixture.submit(*worker, ip, fixture.params.clone(), 1)
					})
				})
				.collect();
			handles
				.into_iter()
				.map(|handle| handle.join().unwrap())
				.collect::<Vec<_>>()
		});
		assert_eq!(responses.iter().filter(|r| r["result"] == "ok").count(), 1);
		assert_eq!(
			responses
				.iter()
				.filter(|r| r["error"]["code"] == RpcError::duplicate_share().code)
				.count(),
			7
		);
		assert_eq!(
			workers
				.iter()
				.map(|(id, _)| fixture.handler.workers.get_stats(*id).unwrap().num_accepted)
				.sum::<u64>(),
			1
		);
		assert_eq!(
			workers
				.iter()
				.map(|(_, ip)| fixture.handler.ip_pool.get_ip_info(ip).unwrap().ok_shares)
				.sum::<usize>(),
			1
		);
	}

	#[test]
	fn full_share_history_evicts_and_accepts_new_shares_and_blocks() {
		let fixture = SubmitFixture::new();
		let ip = "192.0.2.1".to_string();
		let worker = fixture.add_worker(&ip);
		let capacity = {
			let mut state = fixture.handler.current_state.write();
			for n in 0..MAX_TRACKED_SHARES {
				state
					.record_share(0, Hash::from_vec(&n.to_le_bytes()))
					.unwrap();
			}
			assert_eq!(
				state
					.record_share(0, Hash::from_vec(&0usize.to_le_bytes()))
					.unwrap_err()
					.code,
				RpcError::duplicate_share().code
			);
			state.accepted_share_hashes.capacity()
		};
		let response = fixture.submit(worker, &ip, fixture.params.clone(), 1);
		assert_eq!(response["result"], "ok");
		assert_eq!(
			fixture
				.handler
				.workers
				.get_stats(worker)
				.unwrap()
				.num_accepted,
			1
		);
		let info = fixture.handler.ip_pool.get_ip_info(&ip).unwrap();
		assert_eq!(info.ok_shares, 1);
		assert_eq!(
			info.failed_requests, 0,
			"capacity exhaustion must not penalize the miner"
		);
		let response = fixture.submit(worker, &ip, fixture.params.clone(), 2);
		assert_eq!(response["error"]["code"], RpcError::duplicate_share().code);
		{
			let mut state = fixture.handler.current_state.write();
			assert_eq!(state.accepted_share_hashes.len(), MAX_TRACKED_SHARES);
			assert!(state.accepted_share_hashes.capacity() <= capacity);
			let share_hash = state.get_block_version(0).unwrap().hash(0).unwrap();
			assert!(state.accepted_share_hashes.contains(&share_hash));
			let evicted: Vec<_> = (0..MAX_TRACKED_SHARES)
				.map(|n| Hash::from_vec(&n.to_le_bytes()))
				.filter(|hash| !state.accepted_share_hashes.contains(hash))
				.collect();
			assert_eq!(
				evicted.len(),
				1,
				"new share must evict exactly one old hash"
			);
			// This is the deliberate tradeoff of random eviction: a forgotten
			// share can be recorded again. The replacement must remain bounded.
			state.record_share(0, evicted[0]).unwrap();
			assert!(state.accepted_share_hashes.contains(&evicted[0]));
			for n in MAX_TRACKED_SHARES..MAX_TRACKED_SHARES + 1024 {
				state
					.record_share(0, Hash::from_vec(&n.to_le_bytes()))
					.unwrap();
				assert_eq!(state.accepted_share_hashes.len(), MAX_TRACKED_SHARES);
				assert!(state.accepted_share_hashes.capacity() <= capacity);
			}
			state.current_difficulty = 1;
		}
		let response = fixture.submit(worker, &ip, fixture.params.clone(), 4);
		assert!(response["result"]
			.as_str()
			.unwrap()
			.starts_with("blockfound - "));
		assert_eq!(fixture.handler.chain.head().unwrap().height, 1);
		assert_eq!(
			fixture
				.handler
				.workers
				.get_stats(worker)
				.unwrap()
				.num_accepted,
			2
		);
		assert_eq!(
			fixture
				.handler
				.current_state
				.read()
				.accepted_share_hashes
				.len(),
			MAX_TRACKED_SHARES
		);
		let response = fixture.submit(worker, &ip, fixture.params.clone(), 5);
		assert!(response["error"].is_object());
		assert_eq!(
			fixture.handler.ip_pool.get_ip_info(&ip).unwrap().ok_shares,
			2
		);
	}

	#[test]
	fn share_tracking_survives_job_rotation_and_resets_with_chain_tip() {
		global::set_local_chain_type(global::ChainTypes::AutomatedTesting);
		let mut state = StratumState::new(1);
		let hash = Hash::from_vec(&[42; 32]);
		state.push_block_version(Block::default(0)).unwrap();
		state.record_share(0, hash).unwrap();
		for _ in 0..MAX_CURRENT_BLOCK_VERSIONS {
			state.push_block_version(Block::default(0)).unwrap();
		}
		assert_eq!(
			state.record_share(0, hash).unwrap_err().code,
			RpcError::too_late().code
		);
		let job_id = state.latest_job_id().unwrap();
		assert_eq!(
			state.record_share(job_id, hash).unwrap_err().code,
			RpcError::duplicate_share().code
		);
		assert_eq!(state.accepted_share_hashes.len(), 1);
		state.clear_block_versions();
		assert!(state.accepted_share_hashes.is_empty());
		assert_eq!(
			state.record_share(job_id, hash).unwrap_err().code,
			RpcError::too_late().code
		);
		state.push_block_version(Block::default(0)).unwrap();
		assert_eq!(
			state.record_share(job_id, hash).unwrap_err().code,
			RpcError::too_late().code
		);
		state
			.record_share(state.latest_job_id().unwrap(), hash)
			.unwrap();
		assert_eq!(state.accepted_share_hashes.len(), 1);
	}

	enum WorkerDisconnect {
		Kill,
		ReadEof,
		WriteTimeout,
	}

	async fn assert_worker_disconnect_drops_blocked_io(disconnect: WorkerDisconnect) {
		let (socket, mut peer) = tokio::io::duplex(1);
		let (mut writer, mut reader) = Framed::new(
			socket,
			LinesCodec::new_with_max_length(MAX_STRATUM_LINE_LENGTH),
		)
		.split();
		let (tx, mut rx) = mpsc::channel(WORKER_RESPONSE_QUEUE_CAPACITY);
		tx.try_send("response longer than the transport buffer".to_string())
			.unwrap();
		let (kill_switch, kill_switch_receiver) = oneshot::channel();
		let send_timeout = match disconnect {
			WorkerDisconnect::WriteTimeout => Duration::from_millis(10),
			_ => Duration::from_secs(10),
		};
		let read = async move { reader.try_next().await.map(|_| ()).map_err(|_| ()) };
		let write = async move {
			while let Some(line) = rx.recv().await {
				tokio::time::timeout(send_timeout, writer.send(line))
					.await
					.map_err(|_| ())?
					.map_err(|_| ())?;
			}
			Ok(())
		};
		let mut io = Box::pin(run_worker_io(read, write, kill_switch_receiver));

		// Poll once to fill the one-byte transport and suspend the write. Keep the
		// peer's receiving side open and unread until disconnection has finished.
		assert!(poll!(io.as_mut()).is_pending());
		match disconnect {
			WorkerDisconnect::Kill => kill_switch.send(()).unwrap(),
			WorkerDisconnect::ReadEof => peer.shutdown().await.unwrap(),
			WorkerDisconnect::WriteTimeout => {}
		}
		tokio::time::timeout(Duration::from_secs(1), io)
			.await
			.expect("worker I/O must finish without waiting for the peer to read");

		assert!(
			tx.is_closed(),
			"the pending write must release its response queue"
		);
		let mut received = Vec::new();
		tokio::time::timeout(Duration::from_secs(1), peer.read_to_end(&mut received))
			.await
			.expect("both socket halves must be dropped before cleanup")
			.unwrap();
		assert_eq!(
			received, b"r",
			"disconnect must discard the buffered response"
		);
	}

	#[tokio::test]
	async fn worker_kill_drops_blocked_io() {
		assert_worker_disconnect_drops_blocked_io(WorkerDisconnect::Kill).await;
	}

	#[tokio::test]
	async fn worker_read_eof_drops_blocked_io() {
		assert_worker_disconnect_drops_blocked_io(WorkerDisconnect::ReadEof).await;
	}

	#[tokio::test]
	async fn worker_send_timeout_drops_blocked_io() {
		assert_worker_disconnect_drops_blocked_io(WorkerDisconnect::WriteTimeout).await;
	}

	#[test]
	fn internal_error_hides_diagnostic() {
		let rpc_error = RpcError::internal_error("Unknown worker with id 42");

		assert_eq!(-32603, rpc_error.code);
		assert_eq!("Internal error", rpc_error.message);
	}

	#[test]
	fn login_worker_returns_error_when_worker_update_fails() {
		let workers = WorkersList::new(Arc::new(StratumStats::default()));
		let params = LoginParams {
			login: "miner".to_string(),
			pass: "x".to_string(),
			agent: "test-agent".to_string(),
		};

		let rpc_error = login_worker(&workers, &0, params).unwrap_err();

		assert_eq!(-32603, rpc_error.code);
		assert_eq!("Internal error", rpc_error.message);
	}

	fn add_test_worker(workers: &WorkersList, ip: &str) -> usize {
		let (tx, _rx) = mpsc::channel(WORKER_RESPONSE_QUEUE_CAPACITY);
		let (kill_switch, _kill_rx) = oneshot::channel();
		workers.add_worker(ip.to_string(), tx, kill_switch).unwrap()
	}

	fn assert_worker_not_logged_in(err: RpcError) {
		assert_eq!(-32504, err.code);
		assert_eq!("Worker not logged in", err.message);
	}

	#[test]
	fn rpc_methods_require_login_when_login_timeout_enabled() {
		let workers = WorkersList::new(Arc::new(StratumStats::default()));
		let worker_id = add_test_worker(&workers, "192.0.2.1");
		let mut config = StratumServerConfig::default();
		config.worker_login_timeout_ms = 1000;

		for method in ["submit", "keepalive", "getjobtemplate", "status"] {
			let err =
				ensure_rpc_method_authorized(&workers, &config, method, worker_id, "192.0.2.1")
					.unwrap_err();
			assert_worker_not_logged_in(err);
		}
	}

	#[test]
	fn rpc_login_gate_uses_login_not_authenticated_marker() {
		let workers = WorkersList::new(Arc::new(StratumStats::default()));
		let worker_id = add_test_worker(&workers, "192.0.2.1");
		let connection_id = workers.get_worker(&worker_id).unwrap().connection_id;
		let marked_worker = workers
			.mark_login_timeout_accounted(worker_id, connection_id)
			.unwrap();
		let mut config = StratumServerConfig::default();
		config.worker_login_timeout_ms = 1000;

		assert!(marked_worker.authenticated);
		assert!(marked_worker.login.is_none());
		let err = ensure_rpc_method_authorized(&workers, &config, "submit", worker_id, "192.0.2.1")
			.unwrap_err();

		assert_worker_not_logged_in(err);
	}

	#[test]
	fn rpc_methods_allow_logged_in_workers_when_login_timeout_enabled() {
		let workers = WorkersList::new(Arc::new(StratumStats::default()));
		let worker_id = add_test_worker(&workers, "192.0.2.1");
		let mut config = StratumServerConfig::default();
		config.worker_login_timeout_ms = 1000;

		assert!(workers.login(&worker_id, "miner".to_string(), "agent".to_string()));

		for method in ["submit", "keepalive", "getjobtemplate", "status"] {
			ensure_rpc_method_authorized(&workers, &config, method, worker_id, "192.0.2.1")
				.unwrap();
		}
	}

	#[test]
	fn rpc_methods_allow_without_login_when_login_timeout_disabled() {
		let workers = WorkersList::new(Arc::new(StratumStats::default()));
		let worker_id = add_test_worker(&workers, "192.0.2.1");
		let config = StratumServerConfig::default();

		for method in ["submit", "keepalive", "getjobtemplate", "status"] {
			ensure_rpc_method_authorized(&workers, &config, method, worker_id, "192.0.2.1")
				.unwrap();
		}
	}

	#[test]
	fn rpc_methods_allow_whitelisted_ip_without_login() {
		let workers = WorkersList::new(Arc::new(StratumStats::default()));
		let worker_id = add_test_worker(&workers, "192.0.2.1");
		let mut config = StratumServerConfig::default();
		config.worker_login_timeout_ms = 1000;
		config.ip_white_list.insert("192.0.2.1".to_string());

		for method in ["submit", "keepalive", "getjobtemplate", "status"] {
			ensure_rpc_method_authorized(&workers, &config, method, worker_id, "192.0.2.1")
				.unwrap();
		}
	}

	#[test]
	fn rpc_login_gate_does_not_intercept_login_or_unknown_methods() {
		let workers = WorkersList::new(Arc::new(StratumStats::default()));
		let worker_id = add_test_worker(&workers, "192.0.2.1");
		let mut config = StratumServerConfig::default();
		config.worker_login_timeout_ms = 1000;

		ensure_rpc_method_authorized(&workers, &config, "login", worker_id, "192.0.2.1").unwrap();
		ensure_rpc_method_authorized(&workers, &config, "unknown", worker_id, "192.0.2.1").unwrap();
	}

	#[test]
	fn state_retains_only_latest_block_versions_with_stable_job_ids() {
		global::set_local_chain_type(global::ChainTypes::AutomatedTesting);
		let mut state = StratumState::new(1);

		for nonce in 0..(MAX_CURRENT_BLOCK_VERSIONS + 5) {
			let mut block = Block::default(0);
			block.header.pow.nonce = nonce as u64;
			state.push_block_version(block).unwrap();
		}

		assert_eq!(
			MAX_CURRENT_BLOCK_VERSIONS,
			state.current_block_versions.len()
		);
		assert_eq!(Some(104), state.latest_job_id());
		assert!(state.get_block_version(4).is_none());
		assert_eq!(5, state.get_block_version(5).unwrap().header.pow.nonce);
		assert_eq!(104, state.get_block_version(104).unwrap().header.pow.nonce);
		assert!(state.get_block_version(105).is_none());

		state.clear_block_versions();
		assert_eq!(None, state.latest_job_id());

		let mut block = Block::default(0);
		block.header.pow.nonce = 999;
		state.push_block_version(block).unwrap();

		assert_eq!(Some(105), state.latest_job_id());
		assert!(state.get_block_version(104).is_none());
		assert_eq!(999, state.get_block_version(105).unwrap().header.pow.nonce);
	}

	#[test]
	fn ip_pool_ban_history_rejects_invalid_window() {
		assert!(validate_ip_pool_ban_history_s(10).is_err());
		assert!(validate_ip_pool_ban_history_s(0).is_err());
		assert!(validate_ip_pool_ban_history_s(MIN_IP_POOL_BAN_HISTORY_S + 1).is_ok());
	}

	#[test]
	fn ip_pool_ban_history_rejects_millisecond_overflow() {
		assert!(ip_pool_ban_history_ms(u64::MAX / IP_POOL_BAN_HISTORY_MS_FACTOR).is_ok());
		assert!(ip_pool_ban_history_ms(u64::MAX / IP_POOL_BAN_HISTORY_MS_FACTOR + 1).is_err());
	}

	#[test]
	fn checked_instant_add_rejects_unrepresentable_deadline() {
		assert!(matches!(
			checked_instant_add(Instant::now(), Duration::MAX, "test"),
			Err(Error::DataOverflow(_))
		));
	}

	#[test]
	fn rpc_request_log_metadata_omits_login_params() {
		let json = r#"{"id":"1","method":"login","jsonrpc":"2.0","params":{"login":"miner-user","pass":"secret-password","agent":"test-agent"}}"#;
		let request: RpcRequest = serde_json::from_str(json).unwrap();

		let metadata = rpc_request_log_metadata(&request, 42);

		assert!(metadata.contains("worker_id=42"));
		assert!(metadata.contains("method=\"login\""));
		assert!(metadata.contains("id=StrId(\"1\")"));
		assert!(!metadata.contains("params"));
		assert!(!metadata.contains("pass"));
		assert!(!metadata.contains("secret-password"));
		assert!(!metadata.contains("miner-user"));
		assert!(!metadata.contains("test-agent"));
	}

	/// Tests deserializing an `RpcRequest` given a String as the id.
	#[test]
	fn test_request_deserialize_str() {
		let expected = RpcRequest {
			id: JsonId::StrId(String::from("1")),
			method: String::from("login"),
			jsonrpc: String::from("2.0"),
			params: None,
		};
		let json = r#"{"id":"1","method":"login","jsonrpc":"2.0","params":null}"#;
		let serialized: RpcRequest = serde_json::from_str(json).unwrap();

		assert_eq!(expected, serialized);
	}

	/// Tests serializing an `RpcRequest` given a String as the id.
	/// The extra step of deserializing again is due to associative structures not maintaining order.
	#[test]
	fn test_request_serialize_str() {
		let expected = r#"{"id":"1","method":"login","jsonrpc":"2.0","params":null}"#;
		let rpc = RpcRequest {
			id: JsonId::StrId(String::from("1")),
			method: String::from("login"),
			jsonrpc: String::from("2.0"),
			params: None,
		};
		let json_actual = serde_json::to_string(&rpc).unwrap();

		let expected_deserialized: RpcRequest = serde_json::from_str(expected).unwrap();
		let actual_deserialized: RpcRequest = serde_json::from_str(&json_actual).unwrap();

		assert_eq!(expected_deserialized, actual_deserialized);
	}

	/// Tests deserializing an `RpcResponse` given a String as the id.
	#[test]
	fn test_response_deserialize_str() {
		let expected = RpcResponse {
			id: JsonId::StrId(String::from("1")),
			method: String::from("login"),
			jsonrpc: String::from("2.0"),
			result: None,
			error: None,
		};
		let json = r#"{"id":"1","method":"login","jsonrpc":"2.0","params":null}"#;
		let serialized: RpcResponse = serde_json::from_str(json).unwrap();

		assert_eq!(expected, serialized);
	}

	/// Tests serializing an `RpcResponse` given a String as the id.
	/// The extra step of deserializing again is due to associative structures not maintaining order.
	#[test]
	fn test_response_serialize_str() {
		let expected = r#"{"id":"1","method":"login","jsonrpc":"2.0","params":null}"#;
		let rpc = RpcResponse {
			id: JsonId::StrId(String::from("1")),
			method: String::from("login"),
			jsonrpc: String::from("2.0"),
			result: None,
			error: None,
		};
		let json_actual = serde_json::to_string(&rpc).unwrap();

		let expected_deserialized: RpcResponse = serde_json::from_str(expected).unwrap();
		let actual_deserialized: RpcResponse = serde_json::from_str(&json_actual).unwrap();

		assert_eq!(expected_deserialized, actual_deserialized);
	}

	/// Tests deserializing an `RpcRequest` given an integer as the id.
	#[test]
	fn test_request_deserialize_int() {
		let expected = RpcRequest {
			id: JsonId::IntId(1),
			method: String::from("login"),
			jsonrpc: String::from("2.0"),
			params: None,
		};
		let json = r#"{"id":1,"method":"login","jsonrpc":"2.0","params":null}"#;
		let serialized: RpcRequest = serde_json::from_str(json).unwrap();

		assert_eq!(expected, serialized);
	}

	/// Tests serializing an `RpcRequest` given an integer as the id.
	/// The extra step of deserializing again is due to associative structures not maintaining order.
	#[test]
	fn test_request_serialize_int() {
		let expected = r#"{"id":1,"method":"login","jsonrpc":"2.0","params":null}"#;
		let rpc = RpcRequest {
			id: JsonId::IntId(1),
			method: String::from("login"),
			jsonrpc: String::from("2.0"),
			params: None,
		};
		let json_actual = serde_json::to_string(&rpc).unwrap();

		let expected_deserialized: RpcRequest = serde_json::from_str(expected).unwrap();
		let actual_deserialized: RpcRequest = serde_json::from_str(&json_actual).unwrap();

		assert_eq!(expected_deserialized, actual_deserialized);
	}

	/// Tests deserializing an `RpcResponse` given an integer as the id.
	#[test]
	fn test_response_deserialize_int() {
		let expected = RpcResponse {
			id: JsonId::IntId(1),
			method: String::from("login"),
			jsonrpc: String::from("2.0"),
			result: None,
			error: None,
		};
		let json = r#"{"id":1,"method":"login","jsonrpc":"2.0","params":null}"#;
		let serialized: RpcResponse = serde_json::from_str(json).unwrap();

		assert_eq!(expected, serialized);
	}

	/// Tests serializing an `RpcResponse` given an integer as the id.
	/// The extra step of deserializing again is due to associative structures not maintaining order.
	#[test]
	fn test_response_serialize_int() {
		let expected = r#"{"id":1,"method":"login","jsonrpc":"2.0","params":null}"#;
		let rpc = RpcResponse {
			id: JsonId::IntId(1),
			method: String::from("login"),
			jsonrpc: String::from("2.0"),
			result: None,
			error: None,
		};
		let json_actual = serde_json::to_string(&rpc).unwrap();

		let expected_deserialized: RpcResponse = serde_json::from_str(expected).unwrap();
		let actual_deserialized: RpcResponse = serde_json::from_str(&json_actual).unwrap();

		assert_eq!(expected_deserialized, actual_deserialized);
	}
}
