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

//! Blocks and blockheaders

use crate::consensus::{self, calc_mwc_block_overage, calc_mwc_block_reward, reward};
use crate::core::committed::{self, Committed};
use crate::core::compact_block::CompactBlock;
use crate::core::hash::{DefaultHashable, Hash, Hashed, ZERO_HASH};
use crate::core::{
	pmmr, transaction, Commitment, Inputs, KernelFeatures, Output, Transaction, TransactionBody,
	TxKernel, Weighting,
};
use crate::pow::{verify_size, Difficulty, Proof, ProofOfWork};
use crate::ser::{
	self, deserialize_network_default, serialize_network_default, DBReadable, DBReader,
	DBWriteable, DBWriter, NetworkReadable, NetworkReader, NetworkWriteable, NetworkWriter,
	PMMRable, Reader, Writer,
};
use crate::{global, pow};
use keychain::{self, BlindingFactor};
use mwc_crates::chrono;
use mwc_crates::chrono::prelude::{DateTime, Utc};
use mwc_crates::chrono::Duration;
use mwc_crates::log::{error, trace};
use mwc_crates::secp;
use mwc_crates::secp::s2c::Opening;
use mwc_crates::secp::Secp256k1;
use mwc_crates::serde::{self, Serialize};
use std::convert::TryFrom;
use util::from_hex;

/// Errors thrown by Block validation
#[derive(thiserror::Error, Debug)]
pub enum Error {
	/// The sum of output minus input commitments does not
	/// match the sum of kernel commitments
	#[error("Block Input/output vs kernel sum mismatch")]
	KernelSumMismatch,
	/// The total kernel sum on the block header is wrong
	#[error("Block Invalid total kernel sum")]
	InvalidTotalKernelSum,
	/// Same as above but for the coinbase part of a block, including reward
	#[error("Block Invalid total kernel sum plus reward")]
	CoinbaseSumMismatch,
	/// Bound blocks must contain exactly one coinbase output and kernel.
	#[error("Block must contain exactly one coinbase output and one coinbase kernel")]
	CoinbaseCardinality,
	/// Restrict block total weight.
	#[error("Block total weight is too heavy")]
	TooHeavy,
	/// Block version is invalid for a given block height
	#[error("Block version {0:?} is invalid")]
	InvalidBlockVersion(HeaderVersion),
	/// Block time is invalid
	#[error("Block time is invalid")]
	InvalidBlockTime,
	/// Invalid POW
	#[error("Invalid POW")]
	InvalidPow,
	/// Kernel not valid due to lock_height exceeding block header height
	#[error("Block lock_height {0} exceeding header height {1}")]
	KernelLockHeight(u64, u64),
	/// NRD kernels are not valid prior to HF3.
	#[error("NRD kernels are not valid prior to HF3")]
	NRDKernelPreHF3,
	/// NRD kernels are not valid if disabled locally via "feature flag".
	#[error("NRD kernels are not valid, disabled locally via 'feature flag'")]
	NRDKernelNotEnabled,
	/// Underlying tx related error
	#[error("Block Invalid Transaction, {0}")]
	Transaction(#[from] transaction::Error),
	/// Underlying Secp256k1 error (signature validation or invalid public key
	/// typically)
	#[error("Secp256k1 error, {0}")]
	Secp(secp::Error),
	/// Underlying keychain related error
	#[error("keychain error, {0}")]
	Keychain(#[from] keychain::Error),
	/// Error when verifying kernel sums via committed trait.
	#[error("Block Commits error, {0}")]
	Committed(#[from] committed::Error),
	/// Validation error relating to cut-through.
	/// Specifically the tx is spending its own output, which is not valid.
	#[error("Block cut-through error")]
	CutThrough,
	/// Underlying serialization error.
	#[error("Block serialization error, {0}")]
	Serialization(#[from] ser::Error),
	/// Underlying IO error.
	#[error("Block IO error, {0}")]
	IO(#[from] std::io::Error),
	/// Data overflow error.
	#[error("Block data overflow error, {0}")]
	DataOverflow(String),
	/// Other unspecified error condition
	#[error("Block Generic error, {0}")]
	Other(String),
	/// Pow related error
	#[error("POW error, {0}")]
	PowError(#[from] pow::Error),
	/// Consensus error
	#[error("Consensus error {0}")]
	ConsensusError(#[from] consensus::Error),
}

impl From<secp::Error> for Error {
	fn from(e: secp::Error) -> Error {
		Error::Secp(e)
	}
}

impl From<pmmr::Error> for Error {
	fn from(e: pmmr::Error) -> Error {
		match e {
			pmmr::Error::DataOverflow(msg) => Error::DataOverflow(msg),
			e => Error::Other(format!("PMMR error, {}", e)),
		}
	}
}

/// Header entry for storing in the header MMR.
/// Note: we hash the block header itself and maintain the hash in the entry.
/// This allows us to lookup the original header from the db as necessary.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HeaderEntry {
	/// Hash for the BlockHeader
	pub hash: Hash,
	timestamp: u64,
	total_difficulty: Difficulty,
	secondary_scaling: u32,
	is_secondary: bool,
}

impl HeaderEntry {
	const DB_VERSION: u8 = 1;
}

impl DBReadable for HeaderEntry {
	fn read_db<R: DBReader>(reader: &mut R) -> Result<HeaderEntry, ser::Error> {
		reader.expect_u8(Self::DB_VERSION)?;
		let hash = Hash::read_db(reader)?;
		let timestamp = reader.read_u64()?;
		let total_difficulty = Difficulty::read_db(reader)?;
		let secondary_scaling = reader.read_u32()?;

		// Using a full byte to represent the bool for now.
		let is_secondary_flag = reader.read_u8()?;
		if is_secondary_flag > 1 {
			return Err(ser::Error::CorruptedData(format!(
				"invalid is_secondary_flag value {}",
				is_secondary_flag
			)));
		}

		Ok(HeaderEntry {
			hash,
			timestamp,
			total_difficulty,
			secondary_scaling,
			is_secondary: is_secondary_flag != 0,
		})
	}
}

impl DBWriteable for HeaderEntry {
	fn write_db<W: DBWriter>(&self, writer: &mut W) -> Result<(), ser::Error> {
		writer.write_u8(Self::DB_VERSION)?;
		self.hash.write_db(writer)?;
		writer.write_u64(self.timestamp)?;
		self.total_difficulty.write_db(writer)?;
		writer.write_u32(self.secondary_scaling)?;

		// Using a full byte to represent the bool for now.
		if self.is_secondary {
			writer.write_u8(1)?;
		} else {
			writer.write_u8(0)?;
		}
		Ok(())
	}
}

impl Hashed for HeaderEntry {
	/// The hash of the underlying block.
	fn hash(&self, _context_id: u32) -> Result<Hash, std::io::Error> {
		Ok(self.hash)
	}
}

/// Some type safety around header versioning.
#[derive(Clone, Copy, Debug, Eq, PartialEq, PartialOrd, Serialize)]
#[serde(crate = "serde")]
pub struct HeaderVersion(pub u16);

impl From<HeaderVersion> for u16 {
	fn from(v: HeaderVersion) -> u16 {
		v.0
	}
}

impl NetworkWriteable for HeaderVersion {
	fn write_network<W: NetworkWriter>(&self, writer: &mut W) -> Result<(), ser::Error> {
		writer.write_u16(self.0)
	}
}

impl NetworkReadable for HeaderVersion {
	fn read_network<R: NetworkReader>(reader: &mut R) -> Result<HeaderVersion, ser::Error> {
		let version = reader.read_u16()?;
		Ok(HeaderVersion(version))
	}
}

/// Block header, fairly standard compared to other blockchains.
#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(crate = "serde")]
pub struct BlockHeader {
	/// Version of the block
	pub version: HeaderVersion,
	/// Height of this block since the genesis block (height 0)
	pub height: u64,
	/// Hash of the block previous to this in the chain.
	pub prev_hash: Hash,
	/// Root hash of the header MMR at the previous header.
	pub prev_root: Hash,
	/// Timestamp at which the block was built.
	pub timestamp: DateTime<Utc>,
	/// Merklish root of all the commitments in the TxHashSet
	pub output_root: Hash,
	/// Merklish root of all range proofs in the TxHashSet
	pub range_proof_root: Hash,
	/// Merklish root of all transaction kernels in the TxHashSet
	pub kernel_root: Hash,
	/// Total accumulated sum of kernel offsets since genesis block.
	/// We can derive the kernel offset sum for *this* block from
	/// the total kernel offset of the previous block header.
	pub total_kernel_offset: BlindingFactor,
	/// Total size of the output MMR after applying this block
	pub output_mmr_size: u64,
	/// Total size of the kernel MMR after applying this block
	pub kernel_mmr_size: u64,
	/// Proof of work and related
	pub pow: ProofOfWork,
}
// Note, BlockHeader using only pow.edge_bits to build a hash. It should be good enough
impl DefaultHashable for BlockHeader {}

impl PMMRable for BlockHeader {
	type E = HeaderEntry;

	fn as_elmt(&self) -> Result<Self::E, ser::Error> {
		self.validate_timestamp_precision()?;

		// timestamp i64 to u64
		let timestamp = u64::try_from(self.timestamp.timestamp()).map_err(|_| {
			ser::Error::DataOverflow(format!(
				"BlockHeader::as_elmt, timestamp={}",
				self.timestamp.timestamp()
			))
		})?;
		Ok(HeaderEntry {
			hash: self.hash(self.pow.proof.context_id)?,
			timestamp,
			total_difficulty: self.total_difficulty(),
			secondary_scaling: self.pow.secondary_scaling,
			is_secondary: self.pow.is_secondary(),
		})
	}
}

/// Serialization of a block header
impl BlockHeader {
	fn write_fields<W: Writer>(&self, writer: &mut W) -> Result<(), ser::Error> {
		if !writer.serialization_mode().is_hash_mode() {
			self.write_pre_pow(writer)?;
		} else {
			// Header hash mode intentionally hashes only the proof nonces. The
			// rest of the header is bound through PoW verification: a valid proof
			// must solve the graph generated from the pre-PoW bytes, which include
			// the consensus-critical header fields, PoW pre-PoW fields, and nonce.
			// Therefore this hash describes the full header only once the header's
			// PoW has been verified.
		}
		self.pow.write_fields(writer)
	}
}

impl NetworkWriteable for BlockHeader {
	fn write_network<W: NetworkWriter>(&self, writer: &mut W) -> Result<(), ser::Error> {
		self.write_fields(writer)
	}
}

impl DBWriteable for BlockHeader {
	fn write_db<W: DBWriter>(&self, writer: &mut W) -> Result<(), ser::Error> {
		writer.write_u8(Self::DB_VERSION)?;
		self.write_fields(writer)
	}
}

fn read_block_header<R: Reader>(reader: &mut R) -> Result<BlockHeader, ser::Error> {
	let version = HeaderVersion(reader.read_u16()?);
	let height = reader.read_u64()?;
	let timestamp = reader.read_i64()?;
	let prev_hash = Hash::read_fields(reader)?;
	let prev_root = Hash::read_fields(reader)?;
	let output_root = Hash::read_fields(reader)?;
	let range_proof_root = Hash::read_fields(reader)?;
	let kernel_root = Hash::read_fields(reader)?;
	let total_kernel_offset = ser::read_blinding_factor(reader)?;
	let output_mmr_size = reader.read_u64()?;
	let kernel_mmr_size = reader.read_u64()?;
	let pow = ProofOfWork::read_fields(reader)?;

	if timestamp > chrono::DateTime::<Utc>::MAX_UTC.timestamp()
		|| timestamp < chrono::DateTime::<Utc>::MIN_UTC.timestamp()
	{
		return Err(ser::Error::CorruptedData(format!(
			"Incorrect timestamp {} at block header",
			timestamp
		)));
	}

	let ts = DateTime::from_timestamp(timestamp, 0)
		.ok_or(ser::Error::CorruptedData("Timestamp is None".into()))?;

	Ok(BlockHeader {
		version,
		height,
		timestamp: ts,
		prev_hash,
		prev_root,
		output_root,
		range_proof_root,
		kernel_root,
		total_kernel_offset,
		output_mmr_size,
		kernel_mmr_size,
		pow,
	})
}

/// Deserialization of a block header
impl NetworkReadable for BlockHeader {
	fn read_network<R: NetworkReader>(reader: &mut R) -> Result<BlockHeader, ser::Error> {
		read_block_header(reader)
	}
}

impl DBReadable for BlockHeader {
	fn read_db<R: DBReader>(reader: &mut R) -> Result<BlockHeader, ser::Error> {
		reader.expect_u8(Self::DB_VERSION)?;
		read_block_header(reader)
	}
}

impl BlockHeader {
	const DB_VERSION: u8 = 1;

	const PRE_POW_WITHOUT_NONCE_LEN: usize = 2 // version
			+ 8 // height
			+ 8 // timestamp
			+ (5 * Hash::LEN) // prev_hash, prev_root, output_root, range_proof_root, kernel_root
			+ secp::constants::SECRET_KEY_SIZE // total_kernel_offset
			+ 8 // output_mmr_size
			+ 8 // kernel_mmr_size
			+ Difficulty::LEN // total_difficulty
			+ 4; // secondary_scaling

	/// Validate that the timestamp can be represented by the consensus
	/// serialization format without silently losing precision.
	pub fn validate_timestamp_precision(&self) -> Result<(), ser::Error> {
		let subsecond_nanos = self.timestamp.timestamp_subsec_nanos();
		if subsecond_nanos != 0 {
			return Err(ser::Error::CorruptedData(format!(
				"BlockHeader timestamp must not contain subsecond nanoseconds, timestamp={} nanos={}",
				self.timestamp, subsecond_nanos
			)));
		}
		Ok(())
	}

	/// Create empty block
	pub fn default(context_id: u32) -> BlockHeader {
		BlockHeader {
			version: HeaderVersion(1),
			height: 0,
			timestamp: DateTime::from_timestamp(0, 0).unwrap().to_utc(), // Safe because unwrap from a constant value
			prev_hash: ZERO_HASH,
			prev_root: ZERO_HASH,
			output_root: ZERO_HASH,
			range_proof_root: ZERO_HASH,
			kernel_root: ZERO_HASH,
			total_kernel_offset: BlindingFactor::zero(),
			output_mmr_size: 0,
			kernel_mmr_size: 0,
			pow: ProofOfWork::default(context_id),
		}
	}

	/// Write the pre-hash portion of the header
	pub fn write_pre_pow<W: Writer>(&self, writer: &mut W) -> Result<(), ser::Error> {
		self.validate_timestamp_precision()?;

		writer.write_u16(self.version.0)?;
		writer.write_u64(self.height)?;
		writer.write_i64(self.timestamp.timestamp())?;
		writer.write_fixed_bytes(&self.prev_hash)?;
		writer.write_fixed_bytes(&self.prev_root)?;
		writer.write_fixed_bytes(&self.output_root)?;
		writer.write_fixed_bytes(&self.range_proof_root)?;
		writer.write_fixed_bytes(&self.kernel_root)?;
		writer.write_fixed_bytes(&self.total_kernel_offset)?;
		writer.write_u64(self.output_mmr_size)?;
		writer.write_u64(self.kernel_mmr_size)
	}

	/// Return the pre-pow, unhashed
	/// Let the cuck(at)oo miner/verifier handle the hashing
	/// for consistency with how this call is performed everywhere
	/// else
	pub fn pre_pow(&self) -> Result<Vec<u8>, Error> {
		let mut header_buf = vec![];
		{
			let mut writer =
				ser::BinNetworkWriter::default(self.pow.proof.context_id, &mut header_buf, true);
			self.write_pre_pow(&mut writer)?;
			self.pow.write_pre_pow(&mut writer)?;
			writer.write_u64(self.pow.nonce)?;
		}
		Ok(header_buf)
	}

	/// Constructs a header from canonical pre-PoW bytes without the nonce or proof,
	/// plus the provided nonce and proof.
	pub fn from_pre_pow_and_proof(
		context_id: u32,
		pre_pow: String,
		nonce: u64,
		proof: Proof,
	) -> Result<Self, Error> {
		// Convert hex pre pow string
		if pre_pow.len() > Self::PRE_POW_WITHOUT_NONCE_LEN * 2 + 2 {
			return Err(ser::Error::CorruptedData(format!(
				"Invalid pre_pow hex length {}",
				pre_pow.len()
			))
			.into());
		}
		let mut header_bytes = from_hex(&pre_pow).map_err(|e| {
			Error::Serialization(ser::Error::HexError(format!(
				"Unable to process {}, {}",
				pre_pow, e
			)))
		})?;

		if header_bytes.len() != Self::PRE_POW_WITHOUT_NONCE_LEN {
			return Err(ser::Error::CorruptedData(format!(
				"Invalid pre_pow length {}, expected {}",
				header_bytes.len(),
				Self::PRE_POW_WITHOUT_NONCE_LEN
			))
			.into());
		}

		if proof.context_id != context_id {
			return Err(ser::Error::CorruptedData(format!(
				"Proof context_id {} does not match header context_id {}",
				proof.context_id, context_id
			))
			.into());
		}

		// Serialize and append serialized nonce and proof
		serialize_network_default(context_id, &mut header_bytes, &nonce, true)?;
		serialize_network_default(context_id, &mut header_bytes, &proof, true)?;

		// Deserialize header from constructed bytes
		let mut input = &header_bytes[..];
		let header: BlockHeader = deserialize_network_default(context_id, &mut input, true)?;
		if !input.is_empty() {
			return Err(ser::Error::CorruptedData(format!(
				"Trailing bytes after reconstructed header: {}",
				input.len()
			))
			.into());
		}

		if header.pow.nonce != nonce || header.pow.proof != proof {
			return Err(ser::Error::CorruptedData(
				"Reconstructed header POW does not match supplied nonce/proof".into(),
			)
			.into());
		}

		Ok(header)
	}

	/// Total number of outputs (spent and unspent) based on output MMR size committed to in this block.
	/// Note: *Not* the number of outputs in this block but total up to and including this block.
	/// The MMR size is the total number of hashes contained in the full MMR structure.
	/// We want the corresponding number of leaves in the MMR given the size.
	pub fn output_mmr_count(&self) -> Result<u64, Error> {
		pmmr::n_leaves(self.output_mmr_size).map_err(Error::from)
	}

	/// Total number of kernels based on kernel MMR size committed to in this block.
	/// Note: *Not* the number of kernels in this block but total up to and including this block.
	/// The MMR size is the total number of hashes contained in the full MMR structure.
	/// We want the corresponding number of leaves in the MMR given the size.
	pub fn kernel_mmr_count(&self) -> Result<u64, Error> {
		pmmr::n_leaves(self.kernel_mmr_size).map_err(Error::from)
	}

	/// Total difficulty accumulated by the proof of work on this header
	pub fn total_difficulty(&self) -> Difficulty {
		self.pow.total_difficulty
	}

	/// The "overage" to use when verifying the kernel sums.
	/// For a block header the overage is 0 - reward.
	pub fn overage(&self, context_id: u32) -> Result<i64, Error> {
		// MWC strategy
		let reward = calc_mwc_block_reward(context_id, self.height);
		let reward = i64::try_from(reward).map_err(|_| {
			Error::DataOverflow(format!(
				"BlockHeader::overage, context_id={} height={} reward={}",
				context_id, self.height, reward
			))
		})?;
		reward.checked_neg().ok_or_else(|| {
			Error::DataOverflow(format!(
				"BlockHeader::overage (checked_neg), context_id={} height={} reward={}",
				context_id, self.height, reward
			))
		})
	}

	/// The "total overage" to use when verifying the kernel sums for a full
	/// chain state. For a full chain state this is 0 - (height * reward).
	pub fn total_overage(&self, context_id: u32, genesis_had_reward: bool) -> Result<i64, Error> {
		let reward_count = self.height;

		let overage = calc_mwc_block_overage(context_id, reward_count, genesis_had_reward);
		let overage = i64::try_from(overage).map_err(|_| {
			Error::DataOverflow(format!(
				"BlockHeader::total_overage, context_id={} reward_count={} genesis_had_reward={} overage={}",
				context_id, reward_count, genesis_had_reward, overage
			))
		})?;
		overage.checked_neg().ok_or_else(|| {
			Error::DataOverflow(format!(
				"BlockHeader::total_overage, context_id={} reward_count={} genesis_had_reward={} overage={}",
				context_id, reward_count, genesis_had_reward, overage
			))
		})
	}

	/// Total kernel offset for the chain state up to and including this block.
	pub fn total_kernel_offset(&self) -> BlindingFactor {
		self.total_kernel_offset.clone()
	}
}

impl From<UntrustedBlockHeader> for BlockHeader {
	fn from(header: UntrustedBlockHeader) -> Self {
		header.0
	}
}

/// Block header which does lightweight validation as part of deserialization,
/// it supposed to be used when we can't trust the channel (eg network)
#[derive(Debug)]
pub struct UntrustedBlockHeader(BlockHeader);

/// Deserialization of an untrusted block header
impl NetworkReadable for UntrustedBlockHeader {
	fn read_network<R: NetworkReader>(reader: &mut R) -> Result<UntrustedBlockHeader, ser::Error> {
		let header = read_block_header(reader)?;
		// 12 * (consensus::BLOCK_TIME_SEC as i64)) contains only the constants - it is safe
		let max_future_timestamp = Utc::now()
			.checked_add_signed(Duration::seconds(12 * (consensus::BLOCK_TIME_SEC as i64)))
			.ok_or_else(|| {
				ser::Error::DataOverflow(
					"UntrustedBlockHeader::read_network, max_future_timestamp calculation".into(),
				)
			})?;
		if header.timestamp > max_future_timestamp {
			// refuse blocks more than 12 blocks intervals in future (as in bitcoin)
			// This is intentionally an untrusted network admission rule, not a
			// consensus rule: it depends on local wall-clock time and should only
			// reject headers/blocks received from peers before chain validation.
			// TODO add warning in p2p code if local time is too different from peers
			let error_msg = format!(
				"block header {} validation error: block time is more than 12 blocks in future",
				header.hash(reader.get_context_id())?
			);
			error!("{}", error_msg);
			return Err(ser::Error::CorruptedData(error_msg));
		}

		// Check the block version before proceeding any further.
		// We want to do this here because blocks can be pretty large
		// and we want to halt processing as early as possible.
		// If we receive an invalid block version then the peer is not on our hard-fork.
		if !consensus::valid_header_version(reader.get_context_id(), header.height, header.version)
		{
			return Err(ser::Error::InvalidBlockVersion(format!(
				"Get header at height {} with version {}",
				header.height, header.version.0
			)));
		}

		if !header.pow.is_primary(reader.get_context_id()) && !header.pow.is_secondary() {
			let error_msg = format!(
				"block header {} validation error: invalid edge bits",
				header.hash(reader.get_context_id())?
			);
			error!("{}", error_msg);
			return Err(ser::Error::CorruptedData(error_msg));
		}
		if let Err(e) = verify_size(reader.get_context_id(), &header) {
			let error_msg = format!(
				"block header {} validation error: invalid POW: {}",
				header.hash(reader.get_context_id())?,
				e
			);
			error!("{}", error_msg);
			return Err(ser::Error::CorruptedData(error_msg));
		}

		// Validate global output and kernel MMR sizes against upper bounds based on block height.
		let output_mmr_count = header.output_mmr_count().map_err(|e| {
			ser::Error::DataOverflow(format!(
				"UntrustedBlockHeader::read_network, output_mmr_size={} error={}",
				header.output_mmr_size, e
			))
		})?;
		let kernel_mmr_count = header.kernel_mmr_count().map_err(|e| {
			ser::Error::DataOverflow(format!(
				"UntrustedBlockHeader::read_network, kernel_mmr_size={} error={}",
				header.kernel_mmr_size, e
			))
		})?;
		let global_weight = Transaction::weight_for_size(0, output_mmr_count, kernel_mmr_count)
			.map_err(|e| ser::Error::CorruptedData(format!("Tx global weight error, {}", e)))?;
		let height_plus_1 = header.height.checked_add(1).ok_or_else(|| {
			ser::Error::DataOverflow(format!(
				"UntrustedBlockHeader::read_network, header_height={}",
				header.height
			))
		})?;
		let max_global_weight = global::max_block_weight(reader.get_context_id())
			.checked_mul(height_plus_1)
			.ok_or_else(|| {
				ser::Error::DataOverflow(format!(
					"UntrustedBlockHeader::read_network, max_block_weight={} height_plus_1={}",
					global::max_block_weight(reader.get_context_id()),
					height_plus_1
				))
			})?;

		// Note, this check is really loose sanity check. At this read stage we can't do better because no DB access exist here.
		if global_weight > max_global_weight {
			return Err(ser::Error::CorruptedData(
				"Tx global weight is exceed the limit".to_string(),
			));
		}

		Ok(UntrustedBlockHeader(header))
	}
}

/// A block as expressed in the Mimblewimble protocol. The reward is
/// non-explicit, assumed to be deducible from block height (similar to
/// bitcoin's schedule) and expressed as a global transaction fee (added v.H),
/// additive to the total of fees ever collected.
#[derive(Debug, Clone, Serialize)]
#[serde(crate = "serde")]
pub struct Block {
	/// The header with metadata and commitments to the rest of the data
	pub header: BlockHeader,
	/// The body - inputs/outputs/kernels
	pub body: TransactionBody,
	/// Public opening of the activated Coinbase kernel S2C commitment.
	#[serde(skip_serializing_if = "Option::is_none")]
	pub coinbase_opening: Option<Opening>,
}

impl Hashed for Block {
	/// The hash of the underlying block.
	/// A block is identified by its header hash. The header commits to output,
	/// range proof, and kernel state, but does not commit to individual input
	/// identities. Persistence must therefore prevent a different full body from
	/// replacing the validated body already stored under this hash.
	fn hash(&self, context_id: u32) -> Result<Hash, std::io::Error> {
		self.header.hash(context_id)
	}
}

/// Peers receive the block body and any negotiated opening. Only the header contributes to the hash.
impl NetworkWriteable for Block {
	fn write_network<W: NetworkWriter>(&self, writer: &mut W) -> Result<(), ser::Error> {
		self.write_network_legacy(writer)?;
		write_network_coinbase_opening(&self.header, self.coinbase_opening.as_ref(), writer)
	}
}

impl DBWriteable for Block {
	fn write_db<W: DBWriter>(&self, writer: &mut W) -> Result<(), ser::Error> {
		writer.write_u8(Self::DB_VERSION)?;
		self.header.write_db(writer)?;
		self.body.write_db(writer)?;
		write_coinbase_opening(&self.header, self.coinbase_opening.as_ref(), writer)
	}
}

/// In both storage and the extended wire format, activated blocks append
/// one required 33-byte opening after the body.
impl NetworkReadable for Block {
	fn read_network<R: NetworkReader>(reader: &mut R) -> Result<Block, ser::Error> {
		let mut block = Self::read_network_legacy(reader)?;
		block.coinbase_opening = read_network_coinbase_opening(&block.header, reader)?;
		Ok(block)
	}
}

impl DBReadable for Block {
	fn read_db<R: DBReader>(reader: &mut R) -> Result<Block, ser::Error> {
		reader.expect_u8(Self::DB_VERSION)?;
		let header = BlockHeader::read_db(reader)?;
		let body = TransactionBody::read_db(reader)?;
		let coinbase_opening = read_coinbase_opening(&header, reader)?;
		Ok(Self {
			header,
			body,
			coinbase_opening,
		})
	}
}

// Only the peer's negotiated format can omit the opening of an activated block.
// Database records always follow the activation rule in read_coinbase_opening.
pub(super) fn read_network_coinbase_opening<R: NetworkReader>(
	header: &BlockHeader,
	reader: &mut R,
) -> Result<Option<Opening>, ser::Error> {
	if !reader.block_extra() {
		return Ok(None);
	}
	read_coinbase_opening(header, reader)
}

fn read_coinbase_opening<R: Reader>(
	header: &BlockHeader,
	reader: &mut R,
) -> Result<Option<Opening>, ser::Error> {
	if consensus::is_coinbase_binding_enabled(reader.get_context_id(), header.height) {
		Ok(Some(ser::read_opening(reader)?))
	} else {
		Ok(None)
	}
}

pub(super) fn write_network_coinbase_opening<W: NetworkWriter>(
	header: &BlockHeader,
	opening: Option<&Opening>,
	writer: &mut W,
) -> Result<(), ser::Error> {
	if writer.serialization_mode().is_hash_mode() || !writer.block_extra() {
		return Ok(());
	}
	write_coinbase_opening(header, opening, writer)
}

fn write_coinbase_opening<W: Writer>(
	header: &BlockHeader,
	opening: Option<&Opening>,
	writer: &mut W,
) -> Result<(), ser::Error> {
	if consensus::is_coinbase_binding_enabled(writer.get_context_id(), header.height) {
		let opening = opening.ok_or_else(|| {
			ser::Error::CorruptedData("activated block is missing its Coinbase S2C opening".into())
		})?;
		ser::write_opening(opening, writer)
	} else if opening.is_some() {
		Err(ser::Error::CorruptedData(
			"preactivation block must not contain a Coinbase S2C opening".into(),
		))
	} else {
		Ok(())
	}
}

/// Provides all information from a block that allows the calculation of total
/// Pedersen commitment.
impl Committed for Block {
	fn inputs_committed(
		&self,
	) -> Result<committed::CommitmentIterator<'_>, crate::core::committed::Error> {
		self.body.inputs_committed()
	}

	fn outputs_committed(
		&self,
	) -> Result<committed::CommitmentIterator<'_>, crate::core::committed::Error> {
		self.body.outputs_committed()
	}

	fn kernels_committed(
		&self,
	) -> Result<committed::CommitmentIterator<'_>, crate::core::committed::Error> {
		self.body.kernels_committed()
	}
}

impl Block {
	const DB_VERSION: u8 = 1;

	/// Encode the original block representation for peers without BLOCK_EXTRA.
	/// The database format preserves the required opening through `Block::write_db`.
	pub fn write_network_legacy<W: NetworkWriter>(&self, writer: &mut W) -> Result<(), ser::Error> {
		self.header.write_network(writer)?;
		if !writer.serialization_mode().is_hash_mode() {
			self.body.write_network(writer)?;
		}
		Ok(())
	}

	/// Decode the original block representation. An activated block received
	/// this way is incomplete and cannot pass stateful binding validation.
	pub fn read_network_legacy<R: NetworkReader>(reader: &mut R) -> Result<Self, ser::Error> {
		Ok(Self {
			header: BlockHeader::read_network(reader)?,
			body: TransactionBody::read_network(reader)?,
			coinbase_opening: None,
		})
	}

	/// Default properties for a block, everything zeroed out and empty vectors.
	pub fn default(context_id: u32) -> Block {
		Block {
			header: BlockHeader::default(context_id),
			body: Default::default(),
			coinbase_opening: None,
		}
	}

	/// Builds a new block from the header of the previous block, a vector of
	/// transactions and the private key that will receive the reward. Checks
	/// that all transactions are valid and calculates the Merkle tree.
	///
	/// TODO - Move this somewhere where only tests will use it.
	/// *** Only used in tests. ***
	///
	#[warn(clippy::new_ret_no_self)]
	pub fn new(
		context_id: u32,
		prev: &BlockHeader,
		txs: &[Transaction],
		difficulty: Difficulty,
		reward_output: (Output, TxKernel),
		secp: &Secp256k1,
	) -> Result<Block, Error> {
		let mut block = Block::from_reward(
			context_id,
			prev,
			txs,
			reward_output.0,
			reward_output.1,
			difficulty,
			secp,
		)?;

		// Now set the pow on the header so block hashing works as expected.
		{
			let proof_size = global::proofsize(context_id);
			block.header.pow.proof = Proof::random(context_id, proof_size)
				.map_err(|e| Error::Other(format!("Unable to generate pow proof, {}", e)))?;
		}

		Ok(block)
	}

	/// Hydrate a block from a compact block.
	/// Note: caller must validate the block themselves, we do not validate it
	/// here.
	pub fn hydrate_from(cb: CompactBlock, txs: &[Transaction]) -> Result<Block, Error> {
		trace!(
			"block: hydrate_from: {}, {} txs",
			cb.hash(cb.header.pow.proof.context_id)?,
			txs.len()
		);

		let header = cb.header.clone();

		let mut inputs = vec![];
		let mut outputs = vec![];
		let mut kernels = vec![];

		// collect all the inputs, outputs and kernels from the txs
		let context_id = cb.header.pow.proof.context_id;
		for tx in txs {
			let tx_inputs = tx.inputs().into_commit_wrappers(context_id)?;
			inputs.extend_from_slice(tx_inputs.as_slice());
			outputs.extend_from_slice(tx.outputs());
			kernels.extend_from_slice(tx.kernels());
		}

		// apply cut-through to our tx inputs and outputs
		let (inputs, outputs, _, _) =
			transaction::cut_through(context_id, &mut inputs, &mut outputs)?;

		let mut outputs = outputs.to_vec();
		let mut kernels = kernels.to_vec();

		// include the full outputs and kernels from the compact block
		outputs.extend_from_slice(cb.out_full());
		kernels.extend_from_slice(cb.kern_full());

		// Initialize a tx body and sort everything.
		let body = TransactionBody::init(context_id, inputs.into(), &outputs, &kernels, false)?;

		// Finally return the full block.
		// Note: we have not actually validated the block here,
		// caller must validate the block.
		Ok(Block {
			header,
			body,
			coinbase_opening: cb.coinbase_opening,
		})
	}

	/// Build a new empty block from a specified header
	pub fn with_header(context_id: u32, header: BlockHeader) -> Block {
		// Note, we intentionally want to construct block with default() because it allow to build valid
		//  block for this context. Context must be defined, otherwise it a fatal error so we want to panic
		Block {
			header,
			..Block::default(context_id)
		}
	}

	/// Builds a new block ready to mine from the header of the previous block,
	/// a vector of transactions and the reward information. Checks
	/// that all transactions are valid and calculates the Merkle tree.
	pub fn from_reward(
		context_id: u32,
		prev: &BlockHeader,
		txs: &[Transaction],
		reward_out: Output,
		reward_kern: TxKernel,
		difficulty: Difficulty,
		secp: &Secp256k1,
	) -> Result<Block, Error> {
		// A block is just a big transaction, aggregate and add the reward output
		// and reward kernel. At this point the tx is technically invalid but the
		// tx body is valid if we account for the reward (i.e. as a block).
		// Note, if reward_out and reward_kern already exist, they will be skipped.
		let agg_tx = transaction::aggregate(context_id, txs, secp)?
			.with_output(context_id, reward_out)?
			.with_kernel(context_id, reward_kern)?;

		// Now add the kernel offset of the previous block for a total
		let total_kernel_offset = committed::sum_kernel_offsets(
			vec![agg_tx.offset.clone(), prev.total_kernel_offset.clone()],
			vec![],
			secp,
		)?;

		// Determine the height and associated version for the new header.
		let height = prev.height.checked_add(1).ok_or_else(|| {
			Error::DataOverflow(format!("Block::from_reward, prev_height={}", prev.height))
		})?;
		let version = consensus::header_version(context_id, height);

		let now = Utc::now().timestamp();

		let timestamp = DateTime::from_timestamp(now, 0)
			.ok_or(Error::Other("Converting Utc::now() into timestamp".into()))?;

		// Now build the block with all the above information.
		// Note: We have not validated the block here.
		// Caller must validate the block as necessary.
		let block = Block {
			header: BlockHeader {
				version,
				height,
				timestamp,
				prev_hash: prev.hash(context_id)?,
				total_kernel_offset,
				pow: ProofOfWork {
					total_difficulty: (difficulty + prev.pow.total_difficulty)?,
					..ProofOfWork::default(context_id)
				},
				..BlockHeader::default(context_id)
			},
			body: agg_tx.body,
			coinbase_opening: None,
		};
		Ok(block)
	}

	/// Consumes this empty block and returns a new block with the coinbase
	/// output and kernel added.
	pub fn with_reward(
		mut self,
		reward_out: Output,
		reward_kern: TxKernel,
	) -> Result<Block, Error> {
		if !self.body.inputs().is_empty()
			|| !self.body.outputs().is_empty()
			|| !self.body.kernels().is_empty()
		{
			return Err(Error::Other(
				"Block::with_reward requires an empty block body".into(),
			));
		}

		self.body.outputs = vec![reward_out];
		self.body.kernels = vec![reward_kern];
		Ok(self)
	}

	/// Get inputs
	pub fn inputs(&self) -> Inputs {
		self.body.inputs()
	}

	/// Get outputs
	pub fn outputs(&self) -> &[Output] {
		&self.body.outputs()
	}

	/// Get kernels
	pub fn kernels(&self) -> &[TxKernel] {
		&self.body.kernels()
	}

	/// Sum of all fees (inputs less outputs) in the block
	pub fn total_fees(&self) -> Result<u64, Error> {
		Ok(self.body.fee()?)
	}

	/// "Lightweight" validation that we can perform quickly during read/deserialization.
	/// Subset of full validation that skips expensive verification steps, specifically -
	/// * rangeproof verification (on the body)
	/// * kernel signature verification (on the body)
	/// * coinbase sum verification
	/// * kernel sum verification
	pub fn validate_read(&self, context_id: u32) -> Result<(), Error> {
		self.body.validate_read(context_id, Weighting::AsBlock)?;
		self.verify_kernel_lock_heights()?;
		self.verify_nrd_kernels_for_header_version(context_id)?;
		Ok(())
	}

	fn block_kernel_offset(
		&self,
		prev_kernel_offset: BlindingFactor,
		secp: &Secp256k1,
	) -> Result<BlindingFactor, Error> {
		let offset = if self.header.total_kernel_offset() == prev_kernel_offset {
			// special case when the sum hasn't changed (typically an empty block),
			// zero isn't a valid private key but it's a valid blinding factor
			BlindingFactor::zero()
		} else {
			committed::sum_kernel_offsets(
				vec![self.header.total_kernel_offset()],
				vec![prev_kernel_offset],
				secp,
			)?
		};
		Ok(offset)
	}

	/// Validates all the elements in a block that can be checked without
	/// additional data. Includes commitment sums and kernels, Merkle
	/// trees, reward, etc.
	pub fn validate(
		&self,
		context_id: u32,
		prev_kernel_offset: &BlindingFactor,
		secp: &mut Secp256k1,
	) -> Result<Commitment, Error> {
		self.body.validate(context_id, Weighting::AsBlock, secp)?;

		self.verify_kernel_lock_heights()?;
		self.verify_nrd_kernels_for_header_version(context_id)?;
		self.verify_coinbase(context_id, secp)?;

		// take the kernel offset for this block (block offset minus previous) and
		// verify.body.outputs and kernel sums
		let (_utxo_sum, kernel_sum) = self.verify_kernel_sums(
			self.header.overage(context_id)?,
			self.block_kernel_offset(prev_kernel_offset.clone(), secp)?,
			secp,
		)?;

		Ok(kernel_sum)
	}

	/// Validate the coinbase.body.outputs generated by miners.
	/// Check the sum of coinbase-marked outputs match
	/// the sum of coinbase-marked kernels accounting for fees.
	pub fn verify_coinbase(&self, context_id: u32, secp: &Secp256k1) -> Result<(), Error> {
		let cb_outs = self
			.body
			.outputs
			.iter()
			.filter(|out| out.is_coinbase())
			.collect::<Vec<&Output>>();

		let cb_kerns = self
			.body
			.kernels
			.iter()
			.filter(|kernel| kernel.is_coinbase())
			.collect::<Vec<&TxKernel>>();

		if consensus::is_coinbase_binding_enabled(context_id, self.header.height)
			&& (cb_outs.len() != 1 || cb_kerns.len() != 1)
		{
			return Err(Error::CoinbaseCardinality);
		}

		{
			let over_commit =
				secp.commit_value(reward(context_id, self.total_fees()?, self.header.height)?)?;

			let out_adjust_sum =
				secp.commit_sum(map_vec!(cb_outs, |x| x.commitment()), vec![over_commit])?;

			let kerns_sum = secp.commit_sum(cb_kerns.iter().map(|x| x.excess).collect(), vec![])?;

			// Verify the kernel sum equals the output sum accounting for block fees.
			if kerns_sum != out_adjust_sum {
				return Err(Error::CoinbaseSumMismatch);
			}
		}

		Ok(())
	}

	// Verify any absolute kernel lock heights.
	fn verify_kernel_lock_heights(&self) -> Result<(), Error> {
		for k in self.kernels() {
			verify_kernel_lock_height(k, self.header.height)?;
		}
		Ok(())
	}

	// NRD kernels are not valid if the global feature flag is disabled.
	// NRD kernels were introduced in HF3 and are not valid for block version < 4.
	// Blocks prior to HF3 containing any NRD kernel(s) are invalid.
	fn verify_nrd_kernels_for_header_version(&self, context_id: u32) -> Result<(), Error> {
		for k in self.kernels() {
			verify_nrd_kernel_for_header_version(k, self.header.version, context_id)?;
		}
		Ok(())
	}
}

/// Verify that a kernel's absolute lock height permits inclusion in the
/// specified block height.
pub fn verify_kernel_lock_height(kernel: &TxKernel, header_height: u64) -> Result<(), Error> {
	if let KernelFeatures::HeightLocked { lock_height, .. } = kernel.features {
		if lock_height > header_height {
			return Err(Error::KernelLockHeight(lock_height, header_height));
		}
	}
	Ok(())
}

/// Verify that an NRD kernel is enabled and permitted by the including header
/// version.
pub fn verify_nrd_kernel_for_header_version(
	kernel: &TxKernel,
	header_version: HeaderVersion,
	context_id: u32,
) -> Result<(), Error> {
	if kernel.is_nrd() {
		if !global::is_nrd_enabled(context_id) {
			return Err(Error::NRDKernelNotEnabled);
		}
		if header_version < HeaderVersion(4) {
			return Err(Error::NRDKernelPreHF3);
		}
	}
	Ok(())
}

impl From<UntrustedBlock> for Block {
	fn from(block: UntrustedBlock) -> Self {
		block.0
	}
}

/// Block which does lightweight validation as part of deserialization,
/// it supposed to be used when we can't trust the channel (eg network)
#[derive(Debug)]
pub struct UntrustedBlock(Block);

impl UntrustedBlock {
	/// The underlying block, after lightweight read validation.
	pub fn as_block(&self) -> &Block {
		&self.0
	}
}

/// Deserialization of an untrusted block header
impl NetworkReadable for UntrustedBlock {
	fn read_network<R: NetworkReader>(reader: &mut R) -> Result<UntrustedBlock, ser::Error> {
		let mut block = Self::read_network_legacy(reader)?;
		block.0.coinbase_opening = read_network_coinbase_opening(&block.0.header, reader)?;
		Ok(block)
	}
}

impl UntrustedBlock {
	/// Read and check the legacy wire representation before any stateful checks.
	pub fn read_network_legacy<R: NetworkReader>(reader: &mut R) -> Result<Self, ser::Error> {
		// we validate header here before parsing the body
		let header = UntrustedBlockHeader::read_network(reader)?;
		let body = TransactionBody::read_network(reader)?;
		let block = Block {
			header: header.into(),
			body,
			coinbase_opening: None,
		};
		// Now "lightweight" validation of the block.
		// Treat any validation issues as data corruption.
		// An example of this would be reading a block
		// that exceeded the allowed number of inputs.
		block.validate_read(reader.get_context_id()).map_err(|e| {
			error!("read validation UntrustedBlock error: {}", e);
			ser::Error::CorruptedData(format!("Fail to validate UntrustedBlock, {}", e))
		})?;
		Ok(UntrustedBlock(block))
	}
}

#[cfg(test)]
mod opening_serialization_tests {
	use super::*;
	use crate::ser::ProtocolVersion;

	#[test]
	fn opening_roundtrip_preserves_legacy_bytes_hash_and_compact_hydration() {
		const CONTEXT: u32 = 943_110;
		global::init_global_chain_type(CONTEXT, global::ChainTypes::AutomatedTesting).unwrap();
		let secp = Secp256k1::with_caps(secp::ContextFlag::Commit).unwrap();
		let key = secp::key::SecretKey::from_slice(&secp, &[1; 32]).unwrap();
		let point = secp::key::PublicKey::from_secret_key(&secp, &key).unwrap();
		let opening =
			Opening::from_slice(&secp, &point.serialize_vec(&secp, true).unwrap()).unwrap();
		let version = ProtocolVersion(3);
		let mut block = Block::default(CONTEXT);
		block.header.height = consensus::COINBASE_BINDING_TESTING_HEIGHT - 1;
		let mut legacy = Vec::new();
		block
			.write_network_legacy(&mut ser::BinNetworkWriter::new(
				&mut legacy,
				version,
				CONTEXT,
				true,
			))
			.unwrap();
		assert_eq!(
			ser::serialize_network_vec(CONTEXT, &block, version, true).unwrap(),
			legacy
		);
		let restored: Block =
			ser::deserialize_network_strict(&mut legacy.as_slice(), version, CONTEXT, true)
				.unwrap();
		assert_eq!(restored.coinbase_opening, None);
		let mut without_extra = Vec::new();
		block
			.write_network(&mut ser::BinNetworkWriter::new(
				&mut without_extra,
				version,
				CONTEXT,
				false,
			))
			.unwrap();
		assert_eq!(without_extra, legacy);
		let compact_before_activation = CompactBlock::from(block.clone()).unwrap();
		let compact_before_bytes =
			ser::serialize_network_vec(CONTEXT, &compact_before_activation, version, true).unwrap();
		without_extra.clear();
		compact_before_activation
			.write_network(&mut ser::BinNetworkWriter::new(
				&mut without_extra,
				version,
				CONTEXT,
				false,
			))
			.unwrap();
		assert_eq!(without_extra, compact_before_bytes);

		block.header.height = consensus::COINBASE_BINDING_TESTING_HEIGHT;
		assert!(ser::serialize_network_vec(CONTEXT, &block, version, true).is_err());
		assert!(ser::serialize_network_vec(
			CONTEXT,
			&CompactBlock::from(block.clone()).unwrap(),
			version,
			true
		)
		.is_err());
		block.coinbase_opening = Some(opening);
		legacy.clear();
		block
			.write_network_legacy(&mut ser::BinNetworkWriter::new(
				&mut legacy,
				version,
				CONTEXT,
				true,
			))
			.unwrap();
		let encoded = ser::serialize_network_vec(CONTEXT, &block, version, true).unwrap();
		assert_eq!(&encoded[..legacy.len()], legacy.as_slice());
		assert_eq!(&encoded[legacy.len()..], &opening.serialize());
		without_extra.clear();
		block
			.write_network(&mut ser::BinNetworkWriter::new(
				&mut without_extra,
				version,
				CONTEXT,
				false,
			))
			.unwrap();
		assert_eq!(without_extra, legacy);
		let mut body = encoded.as_slice();
		assert_eq!(
			ser::BufferedNetworkReader::new(&mut body, version, CONTEXT, true)
				.read_network_body_strict::<Block>()
				.unwrap()
				.coinbase_opening,
			Some(opening)
		);
		let mut body = without_extra.as_slice();
		assert_eq!(
			ser::BufferedNetworkReader::new(&mut body, version, CONTEXT, false)
				.read_network_body_strict::<Block>()
				.unwrap()
				.coinbase_opening,
			None
		);
		let mut body = without_extra.as_slice();
		assert!(
			ser::BufferedNetworkReader::new(&mut body, version, CONTEXT, true)
				.read_network_body_strict::<Block>()
				.is_err()
		);
		// A peer that did not negotiate extra data must not silently accept it.
		let mut body = encoded.as_slice();
		assert!(
			ser::BufferedNetworkReader::new(&mut body, version, CONTEXT, false)
				.read_network_body_strict::<Block>()
				.is_err()
		);
		let restored: Block =
			ser::deserialize_network_strict(&mut encoded.as_slice(), version, CONTEXT, true)
				.unwrap();
		assert_eq!(restored.coinbase_opening, Some(opening));
		assert_eq!(
			restored.hash(CONTEXT).unwrap(),
			block.header.hash(CONTEXT).unwrap()
		);
		for length in [legacy.len(), encoded.len() - 1] {
			assert!(ser::deserialize_network_strict::<Block, _>(
				&mut &encoded[..length],
				version,
				CONTEXT,
				true
			)
			.is_err());
		}
		let mut trailing = encoded.clone();
		trailing.push(0);
		assert!(ser::deserialize_network_strict::<Block, _>(
			&mut trailing.as_slice(),
			version,
			CONTEXT,
			true
		)
		.is_err());
		let compact = CompactBlock::from(block.clone()).unwrap();
		assert_eq!(compact.hash(CONTEXT).unwrap(), block.hash(CONTEXT).unwrap());
		let bytes = ser::serialize_network_vec(CONTEXT, &compact, version, true).unwrap();
		let mut body = bytes.as_slice();
		assert_eq!(
			ser::BufferedNetworkReader::new(&mut body, version, CONTEXT, true)
				.read_network_body_strict::<CompactBlock>()
				.unwrap()
				.coinbase_opening,
			Some(opening)
		);
		without_extra.clear();
		compact
			.write_network(&mut ser::BinNetworkWriter::new(
				&mut without_extra,
				version,
				CONTEXT,
				false,
			))
			.unwrap();
		assert_eq!(&bytes[..without_extra.len()], without_extra.as_slice());
		assert_eq!(&bytes[without_extra.len()..], &opening.serialize());
		let mut body = without_extra.as_slice();
		assert_eq!(
			ser::BufferedNetworkReader::new(&mut body, version, CONTEXT, false)
				.read_network_body_strict::<CompactBlock>()
				.unwrap()
				.coinbase_opening,
			None
		);
		let mut body = without_extra.as_slice();
		assert!(
			ser::BufferedNetworkReader::new(&mut body, version, CONTEXT, true)
				.read_network_body_strict::<CompactBlock>()
				.is_err()
		);
		let mut body = bytes.as_slice();
		assert!(
			ser::BufferedNetworkReader::new(&mut body, version, CONTEXT, false)
				.read_network_body_strict::<CompactBlock>()
				.is_err()
		);
		let compact: CompactBlock =
			ser::deserialize_network_strict(&mut bytes.as_slice(), version, CONTEXT, true).unwrap();
		let hydrated = Block::hydrate_from(compact, &[]).unwrap();
		assert_eq!(hydrated.coinbase_opening, block.coinbase_opening);
		assert_eq!(
			ser::serialize_network_vec(CONTEXT, &hydrated, version, true).unwrap(),
			encoded
		);
	}
}
