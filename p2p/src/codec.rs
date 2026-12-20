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

//! Provides a connection wrapper that handles the lower level tasks in sending
//! or receiving data from the TCP socket, as well as dealing with timeouts.
//!
//! Because of a few idiosyncracies in the Rust `TcpStream`, this has to use
//! async I/O to be able to both read *and* write on the connection. Which
//! forces us to go through some additional gymnastic to loop over the async
//! stream and make sure we get the right number of bytes out.

use crate::msg::HeadersData;
use crate::msg::{Message, MsgHeader, MsgHeaderWrapper, Type, READ_CHUNK_SIZE};
use crate::tor::tcp_data_stream::TcpDataReadHalfStream;
use crate::types::{Error, MAX_BLOCK_HEADERS};
use mwc_core::core::block::{BlockHeader, UntrustedBlockHeader};
use mwc_core::global::header_size_bytes;
use mwc_core::ser::Reader;
use mwc_core::ser::{BufferedNetworkReader, NetworkReadable, ProtocolVersion};
use mwc_crates::bytes::{Buf, Bytes, BytesMut};
use std::cmp::min;
use std::convert::TryFrom;
use std::io::{self, Read};
use std::mem;
use std::time::{Duration, Instant};

const HEADER_IO_TIMEOUT: Duration = Duration::from_millis(1000);
pub const BODY_IO_TIMEOUT: Duration = Duration::from_millis(60000);
const HEADER_BATCH_SIZE: usize = 32;

enum DecodeState {
	None,
	Header(MsgHeader),
	Discard(usize),
	BlockHeaders {
		bytes_left: usize,
		items_left: usize,
		headers: Vec<BlockHeader>,
	},
}

impl DecodeState {
	fn _is_none(&self) -> bool {
		match self {
			DecodeState::None => true,
			_ => false,
		}
	}
}

pub struct NetworkCodec {
	pub version: ProtocolVersion,
	context_id: u32,
	block_extra: bool,
	stream: TcpDataReadHalfStream,
	buffer: BytesMut,
	read_buf: [u8; READ_CHUNK_SIZE],
	state: DecodeState,
	bytes_read: usize,
	body_deadline: Option<Instant>,
}

impl NetworkCodec {
	pub fn new(
		version: ProtocolVersion,
		context_id: u32,
		block_extra: bool,
		stream: TcpDataReadHalfStream,
	) -> Self {
		Self {
			version,
			context_id,
			block_extra,
			stream,
			buffer: BytesMut::with_capacity(READ_CHUNK_SIZE),
			read_buf: [0; READ_CHUNK_SIZE],
			state: DecodeState::None,
			bytes_read: 0,
			body_deadline: Option::None,
		}
	}

	/// Destroy the codec and return the reader
	pub fn _stream(self) -> TcpDataReadHalfStream {
		self.stream
	}

	pub fn is_none_state(&self) -> bool {
		match self.state {
			DecodeState::None => true,
			_ => false,
		}
	}

	pub fn has_buffered_data(&self) -> bool {
		!self.buffer.is_empty()
	}

	/// Length of the next item we are expecting, could be msg header, body, block header or attachment chunk
	fn next_len(&self) -> Result<usize, Error> {
		match &self.state {
			DecodeState::None => Ok(MsgHeader::LEN),
			DecodeState::Header(h) if h.msg_type == Type::Headers => {
				// If we are receiving a list of headers, read off the item count first
				Ok(min(h.msg_len, 2))
			}
			DecodeState::Header(header) => Ok(header.msg_len),
			DecodeState::Discard(remaining) => Ok(min(*remaining, READ_CHUNK_SIZE)),
			DecodeState::BlockHeaders { bytes_left, .. } => {
				// The header length varies with the number of edge bits. Therefore we overestimate
				// its size and only actually read the bytes we need
				Ok(min(*bytes_left, header_size_bytes(self.context_id, 63)))
			}
		}
	}

	/// Set stream timeout for the next low-level read.
	fn set_stream_timeout(&mut self, timeout: Duration) -> Result<(), Error> {
		self.stream.set_read_timeout(timeout);
		Ok(())
	}

	fn read_deadline(&mut self) -> Instant {
		if matches!(&self.state, DecodeState::None) {
			Instant::now() + HEADER_IO_TIMEOUT
		} else {
			*self
				.body_deadline
				.get_or_insert_with(|| Instant::now() + BODY_IO_TIMEOUT)
		}
	}

	fn read_until_buffered(&mut self, next_len: usize) -> Result<(), Error> {
		let to_read = next_len.saturating_sub(self.buffer.len());
		if to_read == 0 {
			return Ok(());
		}

		self.buffer.reserve(to_read);
		let deadline = self.read_deadline();

		while self.buffer.len() < next_len {
			let timeout = deadline
				.checked_duration_since(Instant::now())
				.ok_or_else(|| io::Error::new(io::ErrorKind::TimedOut, "read deadline elapsed"))?;
			if timeout.is_zero() {
				return Err(
					io::Error::new(io::ErrorKind::TimedOut, "read deadline elapsed").into(),
				);
			}

			self.set_stream_timeout(timeout)?;
			let remaining = next_len - self.buffer.len();
			let read_len = min(self.read_buf.len(), remaining);
			match self.stream.read(&mut self.read_buf[..read_len]) {
				Ok(0) => {
					return Err(io::Error::new(
						io::ErrorKind::UnexpectedEof,
						"failed to fill whole buffer",
					)
					.into());
				}
				Ok(read) => {
					self.buffer.extend_from_slice(&self.read_buf[..read]);
					self.bytes_read = self.bytes_read.checked_add(read).ok_or_else(|| {
						Error::DataOverflow(format!(
							"NetworkCodec::read_inner, bytes_read={} read={}",
							self.bytes_read, read
						))
					})?;
				}
				Err(e) => return Err(e.into()),
			}
		}

		Ok(())
	}

	fn read_inner(
		&mut self,
		mut accept: impl FnMut(Type) -> Result<bool, Error>,
	) -> Result<Option<Message>, Error> {
		self.bytes_read = 0;
		loop {
			let next_len = self.next_len()?;
			self.read_until_buffered(next_len)?;
			match &mut self.state {
				DecodeState::None => {
					// Parse header and keep reading
					let mut raw = self.buffer.split_to(next_len).freeze();
					let mut reader = BufferedNetworkReader::new(
						&mut raw,
						self.version,
						self.context_id,
						self.block_extra,
					);
					// Validate the envelope first. Store the decision across partial reads
					// and header batches so scheduling and penalties happen only once.
					self.state = match MsgHeaderWrapper::read_network(&mut reader)? {
						MsgHeaderWrapper::Known(header) if accept(header.msg_type)? => {
							DecodeState::Header(header)
						}
						MsgHeaderWrapper::Known(header) => DecodeState::Discard(header.msg_len),
						MsgHeaderWrapper::Unknown(len, _) => DecodeState::Discard(len),
					};
				}
				DecodeState::Header(header) => {
					let mut raw = self.buffer.split_to(next_len).freeze();
					if header.msg_type == Type::Headers {
						// Special consideration for a list of headers, as we want to verify and process
						// them as they come in instead of only after the full list has been received
						let mut reader = BufferedNetworkReader::new(
							&mut raw,
							self.version,
							self.context_id,
							self.block_extra,
						);
						let items_left = reader.read_u16()? as usize;
						if items_left > MAX_BLOCK_HEADERS as usize {
							return Err(Error::BadMessage(format!(
								"Too many block headers: {}, max: {}",
								items_left, MAX_BLOCK_HEADERS
							)));
						}
						// Zero headers are not welcome as well - looks like a spam
						if items_left == 0 {
							return Err(Error::BadMessage("Empty headers message".into()));
						}
						self.state = DecodeState::BlockHeaders {
							bytes_left: header.msg_len.checked_sub(2).ok_or_else(|| {
								Error::DataOverflow(format!(
									"NetworkCodec::read_inner, msg_len={}",
									header.msg_len
								))
							})?,
							items_left,
							headers: Vec::with_capacity(min(HEADER_BATCH_SIZE, items_left)),
						};
					} else {
						// Return full message
						let msg = decode_network_message(
							header,
							&mut raw,
							self.version,
							self.context_id,
							self.block_extra,
						);
						self.state = DecodeState::None;
						self.body_deadline = Option::None;
						return msg.map(Some);
					}
				}
				DecodeState::Discard(remaining) => {
					// Consume only this frame, in bounded chunks under one body deadline.
					// read_until_buffered accounts for partial reads and buffered bytes.
					self.buffer.advance(next_len);
					*remaining -= next_len;
					if *remaining == 0 {
						self.state = DecodeState::None;
						self.body_deadline = None;
						return Ok(None);
					}
				}
				DecodeState::BlockHeaders {
					bytes_left,
					items_left,
					headers,
				} => {
					if *bytes_left == 0 {
						let items_left = *items_left;
						self.state = DecodeState::None;
						self.body_deadline = Option::None;
						if items_left > 0 {
							return Err(Error::BadMessage("Headers read error".into()));
						}
						return Ok(Some(Message::Headers(HeadersData {
							headers: vec![],
							remaining: 0,
						})));
					}

					let mut reader = BufferedNetworkReader::new(
						&mut self.buffer,
						self.version,
						self.context_id,
						self.block_extra,
					);
					let header: UntrustedBlockHeader = reader.read_network_body()?;
					let bytes_read = usize::try_from(reader.bytes_read()).map_err(|_| {
						Error::DataOverflow(format!(
							"NetworkCodec::read_inner, bytes_read={}",
							reader.bytes_read()
						))
					})?;
					headers.push(header.into());
					*bytes_left = bytes_left.saturating_sub(bytes_read);
					*items_left = items_left.checked_sub(1).ok_or_else(|| {
						Error::DataOverflow(format!(
							"NetworkCodec::read_inner, items_left={}",
							*items_left
						))
					})?;
					let remaining = *items_left as u64;
					if headers.len() == HEADER_BATCH_SIZE || remaining == 0 {
						let mut h = Vec::with_capacity(min(HEADER_BATCH_SIZE, *items_left));
						mem::swap(headers, &mut h);
						if remaining == 0 {
							let bytes_left = *bytes_left;
							self.state = DecodeState::None;
							self.body_deadline = Option::None;
							if bytes_left > 0 {
								return Err(Error::BadMessage("Headers read error".into()));
							}
						}
						return Ok(Some(Message::Headers(HeadersData {
							headers: h,
							remaining,
						})));
					}
				}
			}
		}
	}

	/// Return one decoded message or header batch. Skipped frames return None
	/// so the reader can account for their bytes and check for shutdown.
	pub fn read(
		&mut self,
		accept: impl FnMut(Type) -> Result<bool, Error>,
	) -> (Result<Option<Message>, Error>, usize) {
		let msg = self.read_inner(accept);
		(msg, self.bytes_read)
	}
}

// TODO: replace with a macro?
fn decode_network_message(
	header: &MsgHeader,
	body: &mut Bytes,
	version: ProtocolVersion,
	context_id: u32,
	block_extra: bool,
) -> Result<Message, Error> {
	// The handshake selects one wire format for this connection. Never retry
	// another decoder after a missing opening or any other malformed body.
	let mut msg = BufferedNetworkReader::new(body, version, context_id, block_extra);
	let c = match header.msg_type {
		Type::Ping => Message::Ping(msg.read_network_body_strict()?),
		Type::Pong => Message::Pong(msg.read_network_body_strict()?),
		Type::BanReason => Message::BanReason(msg.read_network_body_strict()?),
		Type::TransactionKernel => Message::TransactionKernel(msg.read_network_body_strict()?),
		Type::GetTransaction => Message::GetTransaction(msg.read_network_body_strict()?),
		Type::Transaction => Message::Transaction(msg.read_network_body_strict()?),
		Type::StemTransaction => Message::StemTransaction(msg.read_network_body_strict()?),
		Type::GetBlock => Message::GetBlock(msg.read_network_body_strict()?),
		Type::Block => Message::Block(msg.read_network_body_strict()?),
		Type::GetCompactBlock => Message::GetCompactBlock(msg.read_network_body_strict()?),
		Type::CompactBlock => Message::CompactBlock(msg.read_network_body_strict()?),
		Type::GetHeaders => Message::GetHeaders(msg.read_network_body_strict()?),
		Type::Header => Message::Header(msg.read_network_body_strict()?),
		Type::GetPeerAddrs => Message::GetPeerAddrs(msg.read_network_body_strict()?),
		Type::PeerAddrs => Message::PeerAddrs(msg.read_network_body_strict()?),
		Type::TxHashSetRequest => Message::TxHashSetRequest(msg.read_network_body_strict()?),
		Type::TxHashSetArchive => Message::TxHashSetArchive(msg.read_network_body_strict()?),
		Type::GetHeadersHashesSegment => {
			Message::GetHeadersHashesSegment(msg.read_network_body_strict()?)
		}
		Type::OutputHeadersHashesSegment => {
			Message::OutputHeadersHashesSegment(msg.read_network_body_strict()?)
		}
		Type::GetOutputBitmapSegment => {
			Message::GetOutputBitmapSegment(msg.read_network_body_strict()?)
		}
		Type::OutputBitmapSegment => Message::OutputBitmapSegment(msg.read_network_body_strict()?),
		Type::StartPibdSyncRequest => {
			Message::StartPibdSyncRequest(msg.read_network_body_strict()?)
		}
		Type::StartHeadersHashRequest => {
			Message::StartHeadersHashRequest(msg.read_network_body_strict()?)
		}
		Type::StartHeadersHashResponse => {
			Message::StartHeadersHashResponse(msg.read_network_body_strict()?)
		}
		Type::PibdSyncState => Message::PibdSyncState(msg.read_network_body_strict()?),
		Type::GetOutputSegment => Message::GetOutputSegment(msg.read_network_body_strict()?),
		Type::OutputSegment => Message::OutputSegment(msg.read_network_body_strict()?),
		Type::GetRangeProofSegment => {
			Message::GetRangeProofSegment(msg.read_network_body_strict()?)
		}
		Type::RangeProofSegment => Message::RangeProofSegment(msg.read_network_body_strict()?),
		Type::GetKernelSegment => Message::GetKernelSegment(msg.read_network_body_strict()?),
		Type::KernelSegment => Message::KernelSegment(msg.read_network_body_strict()?),
		Type::HasAnotherArchiveHeader => {
			Message::HasAnotherArchiveHeader(msg.read_network_body_strict()?)
		}
		Type::Error | Type::Hand | Type::Shake | Type::Headers => {
			return Err(Error::UnexpectedMessage(format!(
				"get message with type {:?} (code {})",
				header.msg_type, header.msg_type as u32
			)));
		}
		// Note, Type::TorAddress is depricated and will be ignored. Keeping here for backward compatibility
		Type::TorAddress => Message::TorAddress(msg.read_network_body_strict()?),
	};
	Ok(c)
}

#[cfg(test)]
mod tests {
	use super::*;
	use crate::msg::Ping;
	use crate::tor::tcp_data_stream::TcpDataStream;
	use mwc_core::global::{self, ChainTypes};
	use mwc_core::pow::Difficulty;
	use mwc_core::ser::{self, BinNetworkWriter, NetworkWriteable, Writer};
	use mwc_crates::tokio::io::AsyncWriteExt;
	use mwc_crates::tokio::net::{TcpListener, TcpStream};

	fn codec_with_input(bytes: Vec<u8>) -> NetworkCodec {
		let async_rt = mwc_util::global_runtime().unwrap();
		let (mut client, server) = async_rt.block_on(async {
			let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
			let addr = listener.local_addr().unwrap();
			let client = TcpStream::connect(addr).await.unwrap();
			let (server, _) = listener.accept().await.unwrap();
			(client, server)
		});
		async_rt.block_on(async { client.write_all(&bytes).await.unwrap() });

		let stream = TcpDataStream::from_tcp(server);
		let (reader, _) = stream.split().unwrap();
		NetworkCodec::new(ProtocolVersion::local(), 0, false, reader)
	}

	fn setup() {
		mwc_util::init_global_runtime().unwrap();
		global::set_local_chain_type(ChainTypes::AutomatedTesting);
	}

	fn ping_body() -> Vec<u8> {
		let ping = Ping {
			total_difficulty: Difficulty::from_num(7),
			height: 42,
		};
		let mut bytes = Vec::new();
		let mut writer = BinNetworkWriter::new(&mut bytes, ProtocolVersion::local(), 0, true);
		ping.write_network(&mut writer).unwrap();
		bytes
	}

	fn headers_message_with_count_only(count: u16) -> Vec<u8> {
		let header = MsgHeader::new(0, Type::Headers, 2);
		let mut bytes =
			ser::serialize_network_vec(0, &header, ProtocolVersion::local(), true).unwrap();
		let mut writer = BinNetworkWriter::new(&mut bytes, ProtocolVersion::local(), 0, true);
		writer.write_u16(count).unwrap();
		bytes
	}

	fn headers_message_with_len_and_count(msg_len: usize, count: u16) -> Vec<u8> {
		let header = MsgHeader::new(0, Type::Headers, msg_len);
		let mut bytes =
			ser::serialize_network_vec(0, &header, ProtocolVersion::local(), true).unwrap();
		let mut writer = BinNetworkWriter::new(&mut bytes, ProtocolVersion::local(), 0, true);
		writer.write_u16(count).unwrap();
		bytes
	}

	fn partial_header_bytes() -> Vec<u8> {
		let header = MsgHeader::new(0, Type::Ping, 0);
		let mut bytes =
			ser::serialize_network_vec(0, &header, ProtocolVersion::local(), true).unwrap();
		bytes.truncate(MsgHeader::LEN - 1);
		bytes
	}

	#[test]
	fn rejected_and_unknown_frames_are_drained_before_the_next_message() {
		setup();
		// Both bodies span multiple reads and contain invalid block bytes. Neither
		// should be deserialized, and the following Ping must remain intact.
		let len = 2 * READ_CHUNK_SIZE + 17;
		let header = MsgHeader::new(0, Type::Block, len);
		let version = ProtocolVersion::local();
		let mut frame = ser::serialize_network_vec(0, &header, version, true).unwrap();
		frame.resize(MsgHeader::LEN + len, 0xff);
		let mut wire = frame.clone();
		frame[2] = 255; // Unknown wire type.
		wire.extend_from_slice(&frame);
		let ping = ping_body();
		let header = MsgHeader::new(0, Type::Ping, ping.len());
		wire.extend(ser::serialize_network_vec(0, &header, version, true).unwrap());
		wire.extend_from_slice(&ping);

		let mut codec = codec_with_input(wire);
		let mut checked = Vec::new();
		for _ in 0..2 {
			let (result, bytes) = codec.read(|kind| {
				checked.push(kind);
				Ok(false)
			});
			assert!(matches!(result, Ok(None)));
			assert_eq!(bytes, frame.len());
			assert!(codec.buffer.capacity() <= READ_CHUNK_SIZE);
			assert!(codec.is_none_state());
			assert!(codec.body_deadline.is_none());
		}
		assert_eq!(checked, [Type::Block]);
		let (result, bytes) = codec.read(|kind| Ok(kind == Type::Ping));
		assert!(matches!(result, Ok(Some(Message::Ping(p))) if p.height == 42));
		assert_eq!(bytes, MsgHeader::LEN + ping.len());
	}

	#[test]
	fn admission_runs_before_reading_the_body() {
		setup();
		// With only the envelope available the handler must run before the
		// stream reaches EOF. A truncated discard must fail without resyncing.
		let header = MsgHeader::new(0, Type::Headers, 100);
		let wire = ser::serialize_network_vec(0, &header, ProtocolVersion::local(), true).unwrap();
		let mut codec = codec_with_input(wire);
		let mut checked = false;
		let (result, bytes) = codec.read(|kind| {
			assert_eq!(kind, Type::Headers);
			checked = true;
			Ok(false)
		});
		assert!(checked);
		assert_eq!(bytes, MsgHeader::LEN);
		assert!(
			matches!(result, Err(Error::Connection(e)) if e.kind() == io::ErrorKind::UnexpectedEof)
		);
		assert!(matches!(codec.state, DecodeState::Discard(100)));
	}

	#[test]
	fn decode_network_message_accepts_exact_body() {
		setup();
		let bytes = ping_body();
		let header = MsgHeader::new(0, Type::Ping, bytes.len());
		let mut body = Bytes::from(bytes);

		match decode_network_message(&header, &mut body, ProtocolVersion::local(), 0, false) {
			Ok(Message::Ping(ping)) => assert_eq!(ping.height, 42),
			Ok(_) => panic!("expected ping message"),
			Err(err) => panic!("expected successful ping decode, got {:?}", err),
		}
	}

	#[test]
	fn decode_network_message_rejects_trailing_body_bytes() {
		setup();
		let mut bytes = ping_body();
		bytes.push(0);
		let header = MsgHeader::new(0, Type::Ping, bytes.len());
		let mut body = Bytes::from(bytes);

		match decode_network_message(&header, &mut body, ProtocolVersion::local(), 0, false) {
			Err(Error::Serialization(ser::Error::CorruptedData(msg))) => {
				assert!(msg.contains("Trailing bytes"), "{}", msg);
			}
			Ok(_) => panic!("expected trailing body byte rejection"),
			Err(err) => panic!("expected corrupted data rejection, got {:?}", err),
		}
	}

	mod block_extra_tests {
		use super::*;
		use mwc_core::core::{Block, CompactBlock};
		use mwc_core::{consensus, pow};
		use mwc_crates::secp::s2c::Opening;
		use mwc_crates::secp::{self, Secp256k1};

		fn opening() -> Opening {
			let secp = Secp256k1::with_caps(secp::ContextFlag::Commit).unwrap();
			let key = secp::key::SecretKey::from_slice(&secp, &[1; 32]).unwrap();
			let point = secp::key::PublicKey::from_secret_key(&secp, &key).unwrap();
			Opening::from_slice(&secp, &point.serialize_vec(&secp, true).unwrap()).unwrap()
		}

		fn block(context_id: u32, height: u64) -> Block {
			let mut block = Block::default(context_id);
			block.header.height = height;
			block.header.version = consensus::header_version(context_id, height);
			// Exercise the actual untrusted decoder, including header PoW checks.
			pow::pow_size(
				context_id,
				&mut block.header,
				Difficulty::min(),
				global::proofsize(context_id),
				global::min_edge_bits(context_id),
			)
			.unwrap();
			if consensus::is_coinbase_binding_enabled(context_id, height) {
				block.coinbase_opening = Some(opening());
			}
			block
		}

		fn encodings(context_id: u32, block: &Block) -> [(Type, Vec<u8>, Vec<u8>); 2] {
			let compact = CompactBlock::from(block.clone()).unwrap();
			let version = ProtocolVersion::local();
			let mut legacy_block = Vec::new();
			block
				.write_network(&mut BinNetworkWriter::new(
					&mut legacy_block,
					version,
					context_id,
					false,
				))
				.unwrap();
			let mut legacy_compact = Vec::new();
			compact
				.write_network(&mut BinNetworkWriter::new(
					&mut legacy_compact,
					version,
					context_id,
					false,
				))
				.unwrap();
			[
				(
					Type::Block,
					legacy_block,
					ser::serialize_network_vec(context_id, block, version, true).unwrap(),
				),
				(
					Type::CompactBlock,
					legacy_compact,
					ser::serialize_network_vec(context_id, &compact, version, true).unwrap(),
				),
			]
		}

		fn decode_opening(
			context_id: u32,
			msg_type: Type,
			bytes: Vec<u8>,
			block_extra: bool,
		) -> Result<Option<Opening>, Error> {
			let header = MsgHeader::new(context_id, msg_type, bytes.len());
			let mut body = Bytes::from(bytes);
			match decode_network_message(
				&header,
				&mut body,
				ProtocolVersion::local(),
				context_id,
				block_extra,
			)? {
				Message::Block(block) => {
					let block: Block = block.into();
					Ok(block.coinbase_opening)
				}
				Message::CompactBlock(block) => {
					let block: CompactBlock = block.into();
					Ok(block.coinbase_opening)
				}
				_ => panic!("expected a block message"),
			}
		}

		#[test]
		fn negotiated_block_format_uses_existing_message_types() {
			let context_id = 943_130;
			global::init_global_chain_type(context_id, ChainTypes::AutomatedTesting).unwrap();
			global::set_local_nrd_enabled(false);
			for height in [3, 4] {
				let block = block(context_id, height);
				for (msg_type, legacy, extended) in encodings(context_id, &block) {
					assert_eq!(
						decode_opening(context_id, msg_type, legacy.clone(), false).unwrap(),
						Option::None,
					);
					assert_eq!(
						decode_opening(context_id, msg_type, extended.clone(), true).unwrap(),
						block.coinbase_opening,
					);
					if height == 3 {
						assert_eq!(legacy, extended);
					} else {
						// Negotiation is mandatory: neither direction falls back to the
						// other format, even when the old body is otherwise valid.
						assert!(decode_opening(context_id, msg_type, legacy, true).is_err());
						assert!(decode_opening(context_id, msg_type, extended, false).is_err());
					}
				}
			}
		}

		#[test]
		fn negotiated_block_format_rejects_malformed_openings_and_trailing_bytes() {
			let context_id = 943_131;
			global::init_global_chain_type(context_id, ChainTypes::AutomatedTesting).unwrap();
			global::set_local_nrd_enabled(false);
			for height in [3, 4] {
				for (msg_type, legacy, extended) in
					encodings(context_id, &block(context_id, height))
				{
					if height == 3 {
						let mut unexpected = legacy;
						unexpected.extend_from_slice(&opening().serialize());
						for block_extra in [false, true] {
							assert!(decode_opening(
								context_id,
								msg_type,
								unexpected.clone(),
								block_extra
							)
							.is_err());
						}
						continue;
					}
					assert_eq!(extended.len(), legacy.len() + 33);
					let mut truncated = extended.clone();
					truncated.pop();
					assert!(decode_opening(context_id, msg_type, truncated, true).is_err());
					let mut invalid = extended.clone();
					invalid[legacy.len()] = 0; // Not a compressed curve-point prefix.
					assert!(decode_opening(context_id, msg_type, invalid, true).is_err());
					let mut trailing = extended;
					trailing.push(0);
					assert!(decode_opening(context_id, msg_type, trailing, true).is_err());
				}
			}
		}

		#[test]
		fn negotiated_block_formats_keep_untrusted_header_validation() {
			let context_id = 943_132;
			global::init_global_chain_type(context_id, ChainTypes::AutomatedTesting).unwrap();
			global::set_local_nrd_enabled(false);
			let mut block = block(context_id, 4);
			block.header.version.0 = 0;
			for (msg_type, legacy, extended) in encodings(context_id, &block) {
				for (block_extra, bytes) in [(false, legacy), (true, extended)] {
					assert!(matches!(
						decode_opening(context_id, msg_type, bytes, block_extra),
						Err(Error::Serialization(ser::Error::InvalidBlockVersion(_)))
					));
				}
			}
		}
	}

	#[test]
	fn headers_read_rejects_missing_declared_header_bytes() {
		setup();
		let mut codec = codec_with_input(headers_message_with_count_only(1));

		match codec.read_inner(|_| Ok(true)) {
			Err(Error::BadMessage(msg)) => assert!(msg.contains("Headers read error"), "{}", msg),
			Ok(_) => panic!("expected missing header bytes rejection"),
			Err(err) => panic!("expected bad message rejection, got {:?}", err),
		}
	}

	#[test]
	fn headers_read_rejects_count_above_max_block_headers() {
		setup();
		let mut codec = codec_with_input(headers_message_with_count_only(
			MAX_BLOCK_HEADERS as u16 + 1,
		));

		match codec.read_inner(|_| Ok(true)) {
			Err(Error::BadMessage(msg)) => {
				assert!(msg.contains("Too many block headers"), "{}", msg);
			}
			Ok(_) => panic!("expected oversized headers count rejection"),
			Err(err) => panic!("expected bad message rejection, got {:?}", err),
		}
	}

	#[test]
	fn headers_read_rejects_zero_count_with_non_empty_body() {
		setup();
		let mut codec = codec_with_input(headers_message_with_len_and_count(3, 0));

		match codec.read_inner(|_| Ok(true)) {
			Err(Error::BadMessage(msg)) => {
				assert!(msg.contains("Empty headers message"), "{}", msg)
			}
			Ok(_) => panic!("expected inconsistent headers body rejection"),
			Err(err) => panic!("expected bad message rejection, got {:?}", err),
		}
	}

	#[test]
	fn read_preserves_partial_header_bytes_on_error() {
		setup();
		let bytes = partial_header_bytes();
		let mut codec = codec_with_input(bytes.clone());

		let (msg, bytes_read) = codec.read(|_| Ok(true));

		match msg {
			Err(Error::Connection(err)) => assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof),
			Ok(_) => panic!("expected truncated header rejection"),
			Err(err) => panic!("expected connection error, got {:?}", err),
		}
		assert_eq!(bytes_read, bytes.len());
		assert_eq!(codec.buffer.len(), bytes.len());
		assert_eq!(&codec.buffer[..], &bytes[..]);
		assert!(codec.is_none_state());
		assert!(codec.has_buffered_data());
	}
}
