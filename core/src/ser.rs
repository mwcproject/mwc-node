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

//! Binary serialization for the network and database.
//!
//! Network messages use `read_network` and `write_network` with the negotiated
//! protocol version. Database records use `read_db` and `write_db` with a layout
//! version owned by each record. Shared field encodings use `Reader` and `Writer`
//! without access to a protocol version.

use crate::core::hash::{DefaultHashable, Hash, Hashed};
use crate::global::PROTOCOL_VERSION;
use keychain::{BlindingFactor, Identifier, IDENTIFIER_SIZE};
use mwc_crates::byteorder::{BigEndian, ByteOrder};
use mwc_crates::bytes::Buf;
use mwc_crates::secp;
use mwc_crates::secp::constants::{
	AGG_SIGNATURE_SIZE, COMPRESSED_PUBLIC_KEY_SIZE, MAX_PROOF_SIZE, PEDERSEN_COMMITMENT_SIZE,
	SECRET_KEY_SIZE,
};
use mwc_crates::secp::key::PublicKey;
use mwc_crates::secp::pedersen::{Commitment, RangeProof};
use mwc_crates::secp::s2c::Opening;
use mwc_crates::secp::AggSigSignature;
use mwc_crates::serde::{self, Deserialize, Serialize};
use mwc_crates::zeroize::Zeroizing;
use std::fmt::{self, Debug};
use std::io::{self, Read, Write};
use std::{cmp, marker};
use util::secp_static;

/// Serialization size limit for a single chunk/object or array.
/// WARNING!!! You can increase the number, but never decrease
pub const READ_CHUNK_LIMIT: usize = 100_000;
/// Serialization size limit for number in arrays.
/// WARNING!!! You can increase the number, but never decrease
pub const READ_VEC_SIZE_LIMIT: u64 = 100_000;

/// Possible errors deriving from serializing or deserializing.
#[derive(thiserror::Error, Debug)]
pub enum Error {
	/// Wraps an io error produced when reading or writing
	#[error("Serialization IO error {0}")]
	IOErr(#[from] io::Error),
	/// Wraps secp256k1 error
	#[error("Serialization Secp error, {0}")]
	SecpError(secp::Error),
	/// Expected a given value that wasn't found
	#[error("Unexpected Data, expected {expected:?}, got {received:?}")]
	UnexpectedData {
		/// What we wanted
		expected: Vec<u8>,
		/// What we got
		received: Vec<u8>,
	},
	/// Data wasn't in a consumable format
	#[error("Serialization Corrupted data, {0}")]
	CorruptedData(String),
	/// Data overflow error
	#[error("Serialization data overflow error, {0}")]
	DataOverflow(String),
	/// Incorrect number of elements (when deserializing a vec via read_multi_network say).
	#[error("Serialization Count error, {0}")]
	CountError(String),
	/// When asked to read too much data
	#[error("Serialization Too large write, {0}")]
	TooLargeWriteErr(String),
	/// When asked to read too much data
	#[error("Serialization Too large read, {0}")]
	TooLargeReadErr(String),
	/// Error from from_hex deserialization
	#[error("Serialization Hex error {0}")]
	HexError(String),
	/// Inputs/outputs/kernels must be sorted lexicographically.
	#[error("Serialization Broken Sort order")]
	SortError,
	/// Inputs/outputs/kernels must be unique.
	#[error("Serialization Unexpected Duplicate")]
	DuplicateError,
	/// Block header version (hard-fork schedule).
	#[error("Serialization Invalid block version, {0}")]
	InvalidBlockVersion(String),
	/// utf8 conversion failed
	#[error("UTF8 conversion failed")]
	Utf8Conversion(String),
	/// Unsupported protocol version
	#[error("unsupported protocol version, {0}")]
	UnsupportedProtocolVersion(String),
}

impl From<secp::Error> for Error {
	fn from(e: secp::Error) -> Error {
		Error::SecpError(e)
	}
}

/// Signal to a serializable object how much of its data should be serialized
#[derive(Copy, Clone, PartialEq, Eq)]
pub enum SerializationMode {
	/// Serialize everything sufficiently to fully reconstruct the object
	Full,
	/// Serialize the data that defines the object
	Hash,
}

impl SerializationMode {
	/// Hash mode?
	pub fn is_hash_mode(&self) -> bool {
		match self {
			SerializationMode::Hash => true,
			_ => false,
		}
	}
}

/// Binary operations shared by network, hashing and database writers.
pub trait Writer {
	/// The mode this serializer is writing in
	fn serialization_mode(&self) -> SerializationMode;

	/// Return context Id for this writing session
	fn get_context_id(&self) -> u32;

	/// Writes a u8 as bytes
	fn write_u8(&mut self, n: u8) -> Result<(), Error> {
		self.write_fixed_bytes(&[n])
	}

	/// Writes a u16 as bytes
	fn write_u16(&mut self, n: u16) -> Result<(), Error> {
		let mut bytes = [0; 2];
		BigEndian::write_u16(&mut bytes, n);
		self.write_fixed_bytes(&bytes)
	}

	/// Writes a u32 as bytes
	fn write_u32(&mut self, n: u32) -> Result<(), Error> {
		let mut bytes = [0; 4];
		BigEndian::write_u32(&mut bytes, n);
		self.write_fixed_bytes(&bytes)
	}

	/// Writes a u32 as bytes
	fn write_i32(&mut self, n: i32) -> Result<(), Error> {
		let mut bytes = [0; 4];
		BigEndian::write_i32(&mut bytes, n);
		self.write_fixed_bytes(&bytes)
	}

	/// Writes a u64 as bytes
	fn write_u64(&mut self, n: u64) -> Result<(), Error> {
		let mut bytes = [0; 8];
		BigEndian::write_u64(&mut bytes, n);
		self.write_fixed_bytes(&bytes)
	}

	/// Writes a i64 as bytes
	fn write_i64(&mut self, n: i64) -> Result<(), Error> {
		let mut bytes = [0; 8];
		BigEndian::write_i64(&mut bytes, n);
		self.write_fixed_bytes(&bytes)
	}

	/// Writes a variable number of bytes. The length is encoded as a 64-bit
	/// prefix.
	fn write_bytes<T: AsRef<[u8]>>(&mut self, bytes: T) -> Result<(), Error> {
		self.write_u64(bytes.as_ref().len() as u64)?;
		self.write_fixed_bytes(bytes)
	}

	/// Writes a fixed number of bytes. The reader is expected to know the actual length on read.
	fn write_fixed_bytes<T: AsRef<[u8]>>(&mut self, bytes: T) -> Result<(), Error>;

	/// Writes a fixed length of "empty" bytes.
	fn write_empty_bytes(&mut self, length: usize) -> Result<(), Error> {
		self.write_fixed_bytes(vec![0u8; length])
	}
}

/// Binary operations shared by network and database readers.
pub trait Reader {
	/// Total bytes consumed by this reader.
	fn bytes_read(&self) -> u64;
	/// True when this reader can prove unread bytes are still buffered.
	fn has_pending_data(&self) -> bool {
		false
	}
	/// Fill the entire destination, counting any bytes consumed before an error.
	fn read_into(&mut self, destination: &mut [u8]) -> Result<(), Error>;

	/// Read one byte.
	fn read_u8(&mut self) -> Result<u8, Error> {
		let mut bytes = [0; 1];
		self.read_into(&mut bytes)?;
		Ok(bytes[0])
	}

	/// Read a big-endian unsigned 16-bit integer.
	fn read_u16(&mut self) -> Result<u16, Error> {
		let mut bytes = [0; 2];
		self.read_into(&mut bytes)?;
		Ok(u16::from_be_bytes(bytes))
	}

	/// Read a big-endian unsigned 32-bit integer.
	fn read_u32(&mut self) -> Result<u32, Error> {
		let mut bytes = [0; 4];
		self.read_into(&mut bytes)?;
		Ok(u32::from_be_bytes(bytes))
	}

	/// Read a big-endian unsigned 64-bit integer.
	fn read_u64(&mut self) -> Result<u64, Error> {
		let mut bytes = [0; 8];
		self.read_into(&mut bytes)?;
		Ok(u64::from_be_bytes(bytes))
	}

	/// Read a big-endian signed 32-bit integer.
	fn read_i32(&mut self) -> Result<i32, Error> {
		let mut bytes = [0; 4];
		self.read_into(&mut bytes)?;
		Ok(i32::from_be_bytes(bytes))
	}

	/// Read a big-endian signed 64-bit integer.
	fn read_i64(&mut self) -> Result<i64, Error> {
		let mut bytes = [0; 8];
		self.read_into(&mut bytes)?;
		Ok(i64::from_be_bytes(bytes))
	}

	/// Read a u64 length prefix and exactly that many bytes.
	fn read_bytes_len_prefix(&mut self) -> Result<Vec<u8>, Error> {
		let len = check_len(self.read_u64()?)?;
		self.read_fixed_bytes(len)
	}

	/// Check the size before allocating a buffer.
	fn read_fixed_bytes(&mut self, len: usize) -> Result<Vec<u8>, Error> {
		check_len(len as u64)?;
		let mut bytes = vec![0; len];
		self.read_into(&mut bytes)?;
		Ok(bytes)
	}

	/// Consume one byte and check that it has the expected value.
	fn expect_u8(&mut self, val: u8) -> Result<u8, Error> {
		let b = self.read_u8()?;
		if b == val {
			Ok(b)
		} else {
			Err(Error::UnexpectedData {
				expected: vec![val],
				received: vec![b],
			})
		}
	}

	/// Return context Id for this reading session
	fn get_context_id(&self) -> u32;

	/// Read a fixed number of "empty" bytes from the underlying reader.
	/// It is an error if any non-empty bytes encountered.
	fn read_empty_bytes(&mut self, length: usize) -> Result<(), Error> {
		for _ in 0..length {
			if self.read_u8()? != 0u8 {
				return Err(Error::CorruptedData(
					"Not found expected 'empty' bytes".to_string(),
				));
			}
		}
		Ok(())
	}
}

/// A reader for messages with a known protocol version.
pub trait NetworkReader: Reader {
	/// The protocol version used to decode this message.
	fn protocol_version(&self) -> ProtocolVersion;

	/// Whether the peer negotiated the extended block format.
	fn block_extra(&self) -> bool;
}

/// A writer for protocol messages and their consensus hash representation.
pub trait NetworkWriter: Writer {
	/// The protocol version used to encode this message.
	fn protocol_version(&self) -> ProtocolVersion;

	/// Whether the peer negotiated the extended block format.
	fn block_extra(&self) -> bool;
}

/// A database input stream. Each record reads its own layout version.
/// A database decoder cannot depend on the network protocol version.
///
/// ```compile_fail,E0599
/// use mwc_core::ser::DBReader;
/// fn read_record<R: DBReader>(reader: &mut R) {
///     let _ = reader.protocol_version();
/// }
/// ```
pub trait DBReader: Reader {
	/// Whether to validate stored commitments with secp256k1.
	fn security(&self) -> bool {
		true
	}
}

/// A database output stream. Each record writes its own layout version.
/// Even a type with both encodings cannot send its network layout to this stream.
///
/// ```compile_fail,E0277
/// use mwc_core::ser::{DBWriter, NetworkWriteable};
/// fn write_record<W: DBWriter>(writer: &mut W) {
///     1u64.write_network(writer).unwrap();
/// }
/// ```
pub trait DBWriter: Writer {}

/// A value with a wire encoding. Consensus hashes use the same interface in hash mode.
pub trait NetworkWriteable {
	/// Write the representation for the writer's protocol version or hash mode.
	fn write_network<W: NetworkWriter>(&self, writer: &mut W) -> Result<(), Error>;
}

/// A value that can be stored in the database.
pub trait DBWriteable {
	/// Write the current layout, including the type's version byte when applicable.
	fn write_db<W: DBWriter>(&self, writer: &mut W) -> Result<(), Error>;
}

/// Decode a known number of network values one at a time.
pub struct IteratingNetworkReader<'a, T, R: NetworkReader> {
	count: u64,
	curr: u64,
	reader: &'a mut R,
	_marker: marker::PhantomData<T>,
}

impl<'a, T, R: NetworkReader> IteratingNetworkReader<'a, T, R> {
	/// Read up to `count` values from the supplied network reader.
	pub fn new(reader: &'a mut R, count: u64) -> Self {
		let curr = 0;
		IteratingNetworkReader {
			count,
			curr,
			reader,
			_marker: marker::PhantomData,
		}
	}
}

impl<'a, T, R> Iterator for IteratingNetworkReader<'a, T, R>
where
	T: NetworkReadable,
	R: NetworkReader,
{
	type Item = Result<T, Error>;

	fn next(&mut self) -> Option<Self::Item> {
		if self.curr >= self.count {
			return None;
		}
		self.curr += 1;
		Some(T::read_network(self.reader))
	}
}

/// Read a counted sequence using the network encoding of each element.
pub fn read_multi_network<T, R>(reader: &mut R, count: u64) -> Result<Vec<T>, Error>
where
	T: NetworkReadable,
	R: NetworkReader,
{
	check_read_count(count)?;
	IteratingNetworkReader::new(reader, count).collect()
}

/// Read a counted sequence using each element's database layout.
pub(crate) fn read_multi_db<T: DBReadable, R: DBReader>(
	reader: &mut R,
	count: u64,
) -> Result<Vec<T>, Error> {
	check_read_count(count)?;
	(0..count).map(|_| T::read_db(reader)).collect()
}

/// Write elements whose count was already written by the enclosing record.
pub(crate) fn write_multi_db<T: DBWriteable, W: DBWriter>(
	writer: &mut W,
	values: &[T],
) -> Result<(), Error> {
	for value in values {
		value.write_db(writer)?;
	}
	Ok(())
}

fn check_read_count(count: u64) -> Result<(), Error> {
	if count > READ_VEC_SIZE_LIMIT {
		return Err(Error::TooLargeReadErr(format!(
			"Try to read {} items, limit is 100K",
			count
		)));
	}

	Ok(())
}

/// Version used to encode and decode protocol messages.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialOrd, PartialEq, Serialize)]
#[serde(crate = "serde")]
pub struct ProtocolVersion(pub u32);

impl ProtocolVersion {
	/// The max protocol version supported.
	pub const MAX: u32 = u32::MAX;

	/// Protocol version as u32 to allow for convenient exhaustive matching on values.
	pub fn value(self) -> u32 {
		self.0
	}

	/// Our default "local" protocol version.
	/// This protocol version is provided to peers as part of the Hand/Shake
	/// negotiation in the p2p layer. Connected peers will negotiate a suitable
	/// protocol version for serialization/deserialization of p2p messages.
	pub fn local() -> ProtocolVersion {
		PROTOCOL_VERSION
	}
}

impl fmt::Display for ProtocolVersion {
	fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
		write!(f, "{}", self.0)
	}
}

impl From<ProtocolVersion> for u32 {
	fn from(v: ProtocolVersion) -> u32 {
		v.0
	}
}

impl NetworkWriteable for ProtocolVersion {
	fn write_network<W: NetworkWriter>(&self, writer: &mut W) -> Result<(), Error> {
		writer.write_u32(self.0)
	}
}

impl NetworkReadable for ProtocolVersion {
	fn read_network<R: NetworkReader>(reader: &mut R) -> Result<ProtocolVersion, Error> {
		let version = reader.read_u32()?;
		Ok(ProtocolVersion(version))
	}
}

/// A value that can be read from the network.
pub trait NetworkReadable: Sized {
	/// Decode the representation for the reader's protocol version.
	fn read_network<R: NetworkReader>(reader: &mut R) -> Result<Self, Error>;
}

/// A value that can be loaded from the database.
pub trait DBReadable: Sized {
	/// Decode the stored layout. Versioned types handle layout changes here.
	fn read_db<R: DBReader>(reader: &mut R) -> Result<Self, Error>;
}

/// Encode a complete database record with canonical inputs and block extra data.
pub fn serialize_db<T: DBWriteable>(context_id: u32, value: &T) -> Result<Vec<u8>, Error> {
	let mut bytes = Vec::new();
	value.write_db(&mut BinDBWriter {
		sink: &mut bytes,
		context_id,
	})?;
	Ok(bytes)
}

/// Each type reads its own storage version. Reject trailing bytes after the value.
pub fn deserialize_db<T: DBReadable>(context_id: u32, bytes: &[u8]) -> Result<T, Error> {
	deserialize_db_with_security(context_id, bytes, true)
}

/// Decode one database record, optionally skipping secp256k1 commitment validation.
/// Use `deserialize_db` to keep validation enabled by default.
pub fn deserialize_db_with_security<T: DBReadable>(
	context_id: u32,
	bytes: &[u8],
	security: bool,
) -> Result<T, Error> {
	let mut reader = BinDBReader {
		source: bytes,
		context_id,
		bytes_read: 0,
		security,
	};
	let value = T::read_db(&mut reader)?;
	if !reader.source.is_empty() {
		return Err(Error::CorruptedData(
			"Trailing bytes after serialized object".to_string(),
		));
	}
	Ok(value)
}

/// Decode one network value and reject trailing bytes.
/// The caller specifies whether the selected format includes block extra data.
pub fn deserialize_network_strict<T: NetworkReadable, R: Read>(
	source: &mut R,
	version: ProtocolVersion,
	context_id: u32,
	block_extra: bool,
) -> Result<T, Error> {
	let mut reader = BinNetworkReader::new(source, version, context_id, block_extra);
	let value = T::read_network(&mut reader)?;
	reader.expect_end()?;
	Ok(value)
}

/// Decode one network value and allow forward-compatible trailing bytes.
/// The caller specifies whether the selected format includes block extra data.
pub fn deserialize_network_permissive<T: NetworkReadable, R: Read>(
	source: &mut R,
	version: ProtocolVersion,
	context_id: u32,
	block_extra: bool,
) -> Result<T, Error> {
	let mut reader = BinNetworkReader::new(source, version, context_id, block_extra);
	T::read_network(&mut reader)
}

/// Decode a network value using the local protocol version.
pub fn deserialize_network_default<T: NetworkReadable, R: Read>(
	context_id: u32,
	source: &mut R,
	block_extra: bool,
) -> Result<T, Error> {
	deserialize_network_strict(source, ProtocolVersion::local(), context_id, block_extra)
}

/// Encode a network value for the supplied protocol version.
/// The caller specifies whether the selected format includes block extra data.
pub fn serialize_network<W: NetworkWriteable>(
	sink: &mut dyn Write,
	version: ProtocolVersion,
	context_id: u32,
	thing: &W,
	block_extra: bool,
) -> Result<(), Error> {
	let mut writer = BinNetworkWriter::new(sink, version, context_id, block_extra);
	thing.write_network(&mut writer)
}

/// Encode a network value using the local protocol version.
pub fn serialize_network_default<W: NetworkWriteable>(
	context_id: u32,
	sink: &mut dyn Write,
	thing: &W,
	block_extra: bool,
) -> Result<(), Error> {
	serialize_network(
		sink,
		ProtocolVersion::local(),
		context_id,
		thing,
		block_extra,
	)
}

/// Encode a network value into a byte vector.
pub fn serialize_network_vec<W: NetworkWriteable>(
	context_id: u32,
	thing: &W,
	version: ProtocolVersion,
	block_extra: bool,
) -> Result<Vec<u8>, Error> {
	let mut vec = vec![];
	serialize_network(&mut vec, version, context_id, thing, block_extra)?;
	Ok(vec)
}

/// Binary reader for a particular network protocol version.
pub struct BinNetworkReader<'a, R: Read> {
	source: &'a mut R,
	version: ProtocolVersion,
	context_id: u32,
	block_extra: bool,
	bytes_read: u64,
}

impl<'a, R: Read> BinNetworkReader<'a, R> {
	/// Read from the source using the supplied protocol version.
	pub fn new(
		source: &'a mut R,
		version: ProtocolVersion,
		context_id: u32,
		block_extra: bool,
	) -> Self {
		Self {
			source,
			version,
			context_id,
			block_extra,
			bytes_read: 0,
		}
	}

	fn expect_end(&mut self) -> Result<(), Error> {
		let mut buf = [0u8; 1];
		loop {
			match self.source.read(&mut buf) {
				Ok(0) => return Ok(()),
				Ok(_) => {
					return Err(Error::CorruptedData(
						"Trailing bytes after serialized object".to_string(),
					));
				}
				Err(ref err) if err.kind() == io::ErrorKind::Interrupted => continue,
				Err(err) => return Err(map_io_err(err)),
			}
		}
	}
}

fn map_io_err(err: io::Error) -> Error {
	Error::IOErr(err)
}

fn add_bytes_read(bytes_read: &mut u64, read: usize) -> Result<(), Error> {
	*bytes_read = bytes_read
		.checked_add(read as u64)
		.ok_or_else(|| Error::DataOverflow("bytes read counter overflow".to_string()))?;
	Ok(())
}

fn read_exact_counted<R: Read + ?Sized>(
	source: &mut R,
	buf: &mut [u8],
	bytes_read: &mut u64,
) -> Result<(), Error> {
	let mut read = 0;
	while read < buf.len() {
		match source.read(&mut buf[read..]) {
			Ok(0) => return Err(io::Error::from(io::ErrorKind::UnexpectedEof).into()),
			Ok(n) => {
				add_bytes_read(bytes_read, n)?;
				read += n;
			}
			Err(ref err) if err.kind() == io::ErrorKind::Interrupted => {}
			Err(err) => return Err(map_io_err(err)),
		}
	}
	Ok(())
}

fn check_len(len: u64) -> Result<usize, Error> {
	if len > READ_CHUNK_LIMIT as u64 {
		return Err(Error::TooLargeReadErr(format!(
			"Try to read {} bytes, limit is 100K",
			len
		)));
	}
	if len > usize::MAX as u64 {
		return Err(Error::DataOverflow(format!(
			"Length prefix {} exceeds usize::MAX",
			len
		)));
	}
	Ok(len as usize)
}

impl<R: Read> NetworkReader for BinNetworkReader<'_, R> {
	fn protocol_version(&self) -> ProtocolVersion {
		self.version
	}

	fn block_extra(&self) -> bool {
		self.block_extra
	}
}

impl<R: Read> Reader for BinNetworkReader<'_, R> {
	fn bytes_read(&self) -> u64 {
		self.bytes_read
	}

	fn read_into(&mut self, destination: &mut [u8]) -> Result<(), Error> {
		read_exact_counted(self.source, destination, &mut self.bytes_read)
	}

	fn get_context_id(&self) -> u32 {
		self.context_id
	}
}

struct BinDBReader<'a> {
	source: &'a [u8],
	context_id: u32,
	bytes_read: u64,
	security: bool,
}

impl DBReader for BinDBReader<'_> {
	fn security(&self) -> bool {
		self.security
	}
}

impl Reader for BinDBReader<'_> {
	fn bytes_read(&self) -> u64 {
		self.bytes_read
	}

	fn read_into(&mut self, destination: &mut [u8]) -> Result<(), Error> {
		read_exact_counted(&mut self.source, destination, &mut self.bytes_read)
	}

	fn get_context_id(&self) -> u32 {
		self.context_id
	}
}

/// Decode network values directly from a stream and track the number of bytes consumed.
pub struct StreamingNetworkReader<'a> {
	total_bytes_read: u64,
	version: ProtocolVersion,
	context_id: u32,
	block_extra: bool,
	stream: &'a mut dyn Read,
}

impl<'a> StreamingNetworkReader<'a> {
	/// Create a new streaming reader with the provided underlying stream.
	/// The caller specifies whether block extra data is present.
	pub fn new(
		stream: &'a mut dyn Read,
		version: ProtocolVersion,
		context_id: u32,
		block_extra: bool,
	) -> StreamingNetworkReader<'a> {
		StreamingNetworkReader {
			total_bytes_read: 0,
			version,
			context_id,
			block_extra,
			stream,
		}
	}

	/// Returns the total bytes read via this streaming reader.
	pub fn total_bytes_read(&self) -> u64 {
		self.total_bytes_read
	}
}

impl NetworkReader for StreamingNetworkReader<'_> {
	fn protocol_version(&self) -> ProtocolVersion {
		self.version
	}

	fn block_extra(&self) -> bool {
		self.block_extra
	}
}

impl Reader for StreamingNetworkReader<'_> {
	fn bytes_read(&self) -> u64 {
		self.total_bytes_read
	}

	fn read_into(&mut self, destination: &mut [u8]) -> Result<(), Error> {
		read_exact_counted(self.stream, destination, &mut self.total_bytes_read)
	}

	fn get_context_id(&self) -> u32 {
		self.context_id
	}
}

/// Decode network messages from a buffer.
pub struct BufferedNetworkReader<'a, B: Buf> {
	inner: &'a mut B,
	version: ProtocolVersion,
	context_id: u32,
	bytes_read: u64,
	block_extra: bool,
}

impl<'a, B: Buf> BufferedNetworkReader<'a, B> {
	/// Construct a new BufferedNetworkReader
	pub fn new(
		buf: &'a mut B,
		version: ProtocolVersion,
		context_id: u32,
		block_extra: bool,
	) -> Self {
		Self {
			inner: buf,
			version,
			context_id,
			bytes_read: 0,
			block_extra,
		}
	}

	/// Check whether the buffer has enough bytes remaining to perform a read
	fn has_remaining(&mut self, len: usize) -> Result<(), Error> {
		if self.inner.remaining() >= len {
			// Safe: bytes_read tracks bytes consumed from this buffer, and the
			// remaining-byte check guarantees this read stays within the buffer's
			// original usize-sized length.
			add_bytes_read(&mut self.bytes_read, len)?;
			Ok(())
		} else {
			Err(io::Error::from(io::ErrorKind::UnexpectedEof).into())
		}
	}

	/// The total bytes read
	pub fn bytes_read(&self) -> u64 {
		self.bytes_read
	}

	/// Decode one network value, leaving any remaining bytes in the buffer.
	pub fn read_network_body<T: NetworkReadable>(&mut self) -> Result<T, Error> {
		T::read_network(self)
	}

	/// Deserialize a complete body, rejecting bytes left in the buffer.
	pub fn read_network_body_strict<T: NetworkReadable>(&mut self) -> Result<T, Error> {
		let body = T::read_network(self)?;
		if self.inner.has_remaining() {
			return Err(Error::CorruptedData(format!(
				"Trailing bytes after serialized body: {} bytes",
				self.inner.remaining()
			)));
		}
		Ok(body)
	}
}

impl<B: Buf> NetworkReader for BufferedNetworkReader<'_, B> {
	fn protocol_version(&self) -> ProtocolVersion {
		self.version
	}

	fn block_extra(&self) -> bool {
		self.block_extra
	}
}

impl<'a, B: Buf> Reader for BufferedNetworkReader<'a, B> {
	fn bytes_read(&self) -> u64 {
		self.bytes_read
	}

	fn has_pending_data(&self) -> bool {
		self.inner.has_remaining()
	}

	fn read_into(&mut self, destination: &mut [u8]) -> Result<(), Error> {
		self.has_remaining(destination.len())?;
		self.inner.copy_to_slice(destination);
		Ok(())
	}

	// Check the remaining buffered data before allocating the result.
	fn read_fixed_bytes(&mut self, len: usize) -> Result<Vec<u8>, Error> {
		if len > READ_CHUNK_LIMIT {
			return Err(Error::TooLargeReadErr(format!(
				"read unexpected large chunk of {} bytes",
				len
			)));
		}
		self.has_remaining(len)?;
		let mut buf = vec![0; len];
		self.inner.copy_to_slice(&mut buf);
		Ok(buf)
	}

	fn get_context_id(&self) -> u32 {
		self.context_id
	}
}

fn read_commitment<R: Reader>(reader: &mut R) -> Result<Commitment, Error> {
	let a = reader.read_fixed_bytes(PEDERSEN_COMMITMENT_SIZE)?;
	let mut c = [0; PEDERSEN_COMMITMENT_SIZE];
	c[..PEDERSEN_COMMITMENT_SIZE].clone_from_slice(&a[..PEDERSEN_COMMITMENT_SIZE]);
	let commit = Commitment(c);
	secp_static::with_commit(Error::from, |secp| {
		secp.validate_commitment(&commit)
			.map_err(|e| Error::CorruptedData(format!("Unable to read Pedersen commitment, {}", e)))
	})?;
	Ok(commit)
}

impl NetworkReadable for Commitment {
	fn read_network<R: NetworkReader>(reader: &mut R) -> Result<Commitment, Error> {
		read_commitment(reader)
	}
}

impl DBReadable for Commitment {
	fn read_db<R: DBReader>(reader: &mut R) -> Result<Commitment, Error> {
		read_commitment(reader)
	}
}

impl NetworkWriteable for Commitment {
	fn write_network<W: NetworkWriter>(&self, writer: &mut W) -> Result<(), Error> {
		writer.write_fixed_bytes(self)
	}
}

impl DBWriteable for Commitment {
	fn write_db<W: DBWriter>(&self, writer: &mut W) -> Result<(), Error> {
		writer.write_fixed_bytes(self)
	}
}

impl NetworkWriteable for BlindingFactor {
	fn write_network<W: NetworkWriter>(&self, writer: &mut W) -> Result<(), Error> {
		writer.write_fixed_bytes(self)
	}
}

impl DBWriteable for BlindingFactor {
	fn write_db<W: DBWriter>(&self, writer: &mut W) -> Result<(), Error> {
		writer.write_fixed_bytes(self)
	}
}

pub(crate) fn read_blinding_factor<R: Reader>(reader: &mut R) -> Result<BlindingFactor, Error> {
	let bytes = Zeroizing::new(reader.read_fixed_bytes(SECRET_KEY_SIZE)?);
	BlindingFactor::from_slice(&bytes)
		.map_err(|e| Error::CorruptedData(format!("BlindingFactor read error, {}", e)))
}

impl NetworkReadable for BlindingFactor {
	fn read_network<R: NetworkReader>(reader: &mut R) -> Result<BlindingFactor, Error> {
		read_blinding_factor(reader)
	}
}

impl DBReadable for BlindingFactor {
	fn read_db<R: DBReader>(reader: &mut R) -> Result<BlindingFactor, Error> {
		read_blinding_factor(reader)
	}
}

impl NetworkWriteable for Identifier {
	fn write_network<W: NetworkWriter>(&self, writer: &mut W) -> Result<(), Error> {
		writer.write_fixed_bytes(self)
	}
}

impl NetworkReadable for Identifier {
	fn read_network<R: NetworkReader>(reader: &mut R) -> Result<Identifier, Error> {
		let bytes = reader.read_fixed_bytes(IDENTIFIER_SIZE)?;
		Identifier::from_bytes(&bytes)
			.map_err(|e| Error::CorruptedData(format!("corrupted Identifier data, {}", e)))
	}
}

impl NetworkWriteable for RangeProof {
	fn write_network<W: NetworkWriter>(&self, writer: &mut W) -> Result<(), Error> {
		writer.write_bytes(self.bytes()?)
	}
}

impl DBWriteable for RangeProof {
	fn write_db<W: DBWriter>(&self, writer: &mut W) -> Result<(), Error> {
		writer.write_bytes(self.bytes()?)
	}
}

fn read_range_proof<R: Reader>(reader: &mut R) -> Result<RangeProof, Error> {
	let len = reader.read_u64()?;
	if len > MAX_PROOF_SIZE as u64 {
		return Err(Error::TooLargeReadErr(format!(
			"RangeProof length {}, but max is {}",
			len, MAX_PROOF_SIZE
		)));
	}
	let max_len = cmp::min(len as usize, MAX_PROOF_SIZE);
	let p = reader.read_fixed_bytes(max_len)?;
	Ok(RangeProof::from_bytes(&p)?)
}

impl NetworkReadable for RangeProof {
	fn read_network<R: NetworkReader>(reader: &mut R) -> Result<RangeProof, Error> {
		read_range_proof(reader)
	}
}

impl DBReadable for RangeProof {
	fn read_db<R: DBReader>(reader: &mut R) -> Result<RangeProof, Error> {
		read_range_proof(reader)
	}
}

/// Fixed-size on-disk PMMR representation for range proofs.
///
/// Ordinary RangeProof serialization writes only `plen` bytes. The rangeproof
/// PMMR uses fixed-size storage, so its element format stores the logical
/// length followed by a zero-padded proof buffer.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct RangeProofPmmr {
	proof: RangeProof,
}

impl RangeProofPmmr {
	const DB_VERSION: u8 = 1;

	/// Return the logical range proof without PMMR padding.
	pub fn into_inner(self) -> RangeProof {
		self.proof
	}
}

impl From<RangeProof> for RangeProofPmmr {
	fn from(proof: RangeProof) -> Self {
		RangeProofPmmr { proof }
	}
}

impl From<RangeProofPmmr> for RangeProof {
	fn from(proof: RangeProofPmmr) -> Self {
		proof.into_inner()
	}
}

impl PMMRIndexHashable for RangeProofPmmr {
	fn hash_with_index(&self, context_id: u32, index: u64) -> Result<Hash, std::io::Error> {
		self.proof.hash_with_index(context_id, index)
	}
}

impl DBWriteable for RangeProofPmmr {
	fn write_db<W: DBWriter>(&self, writer: &mut W) -> Result<(), Error> {
		writer.write_u8(Self::DB_VERSION)?;
		let bytes = self.proof.bytes()?;
		writer.write_u64(bytes.len() as u64)?;
		let mut proof = [0; MAX_PROOF_SIZE];
		proof[..bytes.len()].copy_from_slice(bytes);
		writer.write_fixed_bytes(&proof)
	}
}

impl DBReadable for RangeProofPmmr {
	fn read_db<R: DBReader>(reader: &mut R) -> Result<RangeProofPmmr, Error> {
		reader.expect_u8(Self::DB_VERSION)?;
		let len = reader.read_u64()?;
		if len > MAX_PROOF_SIZE as u64 {
			return Err(Error::TooLargeReadErr(format!(
				"RangeProof PMMR length {}, but max is {}",
				len, MAX_PROOF_SIZE
			)));
		}
		// Conversion is safe becasue len is capped by the small constant MAX_PROOF_SIZE
		let plen = len as usize;
		let p = reader.read_fixed_bytes(MAX_PROOF_SIZE)?;
		if p[plen..].iter().any(|&b| b != 0) {
			return Err(Error::CorruptedData(
				"RangeProof PMMR element contains non-zero padding".to_string(),
			));
		}
		Ok(RangeProofPmmr {
			proof: RangeProof::from_bytes(&p[..plen])?,
		})
	}
}

impl PMMRable for RangeProof {
	type E = RangeProofPmmr;

	fn as_elmt(&self) -> Result<RangeProofPmmr, Error> {
		self.bytes()?;
		Ok(RangeProofPmmr::from(*self))
	}
}

// This compact-codec bridge preserves the legacy aggregate-signature format
// used by mwc-wallet. It is retained for backward compatibility with existing
// wallet data; changing it requires an explicitly versioned wallet migration.
//
// The legacy ECDSA compact codec reverses the byte order of each 32-byte
// aggregate-signature component. Binary consensus encoding uses canonical
// `(R.x || s)` bytes, so convert at the compact API boundary. The operation is
// symmetric and is used for both serialization and deserialization.
fn reverse_aggsig_component_byte_order(bytes: &mut [u8; AGG_SIGNATURE_SIZE]) {
	let (rx, s) = bytes.split_at_mut(AGG_SIGNATURE_SIZE / 2);
	rx.reverse();
	s.reverse();
}

pub(crate) fn read_aggsig_signature<R: Reader>(reader: &mut R) -> Result<AggSigSignature, Error> {
	let a = reader.read_fixed_bytes(AGG_SIGNATURE_SIZE)?;
	// An all-zero aggregate signature means "not signed yet". Wallets need
	// this sentinel to deserialize stored partial transactions while their
	// slates are still being negotiated. It remains invalid for transaction
	// validation and must never be accepted as a completed kernel signature.
	if a.iter().all(|byte| *byte == 0) {
		return Ok(AggSigSignature::blank());
	}
	let mut c = [0; AGG_SIGNATURE_SIZE];
	c[..AGG_SIGNATURE_SIZE].clone_from_slice(&a[..AGG_SIGNATURE_SIZE]);
	reverse_aggsig_component_byte_order(&mut c);
	secp_static::with_none(Error::from, |secp| {
		Ok(AggSigSignature::from_compact(secp, &c)?)
	})
}

impl NetworkReadable for AggSigSignature {
	fn read_network<R: NetworkReader>(reader: &mut R) -> Result<AggSigSignature, Error> {
		read_aggsig_signature(reader)
	}
}

impl DBReadable for AggSigSignature {
	fn read_db<R: DBReader>(reader: &mut R) -> Result<AggSigSignature, Error> {
		read_aggsig_signature(reader)
	}
}

fn write_aggsig_signature<W: Writer>(value: &AggSigSignature, writer: &mut W) -> Result<(), Error> {
	// Treat the all-zero signature as an absent signature so wallets can
	// persist partial transactions (slates) before aggregation is complete.
	// This is only a serialization exception; signature validation still
	// rejects the blank value for finalized transactions and blocks.
	if *value == AggSigSignature::blank() {
		return writer.write_fixed_bytes([0; AGG_SIGNATURE_SIZE]);
	}
	let mut bytes = secp_static::with_none(Error::from, |secp| {
		if !value.is_valid(secp) {
			return Err(Error::CorruptedData(
				"Unable to write AggSigSignature, invalid signature".to_string(),
			));
		}
		value
			.serialize_compact(secp)
			.map_err(|e| Error::CorruptedData(format!("Unable to write AggSigSignature, {}", e)))
	})?;
	reverse_aggsig_component_byte_order(&mut bytes);
	writer.write_fixed_bytes(bytes)
}

impl NetworkWriteable for AggSigSignature {
	fn write_network<W: NetworkWriter>(&self, writer: &mut W) -> Result<(), Error> {
		write_aggsig_signature(self, writer)
	}
}

impl DBWriteable for AggSigSignature {
	fn write_db<W: DBWriter>(&self, writer: &mut W) -> Result<(), Error> {
		write_aggsig_signature(self, writer)
	}
}

// S2C openings use exactly 33 compressed SEC1 bytes, without a length prefix.
pub(crate) fn write_opening<W: Writer>(opening: &Opening, writer: &mut W) -> Result<(), Error> {
	writer.write_fixed_bytes(opening.serialize())
}

pub(crate) fn read_opening<R: Reader>(reader: &mut R) -> Result<Opening, Error> {
	let bytes = reader.read_fixed_bytes(COMPRESSED_PUBLIC_KEY_SIZE)?;
	secp_static::with_commit(Error::from, |secp| {
		Opening::from_slice(secp, &bytes)
			.map_err(|e| Error::CorruptedData(format!("Invalid S2C opening: {}", e)))
	})
}

impl NetworkWriteable for Opening {
	fn write_network<W: NetworkWriter>(&self, writer: &mut W) -> Result<(), Error> {
		write_opening(self, writer)
	}
}

impl NetworkReadable for Opening {
	fn read_network<R: NetworkReader>(reader: &mut R) -> Result<Self, Error> {
		read_opening(reader)
	}
}

impl NetworkWriteable for PublicKey {
	// Write the public key in compressed form
	fn write_network<W: NetworkWriter>(&self, writer: &mut W) -> Result<(), Error> {
		let bytes =
			secp_static::with_none(Error::from, |secp| Ok(self.serialize_vec(secp, true)?))?;
		writer.write_fixed_bytes(bytes)?;
		Ok(())
	}
}

impl NetworkReadable for PublicKey {
	// Read the public key in compressed form
	fn read_network<R: NetworkReader>(reader: &mut R) -> Result<Self, Error> {
		let buf = reader.read_fixed_bytes(COMPRESSED_PUBLIC_KEY_SIZE)?;
		let pk = secp_static::with_none(Error::from, |secp| {
			PublicKey::from_slice(secp, &buf)
				.map_err(|e| Error::CorruptedData(format!("Unable to read public key, {}", e)))
		})?;
		Ok(pk)
	}
}

/// Collections of items must be sorted lexicographically and all unique.
pub trait VerifySortedAndUnique<T> {
	/// Verify a collection of items is sorted and all unique.
	fn verify_sorted_and_unique(&self) -> Result<(), Error>;
}

impl<T: Ord> VerifySortedAndUnique<T> for Vec<T> {
	fn verify_sorted_and_unique(&self) -> Result<(), Error> {
		for pair in self.windows(2) {
			if pair[0] > pair[1] {
				return Err(Error::SortError);
			} else if pair[0] == pair[1] {
				return Err(Error::DuplicateError);
			}
		}
		Ok(())
	}
}

/// Sort hashable values by their consensus hash.
pub fn sort_by_hash<T: Hashed>(context_id: u32, items: &mut Vec<T>) -> Result<(), Error> {
	sort_slice_by_hash(context_id, items.as_mut_slice())
}

/// Sort values by the consensus hash of a projected key.
pub fn sort_by_hash_key<T, K, F>(
	context_id: u32,
	items: &mut Vec<T>,
	key_fn: F,
) -> Result<(), Error>
where
	K: Hashed,
	F: Fn(&T) -> &K,
{
	sort_slice_by_hash_key(context_id, items.as_mut_slice(), key_fn)
}

/// Sort hashable values by their consensus hash.
pub fn sort_slice_by_hash<T: Hashed>(context_id: u32, items: &mut [T]) -> Result<(), Error> {
	sort_slice_by_hash_key(context_id, items, |item| item)
}

/// Sort values by the consensus hash of a projected key.
pub fn sort_slice_by_hash_key<T, K, F>(
	context_id: u32,
	items: &mut [T],
	key_fn: F,
) -> Result<(), Error>
where
	K: Hashed,
	F: Fn(&T) -> &K,
{
	let mut keys = Vec::with_capacity(items.len());
	for (index, item) in items.iter().enumerate() {
		keys.push((key_fn(item).hash(context_id)?, index));
	}
	keys.sort_unstable_by(|lhs, rhs| lhs.0.cmp(&rhs.0));

	let mut old_at_pos = (0..items.len()).collect::<Vec<_>>();
	let mut pos_of_old = old_at_pos.clone();
	for (new_pos, (_, old_needed)) in keys.into_iter().enumerate() {
		let current_pos = pos_of_old[old_needed];
		if current_pos == new_pos {
			continue;
		}

		items.swap(new_pos, current_pos);

		let old_at_new_pos = old_at_pos[new_pos];
		let old_at_current_pos = old_at_pos[current_pos];
		old_at_pos.swap(new_pos, current_pos);
		pos_of_old[old_at_new_pos] = current_pos;
		pos_of_old[old_at_current_pos] = new_pos;
	}
	Ok(())
}

/// Insert a hashable value into an already hash-sorted vec, skipping duplicates.
pub fn insert_unique_by_hash<T: Hashed>(
	context_id: u32,
	items: &mut Vec<T>,
	item: T,
) -> Result<bool, Error> {
	insert_unique_by_hash_key(context_id, items, item, |item| item)
}

/// Insert a value into an already hash-sorted vec by projected hash key, skipping duplicates.
pub fn insert_unique_by_hash_key<T, K, F>(
	context_id: u32,
	items: &mut Vec<T>,
	item: T,
	key_fn: F,
) -> Result<bool, Error>
where
	K: Hashed,
	F: Fn(&T) -> &K,
{
	let item_hash = key_fn(&item).hash(context_id)?;
	let mut left = 0;
	let mut right = items.len();
	while left < right {
		let mid = left + (right - left) / 2;
		match key_fn(&items[mid]).hash(context_id)?.cmp(&item_hash) {
			cmp::Ordering::Less => left = mid + 1,
			cmp::Ordering::Greater => right = mid,
			cmp::Ordering::Equal => return Ok(false),
		}
	}
	items.insert(left, item);
	Ok(true)
}

/// Verify a hashable collection is sorted by consensus hash and contains no duplicates.
pub fn verify_sorted_and_unique_by_hash<T: Hashed>(
	context_id: u32,
	items: &[T],
) -> Result<(), Error> {
	verify_sorted_and_unique_by_hash_key(context_id, items, |item| item)
}

/// Verify a collection is sorted by projected consensus hash and contains no duplicates.
pub fn verify_sorted_and_unique_by_hash_key<T, K, F>(
	context_id: u32,
	items: &[T],
	key_fn: F,
) -> Result<(), Error>
where
	K: Hashed,
	F: Fn(&T) -> &K,
{
	let mut prev_hash: Option<Hash> = None;
	for item in items {
		let hash = key_fn(item).hash(context_id)?;
		if let Some(prev_hash) = prev_hash {
			if prev_hash > hash {
				return Err(Error::SortError);
			} else if prev_hash == hash {
				return Err(Error::DuplicateError);
			}
		}
		prev_hash = Some(hash);
	}
	Ok(())
}

/// Compare two hashable values for equality by consensus hash.
pub fn hashes_equal<T: Hashed>(context_id: u32, lhs: &T, rhs: &T) -> Result<bool, Error> {
	Ok(lhs.hash(context_id)? == rhs.hash(context_id)?)
}

/// Compare two slices for equality by pairwise consensus hashes.
pub fn slices_equal_by_hash<T: Hashed>(
	context_id: u32,
	lhs: &[T],
	rhs: &[T],
) -> Result<bool, Error> {
	if lhs.len() != rhs.len() {
		return Ok(false);
	}
	for (lhs, rhs) in lhs.iter().zip(rhs) {
		if !hashes_equal(context_id, lhs, rhs)? {
			return Ok(false);
		}
	}
	Ok(true)
}

/// Compare two slices for equality by pairwise projected consensus hashes.
pub fn slices_equal_by_hash_key<T, K, F>(
	context_id: u32,
	lhs: &[T],
	rhs: &[T],
	key_fn: F,
) -> Result<bool, Error>
where
	K: Hashed,
	F: Fn(&T) -> &K,
{
	if lhs.len() != rhs.len() {
		return Ok(false);
	}
	for (lhs, rhs) in lhs.iter().zip(rhs) {
		if !hashes_equal(context_id, key_fn(lhs), key_fn(rhs))? {
			return Ok(false);
		}
	}
	Ok(true)
}

/// Check for a hashable value in a slice by consensus hash.
pub fn contains_by_hash<T: Hashed>(
	context_id: u32,
	items: &[T],
	needle: &T,
) -> Result<bool, Error> {
	contains_by_hash_key(context_id, items, needle, |item| item)
}

/// Check for a value in a slice by projected consensus hash.
pub fn contains_by_hash_key<T, K, F>(
	context_id: u32,
	items: &[T],
	needle: &T,
	key_fn: F,
) -> Result<bool, Error>
where
	K: Hashed,
	F: Fn(&T) -> &K,
{
	let needle_hash = key_fn(needle).hash(context_id)?;
	for item in items {
		if key_fn(item).hash(context_id)? == needle_hash {
			return Ok(true);
		}
	}
	Ok(false)
}

/// Binary writer for a particular network protocol version.
pub struct BinNetworkWriter<'a> {
	sink: &'a mut dyn Write,
	version: ProtocolVersion,
	context_id: u32,
	block_extra: bool,
}

impl<'a> BinNetworkWriter<'a> {
	/// Write to the sink using the supplied protocol version.
	pub fn new(
		sink: &'a mut dyn Write,
		version: ProtocolVersion,
		context_id: u32,
		block_extra: bool,
	) -> Self {
		Self {
			sink,
			version,
			context_id,
			block_extra,
		}
	}

	/// Write using the local protocol version.
	pub fn default(context_id: u32, sink: &'a mut dyn Write, block_extra: bool) -> Self {
		BinNetworkWriter::new(sink, ProtocolVersion::local(), context_id, block_extra)
	}
}

impl NetworkWriter for BinNetworkWriter<'_> {
	fn protocol_version(&self) -> ProtocolVersion {
		self.version
	}

	fn block_extra(&self) -> bool {
		self.block_extra
	}
}

impl Writer for BinNetworkWriter<'_> {
	fn serialization_mode(&self) -> SerializationMode {
		SerializationMode::Full
	}

	fn write_fixed_bytes<T: AsRef<[u8]>>(&mut self, bytes: T) -> Result<(), Error> {
		self.sink.write_all(bytes.as_ref())?;
		Ok(())
	}

	fn get_context_id(&self) -> u32 {
		self.context_id
	}
}

struct BinDBWriter<'a> {
	sink: &'a mut Vec<u8>,
	context_id: u32,
}

impl DBWriter for BinDBWriter<'_> {}

impl Writer for BinDBWriter<'_> {
	fn serialization_mode(&self) -> SerializationMode {
		SerializationMode::Full
	}

	fn write_fixed_bytes<T: AsRef<[u8]>>(&mut self, bytes: T) -> Result<(), Error> {
		self.sink.extend_from_slice(bytes.as_ref());
		Ok(())
	}

	fn get_context_id(&self) -> u32 {
		self.context_id
	}
}

macro_rules! impl_int {
	($int:ty, $w_fn:ident, $r_fn:ident) => {
		impl NetworkWriteable for $int {
			fn write_network<W: NetworkWriter>(&self, writer: &mut W) -> Result<(), Error> {
				writer.$w_fn(*self)
			}
		}

		impl NetworkReadable for $int {
			fn read_network<R: NetworkReader>(reader: &mut R) -> Result<$int, Error> {
				reader.$r_fn()
			}
		}

		impl DBWriteable for $int {
			fn write_db<W: DBWriter>(&self, writer: &mut W) -> Result<(), Error> {
				writer.$w_fn(*self)
			}
		}

		impl DBReadable for $int {
			fn read_db<R: DBReader>(reader: &mut R) -> Result<$int, Error> {
				reader.$r_fn()
			}
		}
	};
}

impl_int!(u8, write_u8, read_u8);
impl_int!(u16, write_u16, read_u16);
impl_int!(u32, write_u32, read_u32);
impl_int!(i32, write_i32, read_i32);
impl_int!(u64, write_u64, read_u64);
impl_int!(i64, write_i64, read_i64);

impl<T: NetworkReadable> NetworkReadable for Vec<T> {
	fn read_network<R: NetworkReader>(reader: &mut R) -> Result<Self, Error> {
		read_network_vec(reader)
	}
}

impl<T: DBReadable> DBReadable for Vec<T> {
	fn read_db<R: DBReader>(reader: &mut R) -> Result<Self, Error> {
		let count = reader.read_u64()?;
		read_multi_db(reader, count)
	}
}

// The containing value provides the end of an uncounted vector. EOF is
// valid only between complete elements, including before the first one.
fn read_network_vec<T: NetworkReadable, R: NetworkReader>(reader: &mut R) -> Result<Vec<T>, Error> {
	let mut buf = Vec::new();
	loop {
		let bytes_before = reader.bytes_read();
		let elem = T::read_network(reader);
		match elem {
			Ok(e) => {
				if reader.bytes_read() == bytes_before {
					return Err(Error::CorruptedData(
						"Vector element read consumed no bytes".to_string(),
					));
				}
				if buf.len() as u64 >= READ_VEC_SIZE_LIMIT {
					return Err(Error::TooLargeReadErr(format!(
						"Try to read more than {} items, limit is 100K",
						READ_VEC_SIZE_LIMIT
					)));
				}
				buf.push(e);
			}
			Err(Error::IOErr(ref err)) if err.kind() == io::ErrorKind::UnexpectedEof => {
				if reader.bytes_read() == bytes_before {
					if reader.has_pending_data() {
						return Err(io::Error::new(
							io::ErrorKind::UnexpectedEof,
							"Unexpected EOF while reading vector element",
						)
						.into());
					}
					break;
				}
				return Err(io::Error::new(
					io::ErrorKind::UnexpectedEof,
					"Unexpected EOF while reading vector element",
				)
				.into());
			}
			Err(e) => return Err(e),
		}
	}
	Ok(buf)
}

impl<T> NetworkWriteable for Vec<T>
where
	T: NetworkWriteable,
{
	fn write_network<W: NetworkWriter>(&self, writer: &mut W) -> Result<(), Error> {
		for elmt in self {
			elmt.write_network(writer)?;
		}
		Ok(())
	}
}

impl<T> DBWriteable for Vec<T>
where
	T: DBWriteable,
{
	fn write_db<W: DBWriter>(&self, writer: &mut W) -> Result<(), Error> {
		let count = self.len() as u64;
		if count > READ_VEC_SIZE_LIMIT {
			return Err(Error::TooLargeWriteErr(format!(
				"Database vector length {count} exceeds limit {READ_VEC_SIZE_LIMIT}"
			)));
		}
		writer.write_u64(count)?;
		write_multi_db(writer, self)
	}
}

impl<'a, A: NetworkWriteable> NetworkWriteable for &'a A {
	fn write_network<W: NetworkWriter>(&self, writer: &mut W) -> Result<(), Error> {
		NetworkWriteable::write_network(*self, writer)
	}
}

impl<'a, A: DBWriteable> DBWriteable for &'a A {
	fn write_db<W: DBWriter>(&self, writer: &mut W) -> Result<(), Error> {
		DBWriteable::write_db(*self, writer)
	}
}

impl<A: NetworkWriteable, B: NetworkWriteable> NetworkWriteable for (A, B) {
	fn write_network<W: NetworkWriter>(&self, writer: &mut W) -> Result<(), Error> {
		NetworkWriteable::write_network(&self.0, writer)?;
		NetworkWriteable::write_network(&self.1, writer)
	}
}

impl<A: DBWriteable, B: DBWriteable> DBWriteable for (A, B) {
	fn write_db<W: DBWriter>(&self, writer: &mut W) -> Result<(), Error> {
		DBWriteable::write_db(&self.0, writer)?;
		DBWriteable::write_db(&self.1, writer)
	}
}

impl<A: NetworkReadable, B: NetworkReadable> NetworkReadable for (A, B) {
	fn read_network<R: NetworkReader>(reader: &mut R) -> Result<(A, B), Error> {
		Ok((
			NetworkReadable::read_network(reader)?,
			NetworkReadable::read_network(reader)?,
		))
	}
}

impl<A: DBReadable, B: DBReadable> DBReadable for (A, B) {
	fn read_db<R: DBReader>(reader: &mut R) -> Result<(A, B), Error> {
		Ok((DBReadable::read_db(reader)?, DBReadable::read_db(reader)?))
	}
}

impl<A: NetworkWriteable, B: NetworkWriteable, C: NetworkWriteable> NetworkWriteable for (A, B, C) {
	fn write_network<W: NetworkWriter>(&self, writer: &mut W) -> Result<(), Error> {
		NetworkWriteable::write_network(&self.0, writer)?;
		NetworkWriteable::write_network(&self.1, writer)?;
		NetworkWriteable::write_network(&self.2, writer)
	}
}

impl<A: DBWriteable, B: DBWriteable, C: DBWriteable> DBWriteable for (A, B, C) {
	fn write_db<W: DBWriter>(&self, writer: &mut W) -> Result<(), Error> {
		DBWriteable::write_db(&self.0, writer)?;
		DBWriteable::write_db(&self.1, writer)?;
		DBWriteable::write_db(&self.2, writer)
	}
}

impl<A: NetworkWriteable, B: NetworkWriteable, C: NetworkWriteable, D: NetworkWriteable>
	NetworkWriteable for (A, B, C, D)
{
	fn write_network<W: NetworkWriter>(&self, writer: &mut W) -> Result<(), Error> {
		NetworkWriteable::write_network(&self.0, writer)?;
		NetworkWriteable::write_network(&self.1, writer)?;
		NetworkWriteable::write_network(&self.2, writer)?;
		NetworkWriteable::write_network(&self.3, writer)
	}
}

impl<A: DBWriteable, B: DBWriteable, C: DBWriteable, D: DBWriteable> DBWriteable for (A, B, C, D) {
	fn write_db<W: DBWriter>(&self, writer: &mut W) -> Result<(), Error> {
		DBWriteable::write_db(&self.0, writer)?;
		DBWriteable::write_db(&self.1, writer)?;
		DBWriteable::write_db(&self.2, writer)?;
		DBWriteable::write_db(&self.3, writer)
	}
}

impl<A: NetworkReadable, B: NetworkReadable, C: NetworkReadable> NetworkReadable for (A, B, C) {
	fn read_network<R: NetworkReader>(reader: &mut R) -> Result<(A, B, C), Error> {
		Ok((
			NetworkReadable::read_network(reader)?,
			NetworkReadable::read_network(reader)?,
			NetworkReadable::read_network(reader)?,
		))
	}
}

impl<A: DBReadable, B: DBReadable, C: DBReadable> DBReadable for (A, B, C) {
	fn read_db<R: DBReader>(reader: &mut R) -> Result<(A, B, C), Error> {
		Ok((
			DBReadable::read_db(reader)?,
			DBReadable::read_db(reader)?,
			DBReadable::read_db(reader)?,
		))
	}
}

impl<A: NetworkReadable, B: NetworkReadable, C: NetworkReadable, D: NetworkReadable> NetworkReadable
	for (A, B, C, D)
{
	fn read_network<R: NetworkReader>(reader: &mut R) -> Result<(A, B, C, D), Error> {
		Ok((
			NetworkReadable::read_network(reader)?,
			NetworkReadable::read_network(reader)?,
			NetworkReadable::read_network(reader)?,
			NetworkReadable::read_network(reader)?,
		))
	}
}

impl<A: DBReadable, B: DBReadable, C: DBReadable, D: DBReadable> DBReadable for (A, B, C, D) {
	fn read_db<R: DBReader>(reader: &mut R) -> Result<(A, B, C, D), Error> {
		Ok((
			DBReadable::read_db(reader)?,
			DBReadable::read_db(reader)?,
			DBReadable::read_db(reader)?,
			DBReadable::read_db(reader)?,
		))
	}
}

/// Trait for types that can be added to a PMMR.
pub trait PMMRable: Clone + Debug + DefaultHashable {
	/// The stored leaf type. For example, the header PMMR stores a HeaderEntry.
	type E: Debug;

	/// Convert the value into its stored leaf representation.
	fn as_elmt(&self) -> Result<Self::E, Error>;
}

/// Generic trait to ensure PMMR elements can be hashed with an index
pub trait PMMRIndexHashable {
	/// Hash with a given index
	fn hash_with_index(&self, context_id: u32, index: u64) -> Result<Hash, std::io::Error>;
}

impl<T: DefaultHashable> PMMRIndexHashable for T {
	fn hash_with_index(&self, context_id: u32, index: u64) -> Result<Hash, std::io::Error> {
		(index, self).hash(context_id)
	}
}

#[cfg(test)]
mod tests {
	use super::*;
	use mwc_crates::secp::{ContextFlag, Secp256k1};

	#[derive(Debug)]
	struct EmptyNetworkReadable;

	impl NetworkReadable for EmptyNetworkReadable {
		fn read_network<R: NetworkReader>(_reader: &mut R) -> Result<Self, Error> {
			Ok(EmptyNetworkReadable)
		}
	}

	#[test]
	fn commitment_read_rejects_invalid_pedersen_commitment() {
		let bytes = [1u8; PEDERSEN_COMMITMENT_SIZE];

		assert!(matches!(
			deserialize_db::<Commitment>(0, &bytes),
			Err(Error::CorruptedData(msg)) if msg.contains("Pedersen commitment")
		));
		match deserialize_network_default::<Commitment, _>(0, &mut &bytes[..], true) {
			Err(Error::CorruptedData(msg)) => {
				assert!(msg.contains("Pedersen commitment"), "{}", msg);
			}
			other => panic!("expected invalid commitment rejection, got {:?}", other),
		}
	}

	#[test]
	fn commitment_read_accepts_valid_pedersen_commitment() {
		let secp = Secp256k1::with_caps(ContextFlag::Commit).unwrap();
		let commit = secp.commit_value(1).unwrap();
		let stored = serialize_db(0, &commit).unwrap();
		assert_eq!(deserialize_db::<Commitment>(0, &stored).unwrap(), commit);
		let mut bytes = vec![];

		serialize_network_default(0, &mut bytes, &commit, true).unwrap();
		let decoded: Commitment = deserialize_network_default(0, &mut &bytes[..], true).unwrap();

		assert_eq!(decoded, commit);
	}

	#[test]
	fn aggsig_blank_signature_roundtrips_for_partial_transactions() {
		let sig = AggSigSignature::blank();
		let mut bytes = vec![];

		serialize_network_default(0, &mut bytes, &sig, true).unwrap();
		assert_eq!(bytes, [0; AGG_SIGNATURE_SIZE]);

		let decoded: AggSigSignature =
			deserialize_network_default(0, &mut &bytes[..], true).unwrap();
		assert_eq!(decoded, sig);
		assert!(!decoded.is_valid(&Secp256k1::without_caps().unwrap()));
	}

	#[test]
	fn aggsig_signature_read_rejects_nonzero_invalid_signature() {
		let mut bytes = [0; AGG_SIGNATURE_SIZE];
		bytes[AGG_SIGNATURE_SIZE - 1] = 1;

		assert!(
			deserialize_network_default::<AggSigSignature, _>(0, &mut &bytes[..], true).is_err()
		);
	}

	#[test]
	fn aggsig_signature_binary_encoding_is_canonical() {
		let secp = Secp256k1::without_caps().unwrap();
		let compact = [
			155, 161, 81, 120, 148, 131, 93, 161, 94, 90, 149, 232, 60, 234, 164, 237, 129, 149,
			174, 231, 52, 76, 240, 100, 103, 219, 44, 47, 239, 151, 29, 206, 30, 146, 118, 82, 80,
			234, 239, 52, 9, 114, 15, 81, 50, 15, 179, 22, 150, 52, 166, 10, 5, 150, 227, 164, 82,
			44, 25, 66, 64, 250, 177, 170,
		];
		let canonical = [
			206, 29, 151, 239, 47, 44, 219, 103, 100, 240, 76, 52, 231, 174, 149, 129, 237, 164,
			234, 60, 232, 149, 90, 94, 161, 93, 131, 148, 120, 81, 161, 155, 170, 177, 250, 64, 66,
			25, 44, 82, 164, 227, 150, 5, 10, 166, 52, 150, 22, 179, 15, 50, 81, 15, 114, 9, 52,
			239, 234, 80, 82, 118, 146, 30,
		];
		let sig = AggSigSignature::from_compact(&secp, &compact).unwrap();
		let mut bytes = vec![];

		serialize_network_default(0, &mut bytes, &sig, true).unwrap();
		assert_eq!(bytes, canonical);

		let decoded: AggSigSignature =
			deserialize_network_default(0, &mut &bytes[..], true).unwrap();
		assert_eq!(decoded, sig);
	}

	#[test]
	fn deserialize_network_rejects_trailing_bytes() {
		let bytes = [7u8, 8u8];

		match deserialize_network_default::<u8, _>(0, &mut &bytes[..], true) {
			Err(Error::CorruptedData(msg)) => {
				assert!(msg.contains("Trailing bytes"), "{}", msg);
			}
			other => panic!("expected trailing bytes rejection, got {:?}", other),
		}
	}

	#[test]
	fn read_len_prefix_rejects_oversized_u64_before_cast() {
		let bytes = u64::MAX.to_be_bytes();
		let mut source = &bytes[..];
		let mut reader = BinNetworkReader::new(&mut source, ProtocolVersion::local(), 0, true);

		match reader.read_bytes_len_prefix() {
			Err(Error::TooLargeReadErr(_)) => {}
			other => panic!("expected oversized length rejection, got {:?}", other),
		}
	}

	#[test]
	fn streaming_network_reader_rejects_oversized_fixed_read_before_allocation() {
		let mut source = io::empty();
		let mut reader =
			StreamingNetworkReader::new(&mut source, ProtocolVersion::local(), 0, true);

		match reader.read_fixed_bytes(READ_CHUNK_LIMIT + 1) {
			Err(Error::TooLargeReadErr(_)) => {}
			other => panic!("expected oversized fixed read rejection, got {:?}", other),
		}
	}

	#[test]
	fn rangeproof_pmmr_read_rejects_oversized_lengths() {
		let mut bytes = vec![1];
		bytes.extend_from_slice(&((MAX_PROOF_SIZE + 1) as u64).to_be_bytes());
		let err = deserialize_db::<RangeProofPmmr>(0, &bytes).unwrap_err();
		assert!(matches!(err, Error::TooLargeReadErr(_)));
	}

	#[test]
	fn rangeproof_pmmr_element_accepts_variable_size_length() {
		for plen in [0, 3, MAX_PROOF_SIZE] {
			let proof = RangeProof::from_bytes(&[0; MAX_PROOF_SIZE][..plen]).unwrap();

			assert_eq!(proof.as_elmt().unwrap().into_inner(), proof);
		}
	}

	#[test]
	fn rangeproof_pmmr_serialization_pads_to_fixed_size() {
		let mut proof = RangeProof::from_bytes(&[1, 2, 3]).unwrap();
		proof.proof[3..].fill(9);
		let bytes = serialize_db(0, &proof.as_elmt().unwrap()).unwrap();

		assert_eq!(bytes[0], 1);
		let payload = &bytes[1..];
		assert_eq!(payload.len(), 8 + MAX_PROOF_SIZE);
		assert_eq!(&payload[..8], &3u64.to_be_bytes());
		assert_eq!(&payload[8..11], &[1, 2, 3]);
		assert!(payload[11..].iter().all(|&b| b == 0));

		let decoded: RangeProofPmmr = deserialize_db(0, &bytes).unwrap();
		assert_eq!(
			decoded.into_inner(),
			RangeProof::from_bytes(&[1, 2, 3]).unwrap()
		);
	}

	#[test]
	fn rangeproof_pmmr_read_rejects_nonzero_padding() {
		let mut bytes = vec![1];
		bytes.extend_from_slice(&3u64.to_be_bytes());
		bytes.extend_from_slice(&[1, 2, 3]);
		bytes.extend_from_slice(&vec![0; MAX_PROOF_SIZE - 4]);
		bytes.push(1);

		match deserialize_db::<RangeProofPmmr>(0, &bytes) {
			Err(Error::CorruptedData(msg)) => {
				assert!(msg.contains("non-zero padding"), "{}", msg);
			}
			other => panic!("expected non-zero PMMR padding rejection, got {:?}", other),
		}
	}

	#[test]
	fn rangeproof_pmmr_hashes_like_inner_proof() {
		let mut proof = RangeProof::from_bytes(&[1, 2, 3]).unwrap();
		proof.proof[3..].fill(9);
		let elmt = proof.as_elmt().unwrap();

		assert_eq!(
			elmt.hash_with_index(0, 42).unwrap(),
			proof.hash_with_index(0, 42).unwrap()
		);
	}

	#[test]
	fn db_vec_leaves_following_fields_for_their_own_readers() {
		let record = (vec![vec![1u16, 2], vec![], vec![3]], 42u64);
		let bytes = serialize_db(0, &record).unwrap();
		let decoded: (Vec<Vec<u16>>, u64) = deserialize_db(0, &bytes).unwrap();
		assert_eq!(decoded, record);
	}

	#[test]
	fn db_vec_rejects_missing_or_extra_elements() {
		let mut bytes = serialize_db(0, &vec![1u16, 2]).unwrap();
		for missing in 1..=2 {
			assert!(matches!(
				deserialize_db::<Vec<u16>>(0, &bytes[..bytes.len() - missing]),
				Err(Error::IOErr(err)) if err.kind() == io::ErrorKind::UnexpectedEof
			));
		}
		bytes.extend_from_slice(&3u16.to_be_bytes());
		assert!(matches!(
			deserialize_db::<Vec<u16>>(0, &bytes),
			Err(Error::CorruptedData(_))
		));
	}

	#[test]
	fn db_vec_enforces_the_same_count_limit_on_reads_and_writes() {
		let count = READ_VEC_SIZE_LIMIT + 1;
		assert!(matches!(
			deserialize_db::<Vec<u8>>(0, &count.to_be_bytes()),
			Err(Error::TooLargeReadErr(_))
		));
		assert!(matches!(
			serialize_db(0, &vec![0u8; count as usize]),
			Err(Error::TooLargeWriteErr(_))
		));
	}

	#[test]
	fn vec_read_accepts_clean_eof_after_complete_elements() {
		let bytes = [0u8, 1u8, 0u8, 2u8];

		let decoded: Vec<u16> = deserialize_network_default(0, &mut &bytes[..], true).unwrap();

		assert_eq!(decoded, vec![1, 2]);
	}

	#[test]
	fn vec_read_rejects_partial_final_element() {
		let bytes = [0u8];

		match deserialize_network_default::<Vec<u16>, _>(0, &mut &bytes[..], true) {
			Err(Error::IOErr(err)) if err.kind() == io::ErrorKind::UnexpectedEof => {}
			other => panic!(
				"expected truncated vector element rejection, got {:?}",
				other
			),
		}
	}

	#[test]
	fn vec_read_rejects_partial_final_element_with_buffered_network_reader() {
		let bytes = [0u8];
		let mut source = &bytes[..];
		let mut reader = BufferedNetworkReader::new(&mut source, ProtocolVersion::local(), 0, true);

		match Vec::<u16>::read_network(&mut reader) {
			Err(Error::IOErr(err)) if err.kind() == io::ErrorKind::UnexpectedEof => {}
			other => panic!(
				"expected truncated vector element rejection, got {:?}",
				other
			),
		}
	}

	#[test]
	fn vec_read_rejects_zero_byte_elements() {
		let bytes = [1u8];

		match deserialize_network_default::<Vec<EmptyNetworkReadable>, _>(0, &mut &bytes[..], true)
		{
			Err(Error::CorruptedData(msg)) => {
				assert!(msg.contains("consumed no bytes"), "{}", msg);
			}
			other => panic!("expected zero-byte element rejection, got {:?}", other),
		}
	}

	#[test]
	fn vec_read_rejects_too_many_elements() {
		let bytes = vec![0u8; READ_VEC_SIZE_LIMIT as usize + 1];

		match deserialize_network_default::<Vec<u8>, _>(0, &mut &bytes[..], true) {
			Err(Error::TooLargeReadErr(msg)) => {
				assert!(msg.contains("limit is 100K"), "{}", msg);
			}
			other => panic!("expected oversized vector rejection, got {:?}", other),
		}
	}
}
