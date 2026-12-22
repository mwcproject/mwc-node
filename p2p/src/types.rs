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

use mwc_crates::bitflags::bitflags;
use std::convert::{From, TryFrom};
use std::ffi::CString;
use std::fmt;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6, ToSocketAddrs};
use std::path::PathBuf;
use std::str::FromStr;
use std::sync::Arc;

use mwc_crates::chrono::prelude::*;
use mwc_crates::serde::de::{Error as SerdeDeError, SeqAccess, Visitor};
use mwc_crates::serde::{self, Deserialize, Deserializer, Serialize};

use crate::msg::PeerAddrs;
use crate::tor::arti;
use mwc_chain::txhashset::BitmapChunk;
use mwc_chain::txhashset::Segmenter;
use mwc_chain::types::HEADERS_PER_BATCH;
use mwc_chain::SyncStatus;
use mwc_core::core;
use mwc_core::core::hash::Hash;
use mwc_core::core::{OutputIdentifier, Segment, SegmentIdentifier, TxKernel};
use mwc_core::global;
use mwc_core::global::{get_chain_type, ChainTypes};
use mwc_core::pow::Difficulty;
use mwc_core::ser::{
	self, DBReadable, DBReader, DBWriteable, DBWriter, NetworkReadable, NetworkReader,
	NetworkWriteable, NetworkWriter, ProtocolVersion, Reader, Writer,
};
use mwc_core::try_iter_map_vec;
use mwc_crates::enum_primitive::{
	enum_from_primitive, enum_from_primitive_impl, enum_from_primitive_impl_ty,
};
use mwc_crates::parking_lot::RecursiveRwLock;
use mwc_crates::secp;
use mwc_crates::secp::pedersen::RangeProof;
use mwc_crates::secp::Secp256k1;
use mwc_crates::zeroize::Zeroize;

/// Maximum number of block headers a peer should ever send
pub const MAX_BLOCK_HEADERS: u32 = HEADERS_PER_BATCH;

/// Maximum number of block bodies a peer should ever ask for and send
#[allow(dead_code)]
pub const MAX_BLOCK_BODIES: u32 = 16;

/// Maximum number of peer addresses a peer should ever send
pub const MAX_PEER_ADDRS: u32 = 256;

/// Maximum number of block header hashes to send as part of a locator
pub const MAX_LOCATORS: u32 = 20;

/// How long a banned peer should be banned for
pub const BAN_WINDOW: i64 = 10800;

/// The max inbound peer count
pub const PEER_MAX_INBOUND_COUNT: u32 = 128;

/// The max outbound peer count
const PEER_MAX_OUTBOUND_COUNT: u32 = 10;

/// The min preferred outbound peer count
const PEER_MIN_PREFERRED_OUTBOUND_COUNT_MAIN: u32 = 8;
const PEER_MIN_PREFERRED_OUTBOUND_COUNT_FLOO: u32 = 3;

/// The peer listener buffer count. Allows temporarily accepting more connections
/// than allowed by PEER_MAX_INBOUND_COUNT to encourage network bootstrapping.
pub(crate) const PEER_LISTENER_BUFFER_COUNT: u32 = 8;

#[derive(Debug, thiserror::Error)]
pub enum Error {
	#[error("Secp error, {0}")]
	SecpError(secp::Error),
	#[error("p2p Serialization error, {0}")]
	Serialization(#[from] ser::Error),
	#[error("p2p Connection error, {0}")]
	Connection(#[from] io::Error),
	/// Header type does not match the expected message type
	#[error("p2p bad message: {0}")]
	BadMessage(String),
	#[error("p2p bad handshake: {0}")]
	BadHandshake(String),
	#[error("p2p unexpected message {0}")]
	UnexpectedMessage(String),
	#[error("p2p message Length error")]
	MsgLen,
	#[error("p2p banned")]
	Banned,
	#[error("p2p closed connection, {0}")]
	ConnectionClose(String),
	#[error("p2p timeout")]
	Timeout,
	#[error("p2p store error, {0}")]
	Store(#[from] mwc_store::Error),
	#[error("p2p chain error, {0}")]
	Chain(#[from] mwc_chain::Error),
	#[error("peer with self")]
	PeerWithSelf,
	#[error("p2p no dandelion relay")]
	NoDandelionRelay,
	#[error("p2p genesis mismatch: {us} vs peer {peer}")]
	GenesisMismatch { us: Hash, peer: Hash },
	#[error("p2p send error, {0}")]
	Send(String),
	#[error("peer not found")]
	PeerNotFound,
	#[error("peer not banned")]
	PeerNotBanned,
	#[error("peer exception, {0}")]
	PeerException(String),
	#[error("peer thread panicked: {0}")]
	PeerThreadPanic(String),
	#[error("p2p internal error: {0}")]
	Internal(String),
	#[error("ip address requested from Tor")]
	IpAddressRequestFromTor,
	#[error("p2p data overflow error: {0}")]
	DataOverflow(String),
	#[error("configuration error: {0}")]
	ConfigError(String),
	/// Tor Configuration Error
	#[error("Tor Config Error: {0}")]
	TorConfig(String),
	/// Tor Process error
	#[error("Tor Process Error: {0}")]
	TorProcess(String),
	/// Tor is not initialized
	#[error("Tor is not initialized")]
	TorNotInitialized,
	/// Tor is not initialized
	#[error("Tor is restarting")]
	TorRestarting,
	/// Tor Process error
	#[error("Onion Service Error: {0}")]
	TorOnionService(String),
	/// Tor Connect error
	#[error("Tor outbound connection error: {0}")]
	TorConnect(String),
	#[error("process is interrupted by request")]
	Interrupted,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutboundConnectFailure {
	/// The connection failed because of local state or policy, not peer quality.
	Ignore,
	/// The connection reached a peer/network failure that can affect reputation.
	MarkDefunct,
}

impl Error {
	/// Classify an outbound connection failure for peer-store reputation.
	///
	/// This is intentionally conservative. Variants that can represent local
	/// state, local policy, transport availability, store/chain failures, or
	/// ambiguous connection closure are ignored so they do not poison peer
	/// reputation. Only clear protocol-level peer failures mark a peer defunct.
	pub fn outbound_connect_failure(&self) -> OutboundConnectFailure {
		match self {
			Error::BadHandshake(_)
			| Error::BadMessage(_)
			| Error::GenesisMismatch { .. }
			| Error::MsgLen
			| Error::UnexpectedMessage(_) => OutboundConnectFailure::MarkDefunct,
			_ => OutboundConnectFailure::Ignore,
		}
	}
}

#[derive(Debug, thiserror::Error)]
pub enum BroadcastError {
	#[error("p2p broadcast error, {0}")]
	P2p(#[from] Error),
	#[error("transaction error, {0}")]
	Transaction(#[from] core::transaction::Error),
}

impl From<secp::Error> for Error {
	fn from(err: secp::Error) -> Self {
		Error::SecpError(err)
	}
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(crate = "serde")]
pub enum PeerAddr {
	Ip(SocketAddr),
	Onion(String),
}

impl PeerAddr {
	fn write_fields<W: Writer>(&self, writer: &mut W) -> Result<(), ser::Error> {
		match self {
			PeerAddr::Ip(ip) => match ip {
				SocketAddr::V4(sav4) => {
					writer.write_u8(0)?;
					writer.write_fixed_bytes(&sav4.ip().octets().to_vec())?;
					writer.write_u16(sav4.port())?;
				}
				SocketAddr::V6(sav6) => {
					if sav6.flowinfo() != 0 || sav6.scope_id() != 0 {
						return Err(ser::Error::CorruptedData(format!(
							"IPv6 peer address {} contains nonzero flowinfo or scope_id",
							sav6
						)));
					}
					writer.write_u8(1)?;
					for seg in &sav6.ip().segments() {
						writer.write_u16(*seg)?;
					}
					writer.write_u16(sav6.port())?;
				}
			},
			PeerAddr::Onion(onion) => {
				if !arti::is_valid_onion_v3(onion.as_str()) {
					return Err(ser::Error::CorruptedData(format!(
						"Invalid onion address string {}",
						onion.escape_default()
					)));
				}
				writer.write_u8(2)?;
				writer.write_bytes(onion)?;
			}
		}
		Ok(())
	}
}

impl NetworkWriteable for PeerAddr {
	fn write_network<W: NetworkWriter>(&self, writer: &mut W) -> Result<(), ser::Error> {
		self.write_fields(writer)
	}
}

impl DBWriteable for PeerAddr {
	fn write_db<W: DBWriter>(&self, writer: &mut W) -> Result<(), ser::Error> {
		self.write_fields(writer)
	}
}

impl PeerAddr {
	fn read_fields<R: Reader>(reader: &mut R) -> Result<PeerAddr, ser::Error> {
		match reader.read_u8()? {
			0 => {
				let ip = reader.read_fixed_bytes(4)?;
				let port = reader.read_u16()?;
				Ok(PeerAddr::Ip(SocketAddr::V4(SocketAddrV4::new(
					Ipv4Addr::new(ip[0], ip[1], ip[2], ip[3]),
					port,
				))))
			}
			1 => {
				let ip = try_iter_map_vec!(0..8, |_| reader.read_u16());
				let ipv6 = Ipv6Addr::new(ip[0], ip[1], ip[2], ip[3], ip[4], ip[5], ip[6], ip[7]);
				let port = reader.read_u16()?;
				Ok(PeerAddr::Ip(SocketAddr::V6(SocketAddrV6::new(
					ipv6, port, 0, 0,
				))))
			}
			2 => {
				let oa = reader.read_bytes_len_prefix()?;
				let onion_address =
					String::from_utf8(oa).map_err(|e| ser::Error::Utf8Conversion(e.to_string()))?;
				if !arti::is_valid_onion_v3(onion_address.as_str()) {
					return Err(ser::Error::CorruptedData(format!(
						"Invalid onion address string {}",
						onion_address.escape_default()
					)));
				}
				if CString::new(onion_address.as_str()).is_err() {
					return Err(ser::Error::CorruptedData(
						"onion_address contains NUL".into(),
					));
				}
				Ok(PeerAddr::Onion(onion_address))
			}
			tag => Err(ser::Error::CorruptedData(format!(
				"Invalid peer address type tag {}",
				tag
			))),
		}
	}
}

impl NetworkReadable for PeerAddr {
	fn read_network<R: NetworkReader>(reader: &mut R) -> Result<PeerAddr, ser::Error> {
		Self::read_fields(reader)
	}
}

impl DBReadable for PeerAddr {
	fn read_db<R: DBReader>(reader: &mut R) -> Result<PeerAddr, ser::Error> {
		Self::read_fields(reader)
	}
}

impl<'de> Visitor<'de> for PeerAddrs {
	type Value = PeerAddrs;

	fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
		formatter.write_str("an array of dns names or IP addresses")
	}

	fn visit_seq<M>(self, mut access: M) -> Result<Self::Value, M::Error>
	where
		M: SeqAccess<'de>,
	{
		let mut peers = Vec::with_capacity(access.size_hint().unwrap_or(0));

		while let Some(entry) = access.next_element::<&str>()? {
			// Config parsing must reject invalid peer entries instead of
			// treating every unresolved string as an onion address.
			peers.push(PeerAddr::parse_config_addr(entry).map_err(M::Error::custom)?);
		}
		Ok(PeerAddrs { peers })
	}
}

impl<'de> Deserialize<'de> for PeerAddrs {
	fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
	where
		D: Deserializer<'de>,
	{
		deserializer.deserialize_seq(PeerAddrs { peers: vec![] })
	}
}

impl std::hash::Hash for PeerAddr {
	/// If loopback address then we care about ip and port.
	/// If regular address then we only care about the ip and ignore the port.
	fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
		match self {
			PeerAddr::Ip(ip) => {
				if ip_addr_is_loopback(ip.ip()) {
					ip.hash(state);
				} else {
					ip.ip().hash(state);
				}
			}
			PeerAddr::Onion(onion) => {
				onion.hash(state);
			}
		}
	}
}

impl PartialEq for PeerAddr {
	/// If loopback address then we care about ip and port.
	/// If regular address then we only care about the ip and ignore the port.
	fn eq(&self, other: &PeerAddr) -> bool {
		match self {
			PeerAddr::Ip(ip) => match other {
				PeerAddr::Ip(other_ip) => {
					if ip_addr_is_loopback(ip.ip()) {
						ip == other_ip
					} else {
						ip.ip() == other_ip.ip()
					}
				}
				_ => false,
			},
			PeerAddr::Onion(onion) => match other {
				PeerAddr::Onion(other_onion) => onion == other_onion,
				_ => false,
			},
		}
	}
}

impl Eq for PeerAddr {}

fn ip_addr_is_loopback(ip: IpAddr) -> bool {
	match ip {
		IpAddr::V4(ipv4) => ipv4.is_loopback(),
		IpAddr::V6(ipv6) => {
			ipv6.is_loopback()
				|| ipv6
					.to_ipv4_mapped()
					.map(|ipv4| ipv4.is_loopback())
					.unwrap_or(false)
		}
	}
}

fn ipv4_gossip_rejection_reason(ip: &Ipv4Addr) -> Option<&'static str> {
	let [a, b, c, _] = ip.octets();

	if ip.is_unspecified() {
		return Some("unspecified IPv4 address");
	}
	if a == 0 {
		return Some("IPv4 0.0.0.0/8 is reserved for this network");
	}
	if ip.is_loopback() {
		return Some("loopback IPv4 address");
	}
	if ip.is_private() {
		return Some("private IPv4 address");
	}
	if a == 100 && (64..=127).contains(&b) {
		return Some("carrier-grade NAT IPv4 address");
	}
	if ip.is_link_local() {
		return Some("link-local IPv4 address");
	}
	if ip.is_multicast() {
		return Some("multicast IPv4 address");
	}
	if ip.is_broadcast() {
		return Some("broadcast IPv4 address");
	}
	if (a, b, c) == (192, 0, 0) {
		return Some("IETF protocol assignment IPv4 address");
	}
	if (a, b, c) == (192, 88, 99) {
		return Some("deprecated 6to4 relay anycast IPv4 address");
	}
	if a == 198 && (b == 18 || b == 19) {
		return Some("network benchmarking IPv4 address");
	}
	if (a, b, c) == (192, 0, 2) || (a, b, c) == (198, 51, 100) || (a, b, c) == (203, 0, 113) {
		return Some("documentation IPv4 address");
	}
	if a >= 240 {
		return Some("reserved IPv4 address");
	}

	None
}

fn ipv6_gossip_rejection_reason(ip: &Ipv6Addr) -> Option<&'static str> {
	let segments = ip.segments();

	if ip.is_unspecified() {
		return Some("unspecified IPv6 address");
	}
	if ip.is_loopback() {
		return Some("loopback IPv6 address");
	}
	if ip.is_multicast() {
		return Some("multicast IPv6 address");
	}
	if (segments[0] & 0xfe00) == 0xfc00 {
		return Some("unique-local IPv6 address");
	}
	if (segments[0] & 0xffc0) == 0xfe80 {
		return Some("link-local IPv6 address");
	}
	if segments[0] == 0x2001 && segments[1] == 0x0db8 {
		return Some("documentation IPv6 address");
	}
	if segments[0] == 0x2001 && segments[1] == 0x0002 && segments[2] == 0 {
		return Some("network benchmarking IPv6 address");
	}
	if segments[0] == 0x2001 && (segments[1] & 0xfe00) == 0 {
		return Some("IETF protocol assignment IPv6 address");
	}
	if segments[0] == 0
		&& segments[1] == 0
		&& segments[2] == 0
		&& segments[3] == 0
		&& segments[4] == 0
		&& segments[5] == 0xffff
	{
		return Some("IPv4-mapped IPv6 address");
	}
	if segments[0] == 0x2002 {
		return Some("6to4 IPv6 address");
	}
	if segments[0] == 0x3fff && (segments[1] & 0xf000) == 0 {
		return Some("documentation IPv6 address");
	}
	if (segments[0] & 0xe000) != 0x2000 {
		return Some("IPv6 address outside global unicast 2000::/3");
	}

	None
}

impl std::fmt::Display for PeerAddr {
	fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
		match self {
			PeerAddr::Ip(ip) => write!(f, "{}", ip),
			PeerAddr::Onion(onion) => {
				let onion_address = &onion.to_string();
				write!(f, "tor://{}", onion_address)
			}
		}
	}
}

impl PeerAddr {
	/// Convenient way of constructing a new peer_addr from an ip_addr
	/// defaults to port 3414 on mainnet and 13414 on floonet.
	pub fn from_ip(context_id: u32, addr: IpAddr) -> PeerAddr {
		let port = if global::is_floonet(context_id) {
			13414
		} else {
			3414
		};
		PeerAddr::Ip(SocketAddr::new(addr, port))
	}

	pub fn from_str(addr: &str) -> Result<PeerAddr, String> {
		PeerAddr::parse_config_addr(addr)
	}

	fn parse_config_addr(addr: &str) -> Result<PeerAddr, String> {
		if let Ok(socket_addr) = SocketAddr::from_str(addr) {
			return Ok(PeerAddr::Ip(socket_addr));
		}
		if arti::is_valid_onion_v3(addr) {
			return Ok(PeerAddr::Onion(addr.to_string()));
		}
		if config_addr_onion_host(addr).is_some() {
			return Err(format!("invalid onion v3 address '{}'", addr));
		}

		let mut socket_addrs = addr
			.to_socket_addrs()
			.map_err(|e| format!("invalid peer address '{}': {}", addr, e))?;
		match socket_addrs.next() {
			Some(socket_addr) => Ok(PeerAddr::Ip(socket_addr)),
			None => Err(format!(
				"invalid peer address '{}': DNS lookup returned no addresses",
				addr
			)),
		}
	}

	/// Returns true only when the address variant and all address fields match.
	/// This intentionally does not use PeerAddr equality, which ignores ports
	/// for non-loopback IP addresses.
	pub fn matches_exactly(&self, other: &PeerAddr) -> bool {
		match (self, other) {
			(PeerAddr::Ip(ip), PeerAddr::Ip(other_ip)) => ip == other_ip,
			(PeerAddr::Onion(onion), PeerAddr::Onion(other_onion)) => onion == other_onion,
			_ => false,
		}
	}

	/// If the ip is loopback then our key is the full socket address
	/// (mainly for local usernet testing).
	/// Otherwise we only care about the ip (we disallow multiple peers on the same ip address).
	/// The address family is not included in this key. For now this is acceptable
	/// because callers are expected to use normalized IP addresses or valid v3
	/// onion addresses, so IP/onion key collisions are not expected. Onion
	/// address correctness will be tightened separately.
	pub fn as_key(&self) -> String {
		match self {
			PeerAddr::Ip(ip) => {
				if ip_addr_is_loopback(ip.ip()) {
					format!("{}", ip)
				} else {
					format!("{}", ip.ip())
				}
			}
			PeerAddr::Onion(onion) => format!("{}", onion),
		}
	}

	pub fn tor_address(&self) -> Result<String, Error> {
		match self {
			PeerAddr::Ip(_ip) => Err(Error::Internal(
				"requested TOR pub key from IP address".to_string(),
			)),
			PeerAddr::Onion(onion) => {
				let onion_address = if onion.ends_with(".onion") {
					onion.clone()
				} else {
					format!("{}.onion", onion)
				};
				let canonical = arti::canonical_onion_v3(&onion_address).ok_or_else(|| {
					Error::Internal(format!("invalid onion v3 address {}", onion))
				})?;
				Ok(canonical
					.strip_suffix(".onion")
					.unwrap_or(canonical.as_str())
					.to_string())
			}
		}
	}

	pub fn is_loopback(&self) -> bool {
		match self {
			PeerAddr::Ip(ip) => ip_addr_is_loopback(ip.ip()),
			PeerAddr::Onion(_) => {
				false // we can't detect self onion address here in any case
			}
		}
	}

	/// Returns why an address should be rejected when it arrives from untrusted
	/// peer gossip. This intentionally applies only to gossip candidates; local
	/// configuration can still opt into private or otherwise special addresses.
	pub fn gossip_rejection_reason(&self) -> Option<&'static str> {
		match self {
			PeerAddr::Ip(socket) => {
				if socket.port() == 0 {
					return Some("port 0 is not connectable");
				}
				match socket.ip() {
					IpAddr::V4(ip) => ipv4_gossip_rejection_reason(&ip),
					IpAddr::V6(ip) => ipv6_gossip_rejection_reason(&ip),
				}
			}
			PeerAddr::Onion(onion) => {
				if arti::is_valid_onion_v3(onion.as_str()) {
					None
				} else {
					Some("invalid onion v3 address")
				}
			}
		}
	}

	pub fn is_valid_gossip_candidate(&self) -> bool {
		self.gossip_rejection_reason().is_none()
	}
}

fn config_addr_onion_host(addr: &str) -> Option<&str> {
	let host = match addr.rsplit_once(':') {
		Some((host, _port)) => host,
		None => addr,
	};
	let host = host.strip_suffix('.').unwrap_or(host);
	if host
		.as_bytes()
		.get(host.len().saturating_sub(".onion".len())..)
		.map(|suffix| suffix.eq_ignore_ascii_case(b".onion"))
		.unwrap_or(false)
	{
		Some(host)
	} else {
		None
	}
}

/// Type for Tor Configuration
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(crate = "serde", deny_unknown_fields)]
pub struct TorConfig {
	/// Whether to start tor listener on listener startup (default true)
	pub tor_enabled: Option<bool>,
	/// Explicit bridge, transport, and upstream proxy configuration. Unset means direct Tor.
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub tor_bridge: Option<TorBridgeConfig>,
}

/// Settings represented by the single `tor_bridge = { ... }` configuration line.
///
/// Security policy: tor_bridge is classified as ordinary configuration and does
/// not require zeroization, including its temporary serialized copies. This
/// applies to bridge parameters, helper arguments, and proxy settings, including
/// any embedded authentication fields. Debug and validation errors still omit
/// these values to avoid accidental logging.
#[derive(Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(crate = "serde", deny_unknown_fields)]
pub struct TorBridgeConfig {
	/// Tor bridge lines, including any per-bridge transport parameters.
	#[serde(default, skip_serializing_if = "Vec::is_empty")]
	pub bridges: Vec<String>,
	/// Executable helpers or existing SOCKS5 pluggable transport endpoints.
	#[serde(default, skip_serializing_if = "Vec::is_empty")]
	pub transports: Vec<TorTransportConfig>,
	/// Optional SOCKS4, SOCKS5, or HTTP CONNECT upstream proxy URI.
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub proxy: Option<String>,
}

/// One managed or unmanaged Arti pluggable transport.
#[derive(Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(crate = "serde", deny_unknown_fields)]
pub struct TorTransportConfig {
	/// Protocol names supplied by this transport, such as obfs4 or webtunnel.
	pub protocols: Vec<String>,
	/// Absolute path of an installed helper; mutually exclusive with proxy_addr.
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub path: Option<String>,
	/// Arguments passed directly to the helper, without invoking a shell.
	#[serde(default, skip_serializing_if = "Vec::is_empty")]
	pub arguments: Vec<String>,
	/// Whether to start a managed helper immediately instead of when first needed.
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub run_on_startup: Option<bool>,
	/// IP:port of a SOCKS5 transport already running outside Arti.
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub proxy_addr: Option<String>,
}

impl Default for TorConfig {
	fn default() -> TorConfig {
		TorConfig {
			tor_enabled: None,
			tor_bridge: None,
		}
	}
}

impl TorConfig {
	pub fn no_tor_config() -> Self {
		TorConfig {
			tor_enabled: Some(false),
			tor_bridge: None,
		}
	}

	pub fn arti_tor_config() -> Self {
		TorConfig {
			tor_enabled: Some(true),
			tor_bridge: None,
		}
	}
	/// If tor service is enabled. Default: true
	pub fn is_tor_enabled(&self) -> bool {
		self.tor_enabled.unwrap_or(true)
	}

	pub fn need_start_arti(&self) -> bool {
		self.is_tor_enabled()
	}
}

/// Configuration for the peer-to-peer server.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(crate = "serde")]
pub struct P2PConfig {
	pub port: u16,

	/// Method used to get the list of seed nodes for initial bootstrap.
	#[serde(default)]
	pub seeding_type: Seeding,

	/// The list of seed nodes, if using Seeding as a seed type
	pub seeds: Option<PeerAddrs>,

	pub peers_allow: Option<PeerAddrs>,

	pub peers_deny: Option<PeerAddrs>,

	/// The list of preferred peers that we will try to connect to
	pub peers_preferred: Option<PeerAddrs>,

	pub ban_window: Option<i64>,

	pub peer_max_inbound_count: Option<u32>,

	pub peer_max_outbound_count: Option<u32>,

	pub peer_min_preferred_outbound_count: Option<u32>,

	pub peer_listener_buffer_count: Option<u32>,

	pub dandelion_peer: Option<PeerAddr>,

	/// Expanded key (for seed nodes). The key to generate the onion service
	///
	/// Accepted risk: if deserialization reads this key and then fails before
	/// constructing P2PConfig, the temporary String is freed without zeroization
	/// because P2PConfig::drop never runs. We consider this risk very minor and
	/// accept it to keep the field type and derived deserializer simple.
	pub onion_expanded_key: Option<String>,
}

impl Drop for P2PConfig {
	fn drop(&mut self) {
		if let Some(onion_expanded_key) = &mut self.onion_expanded_key {
			onion_expanded_key.zeroize();
		}
	}
}

/// Default address for peer-to-peer connections.
impl Default for P2PConfig {
	fn default() -> P2PConfig {
		P2PConfig {
			port: 3414,
			seeding_type: Seeding::default(),
			seeds: None,
			peers_allow: None,
			peers_deny: None,
			peers_preferred: None,
			ban_window: None,
			peer_max_inbound_count: None,
			peer_max_outbound_count: None,
			peer_min_preferred_outbound_count: None,
			peer_listener_buffer_count: None,
			dandelion_peer: None,
			onion_expanded_key: None,
		}
	}
}

/// Note certain fields are options just so they don't have to be
/// included in mwc-server.toml, but we don't want them to ever return none
impl P2PConfig {
	pub fn clone_without_secrets(&self) -> P2PConfig {
		P2PConfig {
			port: self.port,
			seeding_type: self.seeding_type,
			seeds: self.seeds.clone(),
			peers_allow: self.peers_allow.clone(),
			peers_deny: self.peers_deny.clone(),
			peers_preferred: self.peers_preferred.clone(),
			ban_window: self.ban_window,
			peer_max_inbound_count: self.peer_max_inbound_count,
			peer_max_outbound_count: self.peer_max_outbound_count,
			peer_min_preferred_outbound_count: self.peer_min_preferred_outbound_count,
			peer_listener_buffer_count: self.peer_listener_buffer_count,
			dandelion_peer: self.dandelion_peer.clone(),
			onion_expanded_key: None,
		}
	}

	/// Maximum outbound peer connections for the current sync state.
	pub fn peer_max_outbound_count(&self, status: SyncStatus) -> u32 {
		status
			.max_outbound_peer_count()
			.or(self.peer_max_outbound_count)
			.unwrap_or(PEER_MAX_OUTBOUND_COUNT)
	}

	/// Preferred outbound peer count for the current sync state.
	pub fn peer_min_preferred_outbound_count(&self, context_id: u32, status: SyncStatus) -> u32 {
		status
			.preferred_outbound_peer_count(context_id)
			.or(self.peer_min_preferred_outbound_count)
			.unwrap_or_else(|| match get_chain_type(context_id) {
				ChainTypes::Mainnet => PEER_MIN_PREFERRED_OUTBOUND_COUNT_MAIN,
				_ => PEER_MIN_PREFERRED_OUTBOUND_COUNT_FLOO,
			})
	}
}

/// Type of seeding the server will use to find other peers on the network.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq)]
#[serde(crate = "serde")]
pub enum Seeding {
	/// No seeding, mostly for tests that programmatically connect
	None,
	/// A list of seeds provided to the server (can be addresses or DNS names)
	List,
	/// Automatically get a list of seeds from multiple DNS
	DNSSeed,
}

impl Default for Seeding {
	fn default() -> Seeding {
		Seeding::DNSSeed
	}
}

bitflags! {
	/// Options for what type of interaction a peer supports
	#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
	#[serde(crate = "serde")]
	pub struct Capabilities: u32 {
		/// We don't know (yet) what the peer can do.
		const UNKNOWN = 0b0000_0000;
		/// Can provide full history of headers back to genesis
		/// (for at least one arbitrary fork).
		const HEADER_HIST = 0b0000_0001;
		/// Can provide recent txhashset archive for fast sync.
		const TXHASHSET_HIST = 0b0000_0010;
		/// Can provide a list of healthy peers
		const PEER_LIST = 0b0000_0100;
		/// Can broadcast and request txs by kernel hash.
		const TX_KERNEL_HASH = 0b0000_1000;
		/// Can send/receive tor addresses
		const TOR_ADDRESS = 0b0001_0000;
		/// Can provide PIBD segments during initial byte download (fast sync).
		const PIBD_HIST = 0b0010_0000;
		/// Can provide historical blocks for archival sync.
		const BLOCK_HIST = 0b0100_0000;
		/// Can provide PIBD Headers Hashes
		const HEADERS_HASH = 0b1000_0000;
		/// Negotiates the Coinbase S2C opening in ordinary Block/CompactBlock messages.
		const BLOCK_EXTRA = 0b1_0000_0000;
	}
}

/// Default capabilities.
impl Capabilities {
	/// Capability instance to match node features
	pub fn new(tor: bool, archive_mode: bool) -> Self {
		let mut res = Capabilities::HEADER_HIST
			| Capabilities::TXHASHSET_HIST
			| Capabilities::PEER_LIST
			| Capabilities::TX_KERNEL_HASH
			| Capabilities::PIBD_HIST
			| Capabilities::HEADERS_HASH
			| Capabilities::BLOCK_EXTRA;
		if tor {
			res |= Capabilities::TOR_ADDRESS;
		}
		if archive_mode {
			res |= Capabilities::BLOCK_HIST;
		}
		res
	}
}

// Types of connection
enum_from_primitive! {
	#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
	#[serde(crate = "serde")]
	pub enum Direction {
		Inbound = 0,
		Outbound = 1,
		InboundTor = 2,
		OutboundTor = 3,
	}
}

// Ban reason
enum_from_primitive! {
	#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
	#[serde(crate = "serde")]
	pub enum ReasonForBan {
		None = 0,
		BadBlock = 1,
		BadCompactBlock = 2,
		BadBlockHeader = 3,
		BadTxHashSet = 4,
		ManualBan = 5,
		FraudHeight = 6,
		BadHandshake = 7,
		HeadersHashFailure = 8,
		PibdFailure = 9,
		BadRequest = 10,
	}
}

#[derive(Clone, Debug)]
pub struct PeerAdvertised {
	pub addr: PeerAddr,
	source: PeerAddr,
	last_advertised_ts: i64,
	last_checked_ts: i64,
	chunk_size: usize,
}

impl PeerAdvertised {
	pub fn new(source: PeerAddr, addr: PeerAddr, chunk_size: usize, now: i64) -> Self {
		PeerAdvertised {
			addr,
			source,
			last_advertised_ts: now,
			last_checked_ts: -1,
			chunk_size,
		}
	}

	/// Rank of that peer. Bigger is better
	pub fn calc_rank(&self) -> i64 {
		if self.last_checked_ts <= 0 {
			let chunk_size = i64::try_from(self.chunk_size)
				.ok()
				.filter(|chunk_size| *chunk_size > 0)
				.unwrap_or(i64::MAX);
			return self.last_advertised_ts / chunk_size;
		}
		-self.last_checked_ts
	}

	pub fn get_last_advertised_ts(&self) -> i64 {
		self.last_advertised_ts
	}

	pub fn source(&self) -> &PeerAddr {
		&self.source
	}

	pub fn set_checked(&mut self, now: i64) {
		self.last_checked_ts = now;
	}

	pub fn reset_checked(&mut self) {
		self.last_checked_ts = -1;
	}

	pub fn set_advertised(&mut self, chunk_size: usize, now: i64) {
		self.last_advertised_ts = now;
		self.chunk_size = std::cmp::min(chunk_size, self.chunk_size);
	}
}

#[derive(Clone, Debug)]
pub struct PeerLiveInfo {
	pub total_difficulty: Difficulty,
	pub height: u64,
	/// Consecutive incompatible-tip results from peer cleanup.
	pub(crate) incompatible_tip_count: u8,
	/// Consecutive checks with lower work and more than one block behind.
	pub(crate) lagging_tip_count: u8,
	pub last_seen: DateTime<Utc>,
	pub first_seen: DateTime<Utc>,
}

/// General information about a connected peer that's useful to other modules.
#[derive(Clone, Debug)]
pub struct PeerInfo {
	pub capabilities: Capabilities,
	pub user_agent: String,
	pub version: ProtocolVersion,
	pub addr: PeerAddr,
	pub direction: Direction,
	pub live_info: Arc<RecursiveRwLock<PeerLiveInfo>>,
	pub tx_base_fee: u64,
}

impl PeerLiveInfo {
	pub fn new(difficulty: Difficulty) -> PeerLiveInfo {
		PeerLiveInfo {
			total_difficulty: difficulty,
			height: 0,
			incompatible_tip_count: 0,
			lagging_tip_count: 0,
			first_seen: Utc::now(),
			last_seen: Utc::now(),
		}
	}
}

impl PeerInfo {
	/// The best advertised or received height/work pair, read under one lock.
	pub fn get_height_and_difficulty(&self) -> (u64, Difficulty) {
		let info = self.live_info.read();
		(info.height, info.total_difficulty)
	}

	/// A handshake supplies work without height. Wait for a complete tip before
	/// using this connection as a sync supplier.
	pub fn has_known_tip(&self) -> bool {
		let (height, difficulty) = self.get_height_and_difficulty();
		height > 0 && difficulty != Difficulty::zero()
	}

	pub fn is_outbound(&self) -> bool {
		self.direction == Direction::Outbound || self.direction == Direction::OutboundTor
	}

	pub fn is_inbound(&self) -> bool {
		self.direction == Direction::Inbound || self.direction == Direction::InboundTor
	}

	/// Whether this peer supports block extras.
	pub fn is_block_extra(&self) -> bool {
		self.capabilities.contains(Capabilities::BLOCK_EXTRA)
	}

	/// Whether this peer can supply the encoding required at this block height.
	pub fn can_serve_block(&self, context_id: u32, height: u64) -> bool {
		!mwc_core::consensus::is_coinbase_binding_enabled(context_id, height)
			|| self.is_block_extra()
	}

	/// Time of the latest update qualifying for liveness. Outbound updates must
	/// provide a nonzero height and difficulty with at least the stored work.
	pub fn last_seen(&self) -> DateTime<Utc> {
		self.live_info.read().last_seen
	}

	/// Time of first_seen for this peer.
	pub fn first_seen(&self) -> DateTime<Utc> {
		self.live_info.read().first_seen
	}

	/// Retain the best total difficulty and its height. Refresh outbound liveness
	/// only for nonzero height/work updates with at least the stored difficulty.
	/// Takes a write lock on the live_info.
	pub fn update(&self, height: u64, total_difficulty: Difficulty) {
		let mut live_info = self.live_info.write();
		// Validate outbound updates against the previous tip before changing any
		// state. Zero-height or weaker updates must not keep an unusable connection
		// alive. Inbound genesis peers can still refresh the normal liveness timer.
		if self.is_outbound()
			&& (height == 0
				|| total_difficulty == Difficulty::zero()
				|| total_difficulty < live_info.total_difficulty)
		{
			return;
		}
		// Keep the best work/height pair from advertisements and received headers/blocks.
		// Otherwise a peer could advertise slightly lower work or change only its height
		// after supplying canonical data, avoiding selection as a canonical block supplier.
		// The handshake supplies work without height; allow its first matching height.
		// Zero-height updates cannot reopen the handshake-height exception.
		if height != 0
			&& (total_difficulty > live_info.total_difficulty
				|| (live_info.height == 0 && total_difficulty == live_info.total_difficulty))
		{
			live_info.height = height;
			live_info.total_difficulty = total_difficulty;
		}
		live_info.last_seen = Utc::now();
	}
}

/// This is needed for legacy purposes
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(crate = "serde")]
pub struct PeerInfoDisplayLegacy {
	pub capabilities: Capabilities,
	pub user_agent: String,
	pub version: ProtocolVersion,
	pub addr: String,
	pub direction: Direction,
	pub total_difficulty: Difficulty,
	pub height: u64,
	pub last_seen: u32, // last seen seconds ago
}

/// Flatten out a PeerInfo and nested PeerLiveInfo (taking a read lock on it)
/// so we can serialize/deserialize the data for the API and the TUI.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(crate = "serde")]
pub struct PeerInfoDisplay {
	pub capabilities: Capabilities,
	pub user_agent: String,
	pub version: ProtocolVersion,
	pub addr: PeerAddr,
	pub direction: Direction,
	pub total_difficulty: Difficulty,
	pub height: u64,
	pub last_seen: u32, // last seen seconds ago
}

impl From<PeerInfo> for PeerInfoDisplay {
	fn from(info: PeerInfo) -> PeerInfoDisplay {
		let peer_last_seen = info.live_info.read().last_seen;
		let last_seen = last_seen_seconds_ago(peer_last_seen);
		let (height, total_difficulty) = info.get_height_and_difficulty();
		PeerInfoDisplay {
			capabilities: info.capabilities,
			user_agent: info.user_agent.clone(),
			version: info.version,
			addr: info.clone().addr,
			direction: info.direction,
			total_difficulty,
			height,
			last_seen,
		}
	}
}

fn last_seen_seconds_ago(peer_last_seen: DateTime<Utc>) -> u32 {
	let seconds = (Utc::now() - peer_last_seen).num_seconds();
	seconds.clamp(0, u32::MAX as i64) as u32
}

/// Process and host status reported by the node foreign API.
///
/// Host CPU, RAM, and swap fields are sampled together by the node and may be
/// up to five seconds old when returned.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(crate = "serde")]
pub struct ProcessStatus {
	/// How long this process is running
	pub process_running_time: u64,
	/// Seconds since the current healthy Arti generation started, or 0 when
	/// Arti is stopped or restarting.
	pub tor_online_time: u64,
	/// This host CPU usage, percentage
	pub host_cpu_usage: f64,
	/// This host memory usage, percentage
	pub host_ram_usage: f64,
	/// This host swap usage, percantage
	pub host_swap_usage: f64,
}

/// Bridge between the networking layer and the rest of the system. Handles the
/// forwarding or querying of blocks and transactions from the network among
/// other things.
pub trait P2PChainAdapter: Sync + Send {
	/// A new connection passed the handshake and admission checks. Called without
	/// peer-map locks, before the server starts this connection's message threads.
	fn peer_connected(&self, _peer: &PeerInfo) {}

	/// Body-chain head. Read once when using its height and total difficulty together.
	fn get_head(&self) -> Result<core::BlockHeader, mwc_chain::Error>;

	/// Whether an advertised tip is consistent with our body chain or has more work.
	/// Adapters without chain access cannot establish that a peer is on a weaker fork.
	fn is_known_or_better_tip(
		&self,
		_height: u64,
		_difficulty: Difficulty,
	) -> Result<bool, mwc_chain::Error> {
		Ok(true)
	}

	/// Whether local chain maintenance can delay peer ping/pong processing.
	fn is_chain_liveness_deferred(&self) -> bool {
		false
	}

	/// A valid transaction has been received from one of our peers
	fn transaction_received(
		&self,
		secp: &mut Secp256k1,
		tx: core::Transaction,
		stem: bool,
	) -> Result<bool, mwc_chain::Error>;

	fn get_transaction(
		&self,
		kernel_hash: Hash,
	) -> Result<Option<core::Transaction>, mwc_chain::Error>;

	fn tx_kernel_received(
		&self,
		kernel_hash: Hash,
		peer_info: &PeerInfo,
	) -> Result<bool, mwc_chain::Error>;

	/// A block has been received from one of our peers. Returns true if the
	/// block could be handled properly and is not deemed defective by the
	/// chain. Returning false means the block will never be valid and
	/// may result in the peer being banned.
	fn block_received(
		&self,
		secp: &mut Secp256k1,
		b: core::Block,
		peer: &Arc<crate::Peer>,
	) -> Result<bool, mwc_chain::Error>;

	fn compact_block_received(
		&self,
		secp: &mut Secp256k1,
		cb: core::CompactBlock,
		peer: &Arc<crate::Peer>,
	) -> Result<bool, mwc_chain::Error>;

	fn header_received(
		&self,
		bh: core::BlockHeader,
		peer: &Arc<crate::Peer>,
	) -> Result<bool, mwc_chain::Error>;

	/// A set of block header has been received, typically in response to a
	/// block
	/// header request.
	fn headers_received(
		&self,
		bh: &[core::BlockHeader],
		remaining: u64,
		peer: &Arc<crate::Peer>,
	) -> Result<(), mwc_chain::Error>;

	/// Get header locator
	fn header_locator(&self) -> Result<Vec<Hash>, mwc_chain::Error>;

	/// Finds a list of block headers based on the provided locator. Tries to
	/// identify the common chain and gets the headers that follow it
	/// immediately.
	fn locate_headers(&self, locator: &[Hash]) -> Result<Vec<core::BlockHeader>, mwc_chain::Error>;

	/// Gets a full block by its hash.
	/// Converts block to v2 compatibility if necessary (based on peer protocol version).
	fn get_block(
		&self,
		secp: &Secp256k1,
		h: Hash,
		peer_info: &PeerInfo,
	) -> Result<Option<core::Block>, mwc_chain::Error>;

	/// Return the closest supported snapshot, preferring the current one on ties.
	fn txhashset_archive_header(
		&self,
		height: u64,
	) -> Result<(mwc_chain::PibdArchive, core::BlockHeader), mwc_chain::Error>;

	/// Get the Grin specific tmp dir
	fn get_tmp_dir(&self) -> Result<PathBuf, mwc_chain::Error>;

	/// Get a tmp file path in above specific tmp dir (create tmp dir if not exist)
	/// Delete file if tmp file already exists
	fn get_tmpfile_pathname(&self, tmpfile_name: String) -> Result<PathBuf, mwc_chain::Error>;

	/// For MWC handshake we need to have a segmenter ready with output bitmap ready and commited.
	fn prepare_segmenter(
		&self,
		archive: mwc_chain::PibdArchive,
	) -> Result<Segmenter, mwc_chain::Error>;

	fn get_kernel_segment(
		&self,
		hash: Hash,
		id: SegmentIdentifier,
	) -> Result<Segment<TxKernel>, mwc_chain::Error>;

	fn get_bitmap_segment(
		&self,
		hash: Hash,
		id: SegmentIdentifier,
	) -> Result<Segment<BitmapChunk>, mwc_chain::Error>;

	fn get_output_segment(
		&self,
		hash: Hash,
		id: SegmentIdentifier,
	) -> Result<Segment<OutputIdentifier>, mwc_chain::Error>;

	fn get_rangeproof_segment(
		&self,
		hash: Hash,
		id: SegmentIdentifier,
	) -> Result<Segment<RangeProof>, mwc_chain::Error>;

	fn recieve_pibd_status(
		&self,
		peer: &PeerAddr,
		header_hash: Hash,
		header_height: u64,
		output_bitmap_root: Hash,
	) -> Result<(), mwc_chain::Error>;

	fn recieve_another_archive_header(
		&self,
		peer: &Arc<crate::Peer>,
		header_hash: Hash,
		header_height: u64,
	) -> Result<(), mwc_chain::Error>;

	fn receive_headers_hash_response(
		&self,
		peer: &Arc<crate::Peer>,
		archive_height: u64,
		headers_hash_root: Hash,
	) -> Result<(), mwc_chain::Error>;

	fn get_header_hashes_segment(
		&self,
		header_hashes_root: Hash,
		id: SegmentIdentifier,
	) -> Result<Segment<Hash>, mwc_chain::Error>;

	fn receive_header_hashes_segment(
		&self,
		peer: &Arc<crate::Peer>,
		header_hashes_root: Hash,
		segment: Segment<Hash>,
	) -> Result<(), mwc_chain::Error>;

	fn receive_bitmap_segment(
		&self,
		peer: &Arc<crate::Peer>,
		archive_header_hash: Hash,
		segment: Segment<BitmapChunk>,
	) -> Result<(), mwc_chain::Error>;

	fn receive_output_segment(
		&self,
		peer: &Arc<crate::Peer>,
		archive_header_hash: Hash,
		segment: Segment<OutputIdentifier>,
	) -> Result<(), mwc_chain::Error>;

	fn receive_rangeproof_segment(
		&self,
		peer: &Arc<crate::Peer>,
		archive_header_hash: Hash,
		segment: Segment<RangeProof>,
	) -> Result<(), mwc_chain::Error>;

	fn receive_kernel_segment(
		&self,
		peer: &Arc<crate::Peer>,
		archive_header_hash: Hash,
		segment: Segment<TxKernel>,
	) -> Result<(), mwc_chain::Error>;
}

/// Additional methods required by the protocol that don't need to be
/// externally implemented.
pub trait NetAdapter: P2PChainAdapter {
	/// Find good peers we know with the provided capability and return their
	/// addresses.
	fn find_peer_addrs(&self, capab: Capabilities) -> Result<Vec<PeerAddr>, Error>;

	/// A list of peers has been received from one of our peers.
	fn peer_addrs_received(&self, _: &PeerAddr, _: Vec<PeerAddr>);

	/// Is this peer currently banned?
	fn is_banned(&self, addr: &PeerAddr) -> Result<bool, Error>;

	/// Last stored protocol version for this peer, if we have historical data.
	fn peer_version(&self, addr: &PeerAddr) -> Result<Option<ProtocolVersion>, Error>;

	/// Ban peer
	fn ban_peer(
		&self,
		addr: &PeerAddr,
		ban_reason: ReasonForBan,
		message: &str,
	) -> Result<(), Error>;
}

#[derive(Clone, Debug)]
pub struct AttachmentMeta {
	pub size: usize,
	pub hash: Hash,
	pub height: u64,
	pub start_time: DateTime<Utc>,
	pub path: PathBuf,
}

#[derive(Clone, Debug)]
pub struct AttachmentUpdate {
	pub read: usize,
	pub left: usize,
	pub meta: Arc<AttachmentMeta>,
}

#[cfg(test)]
mod tests {
	use super::*;
	use mwc_crates::chrono::Duration;

	// Fill the height omitted by the handshake only at matching or higher work. Keep
	// the best pair through zero-height advertisements, weaker work and conflicting
	// heights at equal work. Outbound liveness requires a nonzero tip with equal or
	// greater work. Higher work must replace both values even at a lower height.
	#[test]
	fn peer_updates_preserve_best_work_and_its_height() {
		let info = PeerInfo {
			capabilities: Capabilities::UNKNOWN,
			user_agent: "best-tip-test".into(),
			version: ProtocolVersion::local(),
			addr: PeerAddr::Ip(([127, 0, 0, 1], 3414).into()),
			direction: Direction::Outbound,
			live_info: Arc::new(RecursiveRwLock::new(PeerLiveInfo::new(
				Difficulty::from_num(100),
			))),
			tx_base_fee: 0,
		};
		for (height, work) in [(0, 100), (0, 101), (9, 99)] {
			let last_seen = Utc::now() - Duration::seconds(60);
			info.live_info.write().last_seen = last_seen;
			info.update(height, Difficulty::from_num(work));
			assert_eq!(
				info.get_height_and_difficulty(),
				(0, Difficulty::from_num(100))
			);
			assert!(!info.has_known_tip());
			assert_eq!(info.last_seen(), last_seen);
		}
		let last_seen = info.last_seen();
		info.update(10, Difficulty::from_num(100));
		assert!(info.has_known_tip());
		assert!(info.last_seen() > last_seen);
		assert_eq!(
			info.get_height_and_difficulty(),
			(10, Difficulty::from_num(100))
		);
		for (height, work, refreshes) in [
			(0, 101, false),
			(11, 100, true),
			(11, 99, false),
			(9, 100, true),
		] {
			let last_seen = Utc::now() - Duration::seconds(60);
			info.live_info.write().last_seen = last_seen;
			info.update(height, Difficulty::from_num(work));
			assert_eq!(
				info.get_height_and_difficulty(),
				(10, Difficulty::from_num(100))
			);
			assert_eq!(info.last_seen() > last_seen, refreshes);
		}
		info.update(8, Difficulty::from_num(101));
		assert_eq!(
			info.get_height_and_difficulty(),
			(8, Difficulty::from_num(101))
		);
		info.live_info.write().total_difficulty = Difficulty::zero();
		assert!(!info.has_known_tip());
	}

	#[test]
	fn outbound_connect_failure_ignores_local_and_ambiguous_failures() {
		for err in [
			Error::TorRestarting,
			Error::TorNotInitialized,
			Error::Interrupted,
			Error::PeerWithSelf,
			Error::Connection(std::io::Error::new(
				std::io::ErrorKind::TimedOut,
				"connect timeout",
			)),
			Error::ConnectionClose("node is stopping".into()),
			Error::ConnectionClose("connection closed by peer".into()),
			Error::Timeout,
			Error::TorConnect("Unable connect to peer".into()),
			Error::Internal("invalid onion v3 address abc".into()),
			Error::Serialization(ser::Error::CorruptedData(
				"Invalid onion address string abc".into(),
			)),
		] {
			assert_eq!(
				err.outbound_connect_failure(),
				OutboundConnectFailure::Ignore,
				"{:?}",
				err
			);
		}
	}

	#[test]
	fn outbound_connect_failure_marks_peer_failures_defunct() {
		for err in [
			Error::BadHandshake("invalid handshake".into()),
			Error::BadMessage("invalid message".into()),
			Error::MsgLen,
			Error::UnexpectedMessage("unexpected message".into()),
		] {
			assert_eq!(
				err.outbound_connect_failure(),
				OutboundConnectFailure::MarkDefunct,
				"{:?}",
				err
			);
		}
	}

	#[test]
	fn peer_addr_write_rejects_ipv6_flowinfo_or_scope_id() {
		for addr in [
			SocketAddrV6::new(Ipv6Addr::LOCALHOST, 3414, 1, 0),
			SocketAddrV6::new(Ipv6Addr::LOCALHOST, 3414, 0, 1),
		] {
			match ser::serialize_network_vec(
				0,
				&PeerAddr::Ip(SocketAddr::V6(addr)),
				ProtocolVersion::local(),
				true,
			) {
				Err(ser::Error::CorruptedData(msg)) => {
					assert!(msg.contains("nonzero flowinfo or scope_id"));
				}
				other => panic!("expected corrupted data error, got {:?}", other),
			}
		}
	}

	#[test]
	fn gossip_rejection_reason_documents_non_gossipable_ipv4() {
		for (addr, reason) in [
			(
				SocketAddr::from(([8, 8, 8, 8], 0)),
				"port 0 is not connectable",
			),
			(
				SocketAddr::from(([0, 1, 2, 3], 3414)),
				"IPv4 0.0.0.0/8 is reserved for this network",
			),
			(
				SocketAddr::from(([10, 1, 2, 3], 3414)),
				"private IPv4 address",
			),
			(
				SocketAddr::from(([100, 64, 0, 1], 3414)),
				"carrier-grade NAT IPv4 address",
			),
			(
				SocketAddr::from(([192, 0, 0, 8], 3414)),
				"IETF protocol assignment IPv4 address",
			),
			(
				SocketAddr::from(([192, 0, 0, 9], 3414)),
				"IETF protocol assignment IPv4 address",
			),
			(
				SocketAddr::from(([192, 0, 0, 10], 3414)),
				"IETF protocol assignment IPv4 address",
			),
			(
				SocketAddr::from(([192, 88, 99, 1], 3414)),
				"deprecated 6to4 relay anycast IPv4 address",
			),
			(
				SocketAddr::from(([198, 18, 0, 1], 3414)),
				"network benchmarking IPv4 address",
			),
			(
				SocketAddr::from(([192, 0, 2, 1], 3414)),
				"documentation IPv4 address",
			),
			(
				SocketAddr::from(([240, 0, 0, 1], 3414)),
				"reserved IPv4 address",
			),
		] {
			assert_eq!(PeerAddr::Ip(addr).gossip_rejection_reason(), Some(reason));
		}
		assert_eq!(
			PeerAddr::Ip(SocketAddr::from(([8, 8, 8, 8], 3414))).gossip_rejection_reason(),
			None
		);
	}

	#[test]
	fn gossip_rejection_reason_documents_non_gossipable_ipv6() {
		for (addr, reason) in [
			(
				SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 3414),
				"loopback IPv6 address",
			),
			(
				SocketAddr::new(IpAddr::V6(Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 1)), 3414),
				"unique-local IPv6 address",
			),
			(
				SocketAddr::new(IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1)), 3414),
				"link-local IPv6 address",
			),
			(
				SocketAddr::new(
					IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1)),
					3414,
				),
				"documentation IPv6 address",
			),
			(
				SocketAddr::new(IpAddr::V6(Ipv6Addr::new(0x2001, 0, 0, 0, 0, 0, 0, 1)), 3414),
				"IETF protocol assignment IPv6 address",
			),
			(
				SocketAddr::new(
					IpAddr::V6(Ipv6Addr::new(0x2001, 0x0010, 0, 0, 0, 0, 0, 1)),
					3414,
				),
				"IETF protocol assignment IPv6 address",
			),
			(
				SocketAddr::new(IpAddr::V6(Ipv6Addr::new(0x2002, 0, 0, 0, 0, 0, 0, 1)), 3414),
				"6to4 IPv6 address",
			),
			(
				SocketAddr::new(IpAddr::V6(Ipv6Addr::new(0x3fff, 0, 0, 0, 0, 0, 0, 1)), 3414),
				"documentation IPv6 address",
			),
		] {
			assert_eq!(PeerAddr::Ip(addr).gossip_rejection_reason(), Some(reason));
		}
		assert_eq!(
			PeerAddr::Ip(SocketAddr::new(
				IpAddr::V6(Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111)),
				3414
			))
			.gossip_rejection_reason(),
			None
		);
	}

	#[test]
	fn last_seen_seconds_ago_clamps_future_times_to_zero() {
		let peer_last_seen = Utc::now() + Duration::seconds(60);

		assert_eq!(last_seen_seconds_ago(peer_last_seen), 0);
	}

	#[test]
	fn peer_advertised_calc_rank_handles_invalid_chunk_size() {
		let source = PeerAddr::Ip(SocketAddr::from(([127, 0, 0, 1], 3414)));
		let addr = PeerAddr::Ip(SocketAddr::from(([127, 0, 0, 1], 3415)));

		assert_eq!(
			PeerAdvertised::new(source.clone(), addr.clone(), 10, 100).calc_rank(),
			10
		);
		assert_eq!(
			PeerAdvertised::new(source.clone(), addr.clone(), 0, 100).calc_rank(),
			0
		);
		assert_eq!(
			PeerAdvertised::new(source.clone(), addr.clone(), usize::MAX, 100).calc_rank(),
			0
		);

		let _ = PeerAdvertised::new(source, addr, usize::MAX, i64::MIN).calc_rank();
	}

	#[test]
	fn outbound_targets_follow_sync_status() {
		let config = P2PConfig::default();
		let body = SyncStatus::BodySync {
			archive_height: 0,
			current_height: 100,
			highest_height: 110,
		};
		let pibd = SyncStatus::HeaderHashSync {
			completed_blocks: 0,
			total_blocks: 10,
		};
		let target = |status| config.peer_min_preferred_outbound_count(1, status);
		global::set_local_chain_type(ChainTypes::Mainnet);
		// Outside a download, discovery uses the configured outbound count.
		for status in [
			SyncStatus::Initial,
			SyncStatus::NoSync,
			SyncStatus::Shutdown,
		] {
			assert_eq!(status.preferred_outbound_peer_count(1), None);
			assert_eq!(target(status), 8);
		}
		// Waiting uses the full boost. Only active body sync reduces the target.
		assert_eq!(target(SyncStatus::AwaitingPeers), 20);
		assert_eq!(target(body), 12);
		assert_eq!(target(pibd), 20);
		assert_eq!(config.peer_max_outbound_count(body), 28);
		assert_eq!(config.peer_max_outbound_count(SyncStatus::NoSync), 10);
		global::set_local_chain_type(ChainTypes::Floonet);
		assert_eq!(target(SyncStatus::AwaitingPeers), 8);
		assert_eq!(target(body), 8);
		assert_eq!(target(pibd), 8);
		assert_eq!(target(SyncStatus::NoSync), 3);
	}

	#[test]
	fn clone_without_onion_expanded_key_drops_secret_field() {
		let mut config = P2PConfig::default();
		config.port = 1234;
		config.peer_min_preferred_outbound_count = Some(7);
		config.onion_expanded_key = Some("0123456789abcdef".to_string());

		let sanitized = config.clone_without_secrets();

		assert_eq!(sanitized.port, config.port);
		assert_eq!(
			sanitized.peer_min_preferred_outbound_count,
			config.peer_min_preferred_outbound_count
		);
		assert_eq!(sanitized.onion_expanded_key, None);
		assert_eq!(
			config.onion_expanded_key.as_deref(),
			Some("0123456789abcdef")
		);
	}

	#[test]
	fn last_seen_seconds_ago_clamps_values_above_u32_max() {
		let peer_last_seen = Utc::now() - Duration::seconds(u32::MAX as i64 + 1);

		assert_eq!(last_seen_seconds_ago(peer_last_seen), u32::MAX);
	}
}
