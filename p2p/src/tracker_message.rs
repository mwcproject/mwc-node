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

use crate::msg::{ArchiveHeaderData, SegmentRequest, Type};
use crate::tracker::RequestType;
use mwc_core::core::hash::Hash;

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum TrackerMessage {
	PingPong,          // ping -> pong
	Transaction(Hash), // GetTransaction -> Transaction
	Block(Hash),       // GetBlock -> Block
	// Note, the compact block is skiped because we never request it and it is
	Headers(Hash),         // GetHeaders -> Headers starting after this locator hash.
	PeerAddrs,             // GetPeerAddrs -> PeerAddrs
	StartHeadersHash(u64), // Archive height
	HeadersHashesSegment(SegmentRequest), // HeaderHash request
	PibdSyncRequest(ArchiveHeaderData), // Start PIBD request
	OutputBitmapSegment(SegmentRequest),
	OutputSegment(SegmentRequest),
	RangeProofSegment(SegmentRequest),
	KernelSegment(SegmentRequest),
}

impl TrackerMessage {
	/// The wire type can be checked before decoding the response key.
	pub(crate) fn response_type(&self) -> Type {
		match self {
			Self::PingPong => Type::Pong,
			Self::Transaction(_) => Type::Transaction,
			Self::Block(_) => Type::Block,
			Self::Headers(_) => Type::Headers,
			Self::PeerAddrs => Type::PeerAddrs,
			Self::StartHeadersHash(_) => Type::StartHeadersHashResponse,
			Self::HeadersHashesSegment(_) => Type::OutputHeadersHashesSegment,
			Self::PibdSyncRequest(_) => Type::PibdSyncState,
			Self::OutputBitmapSegment(_) => Type::OutputBitmapSegment,
			Self::OutputSegment(_) => Type::OutputSegment,
			Self::RangeProofSegment(_) => Type::RangeProofSegment,
			Self::KernelSegment(_) => Type::KernelSegment,
		}
	}

	pub fn get_request_type(&self) -> RequestType {
		match self {
			Self::PingPong => RequestType::Ping,
			Self::Transaction(_) | Self::PeerAddrs | Self::Block(_) | Self::Headers(_) => {
				RequestType::Run
			}
			Self::StartHeadersHash(_)
			| Self::HeadersHashesSegment(_)
			| Self::PibdSyncRequest(_)
			| Self::OutputBitmapSegment(_)
			| Self::OutputSegment(_)
			| Self::RangeProofSegment(_)
			| Self::KernelSegment(_) => RequestType::Sync,
		}
	}
}
