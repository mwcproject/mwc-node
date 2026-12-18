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

//! A fixed-size leaf used by both the core and store PMMR tests.

use mwc_core::core::hash::DefaultHashable;
use mwc_core::ser::{
	self, DBReadable, DBReader, DBWriteable, DBWriter, NetworkReadable, NetworkReader,
	NetworkWriteable, NetworkWriter, PMMRable, Reader, Writer,
};

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct TestElem(pub [u32; 4]);

impl DefaultHashable for TestElem {}

impl PMMRable for TestElem {
	type E = Self;

	fn as_elmt(&self) -> Result<Self::E, ser::Error> {
		Ok(*self)
	}
}

impl TestElem {
	fn write_fields<W: Writer>(&self, writer: &mut W) -> Result<(), ser::Error> {
		writer.write_u32(self.0[0])?;
		writer.write_u32(self.0[1])?;
		writer.write_u32(self.0[2])?;
		writer.write_u32(self.0[3])
	}
}

impl NetworkWriteable for TestElem {
	fn write_network<W: NetworkWriter>(&self, writer: &mut W) -> Result<(), ser::Error> {
		self.write_fields(writer)
	}
}

impl DBWriteable for TestElem {
	fn write_db<W: DBWriter>(&self, writer: &mut W) -> Result<(), ser::Error> {
		self.write_fields(writer)
	}
}

impl TestElem {
	fn read_fields<R: Reader>(reader: &mut R) -> Result<TestElem, ser::Error> {
		Ok(TestElem([
			reader.read_u32()?,
			reader.read_u32()?,
			reader.read_u32()?,
			reader.read_u32()?,
		]))
	}
}

impl NetworkReadable for TestElem {
	fn read_network<R: NetworkReader>(reader: &mut R) -> Result<TestElem, ser::Error> {
		Self::read_fields(reader)
	}
}

impl DBReadable for TestElem {
	fn read_db<R: DBReader>(reader: &mut R) -> Result<TestElem, ser::Error> {
		Self::read_fields(reader)
	}
}
