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
//! Shared MDBX environment setup and storage errors.

use libmdbx::{Database, DatabaseOptions, Mode, NoWriteMap, ReadWriteOptions, SyncMode};
use mwc_core::ser;
use std::path::Path;

/// Errors from the MDBX storage layer.
#[derive(Debug, thiserror::Error)]
pub enum Error {
	/// Couldn't find what we were looking for
	#[error("DB Not Found Error: {0}")]
	NotFoundErr(String),
	/// Wraps an error originating from MDBX
	#[error("MDBX error, {0}")]
	MdbxErr(#[from] libmdbx::Error),
	/// Failed to encode or decode a database record.
	#[error("MDBX Serialization Error, {0}")]
	SerErr(#[from] ser::Error),
	/// File handling error
	#[error("File handling Error: {0}")]
	FileErr(String),
	/// Other error
	#[error("Other Error: {0}")]
	OtherErr(String),
	/// Batch type error
	#[error("Incorrect batch type: {0}")]
	BatchTypeError(String),
	/// IO error
	#[error("IO Error: {0}")]
	IOErr(#[from] std::io::Error),
	/// Data overflow occurred.
	#[error("Data overflow error, {0}")]
	DataOverflow(String),
}

impl Error {
	/// Whether a requested key was absent.
	pub fn store_error_is_not_found(&self) -> bool {
		matches!(self, Self::NotFoundErr(_))
	}
}

impl mwc_core::core::pmmr::BackendError for Error {
	fn serialization_error(&self) -> Option<&ser::Error> {
		match self {
			Self::SerErr(e) => Some(e),
			_ => None,
		}
	}
}

/// Convert a missing value to a descriptive lookup error.
pub fn option_to_not_found<T, F>(res: Result<Option<T>, Error>, field_name: F) -> Result<T, Error>
where
	F: Fn() -> String,
{
	match res {
		Ok(None) => Err(Error::NotFoundErr(field_name())),
		Ok(Some(o)) => Ok(o),
		Err(e) => Err(e),
	}
}

// Nested writers share the parent's dirty-page budget. MDBX 0.14.4 falls
// back to 1,024 pages on macOS, which can cause MDBX_TXN_FULL during rewrites.
// This spill threshold is 128 MiB at 4 KiB per page or 512 MiB at 16 KiB.
const TXN_DIRTY_PAGE_LIMIT: u64 = 32 * 1024;

pub(crate) fn open_database(path: &Path, max_tables: u64) -> Result<Database<NoWriteMap>, Error> {
	mwc_util::file::ensure_owner_only_dir_all_no_owner_check(path)
		.map_err(|e| Error::FileErr(format!("{}: {e}", path.display())))?;
	let db = Database::<NoWriteMap>::open_with_options(
		path,
		DatabaseOptions {
			permissions: Some(0o600),
			max_tables: Some(max_tables),
			txn_dp_limit: Some(TXN_DIRTY_PAGE_LIMIT),
			mode: Mode::ReadWrite(ReadWriteOptions {
				sync_mode: SyncMode::Durable, // full ACID mode
				max_size: Some(isize::try_from(1u64 << 40).unwrap_or(isize::MAX / 2)), // Max 1TB DB size.
				growth_step: Some(16 << 20), // 16MB grow (incrementals)
				..Default::default()
			}),
			..Default::default()
		},
	)?;
	Ok(db)
}
