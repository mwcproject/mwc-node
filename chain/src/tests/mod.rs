pub(crate) mod chain_test_helper;

mod mine_simple_chain;
mod process_block_cut_through;
mod store_indices;
mod test_block_known;
mod test_pibd_copy;

use mwc_core::core::BlockHeader;
use mwc_core::pow;

pub(crate) fn accept_test_pow(_: u32, _: &BlockHeader) -> Result<(), pow::Error> {
	Ok(())
}

pub(crate) fn reject_pow(_: u32, _: &BlockHeader) -> Result<(), pow::Error> {
	Err(pow::Error::Verification(
		"forced genesis PoW failure".into(),
	))
}
