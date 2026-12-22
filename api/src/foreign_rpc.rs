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

//! JSON-RPC Stub generation for the Foreign API

use crate::foreign::Foreign;
use crate::handlers::chain_api::OutputHandler;
use crate::json_rpc::{IntoRpcResult, RpcResult};
use crate::rest::Error;
use crate::types::{
	ApiTip, BlockHeaderPrintable, BlockListing, BlockPrintable, LocatedTxKernel, OutputListing,
	OutputPrintable, Version,
};
use mwc_core::core::hash::Hash;
use mwc_core::core::transaction::Transaction;
use mwc_core::core::transaction_preflight::{MempoolAcceptRequest, MempoolAcceptResponse};
use mwc_core::ser::{self, ProtocolVersion};
use mwc_crates::easy_jsonrpc_mwc;
use mwc_crates::easy_jsonrpc_mwc::{Handler, InvalidArgs, Params, Value};
use mwc_crates::secp::{ContextFlag, Secp256k1};
use mwc_crates::serde::de::DeserializeOwned;
use mwc_p2p::types::{PeerInfoDisplayLegacy, ProcessStatus};
use mwc_pool::{BlockChain, PoolAdapter};
use mwc_util;

/// Public definition used to generate Node jsonrpc api.
/// * When running `mwc` with defaults, the V2 api is available at
/// `localhost:3413/v2/foreign`
/// * The endpoint only supports POST operations, with the json-rpc request as the body
#[easy_jsonrpc_mwc::rpc]
pub trait ForeignRpc: Sync + Send {
	/**
	Networked version of [Foreign::get_header](struct.Foreign.html#method.get_header).

	# Json rpc example

	```
	# mwc_api::doctest_helper_json_rpc_foreign_assert_response!(
	# r#"
	{
		"jsonrpc": "2.0",
		"method": "get_header",
		"params": [null, "00000100c54dcb7a9cbb03aaf55da511aca2c98b801ffd45046b3991e4f697f9", null],
		"id": 1
	}
	# "#
	# ,
	# r#"
	{
		"id": 1,
		"jsonrpc": "2.0",
		"result": {
			"Ok": {
			"cuckoo_solution": [
				9886309,
				35936712,
				43170402,
				48069549,
				70022151,
				97464262,
				107044653,
				108342481,
				118947913,
				130828808,
				144192311,
				149269998,
				179888206,
				180736988,
				207416734,
				227431174,
				238941623,
				245603454,
				261819503,
				280895459,
				284655965,
				293675096,
				297070583,
				299129598,
				302141405,
				313482158,
				321703003,
				351704938,
				376529742,
				381955038,
				383597880,
				408364901,
				423241240,
				436882285,
				442043438,
				446377997,
				470779425,
				473427731,
				477149621,
				483204863,
				496335498,
				534567776
			],
			"edge_bits": 29,
			"hash": "00000100c54dcb7a9cbb03aaf55da511aca2c98b801ffd45046b3991e4f697f9",
			"height": 374336,
			"kernel_mmr_size": 2210914,
			"kernel_root": "d294e6017b9905b288dc62f6f725c864665391c41da20a18a371e3492c448b88",
			"nonce": 4715085839955132421,
			"output_mmr_size": 4092001,
			"output_root": "12464313f7cd758a7761f65b2837e9b9af62ad4060c97180555bfc7e7e5808fa",
			"prev_root": "e22090fefaece85df1441e62179af097458e2bdcf600f8629b977470db1b6db1",
			"previous": "0000015957d92c9e04c6f3aec8c5b9976f3d25f52ff459c630a01a643af4a88c",
			"range_proof_root": "4fd9a9189e0965aa9cdeb9cf7873ecd9e6586eac1dd9ca3915bc50824a253b02",
			"secondary_scaling": 561,
			"timestamp": "2019-10-03T16:08:11+00:00",
			"total_difficulty": 1133587428693359,
			"total_kernel_offset": "0320b6f8a4a4180ed79ecd67c8059c1d7bd74afe144d225395857386e5822314",
			"version": 2
			}
		}
	}
	# "#
	# );
	```
	*/
	fn get_header(
		&self,
		height: Option<u64>,
		hash: Option<String>,
		commit: Option<String>,
	) -> RpcResult<BlockHeaderPrintable>;

	/**
	Networked version of [Foreign::get_block](struct.Foreign.html#method.get_block).

	# Json rpc example

	```
	# mwc_api::doctest_helper_json_rpc_foreign_assert_response!(
	# r#"
	{
		"jsonrpc": "2.0",
		"method": "get_block",
		"params": [374274, null, null],
		"id": 1
	}
	# "#
	# ,
	# r#"
	{
		"id": 1,
		"jsonrpc": "2.0",
		"result": {
			"Ok": {
			"header": {
				"cuckoo_solution": [
				1263501,
				14648727,
				42430559,
				58137254,
				68666726,
				72784903,
				101936839,
				104273571,
				123886748,
				131179768,
				155443226,
				162493783,
				164784425,
				167313215,
				169806918,
				183041591,
				184403611,
				210351649,
				215159650,
				239995384,
				240935454,
				257742462,
				280820644,
				300143903,
				303146496,
				311804841,
				341039986,
				354918290,
				363508555,
				377618528,
				396693709,
				397417856,
				399875872,
				413238540,
				413767813,
				432697194,
				436903767,
				447257325,
				453337210,
				459401597,
				496068509,
				511300624
				],
				"edge_bits": 29,
				"hash": "000001e16cb374e38c979c353a0aaffbf5b939da7688f69ad99efda6c112ea9b",
				"height": 374274,
				"kernel_root": "e17920c0e456a6feebf19e24a46f510a85f21cb60e81012f843c00fe2c4cad6e",
				"nonce": 4354431877761457166,
				"output_root": "1e9daee31b80c6b83573eacfd3048a4af57c614bd36f9acd5fb50fbd236beb16",
				"prev_root": "9827b8ffab942e264b6ac81f2b487e3de65e411145c514092ce783df9344fa8a",
				"previous": "00001266a73ba6a8032ef8b4d4f5508407ffb1c270c105dac06f4669c17af020",
				"range_proof_root": "3491b8c46a3919df637a636ca72824377f89c4967dcfe4857379a4a82b510069",
				"secondary_scaling": 571,
				"timestamp": "2019-10-03T15:15:35+00:00",
				"total_difficulty": 1133438031814173,
				"total_kernel_offset": "63315ca0be65c9f6ddf2d3306876caf9f458a01d1a0bf50cc4d3c9b699161958",
				"version": 2
			},
			"inputs": [],
			"kernels": [
				{
				"excess": "08761e9cb1eea5bfcf771d1218b5ec802798d6eecaf75faae50ba3a1997aaef009",
				"excess_sig": "971317046c533d21dff3e449cc9380c2be10b0274f70e009aa2453f755239e3299883c09a1785b15a141d89d563cdd59395886c7d63aba9c2b6438575555e2c4",
				"features": "Coinbase",
				"fee": 0,
				"lock_height": 0
				}
			],
			"outputs": [
				{
				"block_height": 374274,
				"commit": "09d33615563ba2d65acc2b295a024337166b9f520122d49730c73e8bfb43017610",
				"merkle_proof": null,
				"mmr_index": 4091742,
				"output_type": "Coinbase",
				"proof": "7adae7bcecf735c70eaa21e8fdce1d3c83d7b593f082fc29e16ff2c64ee5aaa15b682e5583257cf351de457dda8f877f4d8c1492af3aaf25cf5f496fce7ca54a0ef78cc61c4252c490386f3c69132960e9edc811add6415a6026d53d604414a5f4dd330a63fcbb005ba908a45b2fb1950a9529f793405832e57c89a36d3920715bc2d43db16a718ecd19aeb23428b5d3eeb89d73c28272a7f2b39b8923e777d8eb2c5ce9872353ba026dc79fdb093a6538868b4d184215afc29a9f90548f9c32aa663f9197fea1cadbb28d40d35ed79947b4b2b722e30e877a15aa2ecf95896faad173af2e2795b36ce342dfdacf13a2f4f273ab9927371f52913367d1d58246a0c35c8f0d2330fcddb9eec34c277b1cfdaf7639eec2095930b2adef17e0eb94f32e071bf1c607d2ef1757d66647477335188e5afc058c07fe0440a67804fbdd5d35d850391ead3e9c8a3136ae1c42a33d5b01fb2c6ec84a465df3f74358cbc28542036ae4ef3e63046fbd2bce6b12f829ed193fb51ea87790e88f1ea686d943c46714b076fb8c6be7c577bca5b2792e63d5f7b8f6018730b6f9ddaf5758a5fa6a3859d68b317ad4383719211e78f2ca832fd34c6a222a8488e40519179209ad1979f3095b7b7ba7f57e81c371989a4ace465149b0fe576d89473bc596c54cee663fbf78196e7eb31e4d56604c5226e9242a68bda95e1b45473c52f63fe865901839e82079a9935e25fe8d44e339484ba0a62d20857c6b3f15ab5c56b59c7523b63f86fa8977e3f4c35dc8b1c446c48a28947f9d9bd9992763404bcba95f94b45d643f07bb7c352bfad30809c741938b103a44218696206ca1e18f0b10b222d8685cc1ed89d5fdb0c7258b66486e35c0fd560a678864fd64c642b2b689a0c46d1be6b402265b7808cd61a95c2b4a4df280e3f0ec090197fb039d32538d05d3f0a082f5",
				"proof_hash": "cfd97db403c274220bb0dbaf3ecc88e483c0b707d8e6f16dfda37cd4f2c3211c",
				"spent": false
				}
			]
			}
		}
	}
	# "#
	# );
	```
	 */
	fn get_block(
		&self,
		height: Option<u64>,
		hash: Option<String>,
		commit: Option<String>,
	) -> RpcResult<BlockPrintable>;

	/**
	Networked version with all parameters of [Foreign::get_block](struct.Node.html#method.get_block).

	# Json rpc example

	```
	# mwc_api::doctest_helper_json_rpc_foreign_assert_response!(
	# r#"
	{
		"jsonrpc": "2.0",
		"method": "get_block_ex",
		"params": [374274, null, null, true, true],
		"id": 1
	}
	# "#
	# ,
	# r#"
	{
		"id": 1,
		"jsonrpc": "2.0",
		"result": {
			"Ok": {
			"header": {
				"cuckoo_solution": [
				1263501,
				14648727,
				42430559,
				58137254,
				68666726,
				72784903,
				101936839,
				104273571,
				123886748,
				131179768,
				155443226,
				162493783,
				164784425,
				167313215,
				169806918,
				183041591,
				184403611,
				210351649,
				215159650,
				239995384,
				240935454,
				257742462,
				280820644,
				300143903,
				303146496,
				311804841,
				341039986,
				354918290,
				363508555,
				377618528,
				396693709,
				397417856,
				399875872,
				413238540,
				413767813,
				432697194,
				436903767,
				447257325,
				453337210,
				459401597,
				496068509,
				511300624
				],
				"edge_bits": 29,
				"hash": "000001e16cb374e38c979c353a0aaffbf5b939da7688f69ad99efda6c112ea9b",
				"height": 374274,
				"kernel_root": "e17920c0e456a6feebf19e24a46f510a85f21cb60e81012f843c00fe2c4cad6e",
				"nonce": 4354431877761457166,
				"output_root": "1e9daee31b80c6b83573eacfd3048a4af57c614bd36f9acd5fb50fbd236beb16",
				"prev_root": "9827b8ffab942e264b6ac81f2b487e3de65e411145c514092ce783df9344fa8a",
				"previous": "00001266a73ba6a8032ef8b4d4f5508407ffb1c270c105dac06f4669c17af020",
				"range_proof_root": "3491b8c46a3919df637a636ca72824377f89c4967dcfe4857379a4a82b510069",
				"secondary_scaling": 571,
				"timestamp": "2019-10-03T15:15:35+00:00",
				"total_difficulty": 1133438031814173,
				"total_kernel_offset": "63315ca0be65c9f6ddf2d3306876caf9f458a01d1a0bf50cc4d3c9b699161958",
				"version": 2
			},
			"inputs": [],
			"kernels": [
				{
				"excess": "08761e9cb1eea5bfcf771d1218b5ec802798d6eecaf75faae50ba3a1997aaef009",
				"excess_sig": "971317046c533d21dff3e449cc9380c2be10b0274f70e009aa2453f755239e3299883c09a1785b15a141d89d563cdd59395886c7d63aba9c2b6438575555e2c4",
				"features": "Coinbase",
				"fee": 0,
				"lock_height": 0
				}
			],
			"outputs": [
				{
				"block_height": 374274,
				"commit": "09d33615563ba2d65acc2b295a024337166b9f520122d49730c73e8bfb43017610",
				"merkle_proof": "00000000003e6f5e000000000000000f60fe09a7601a519d9be71135404580ad9de0964c70a7619b1731dca2cd8c1ae1dce9f544df671d63ff0e05b58f070cb48e163ca8f44fb4446c9fe1fc9cfef90e4b81e7119e8cf60acb9515363ecaea1ce20d2a8ea2f6f638f79a33a19d0d7b54cfff3daf8d21c243ba4ccd2c0fbda833edfa2506b1b326059d124e0c2e27cda90268e66f2dcc7576efac9ebbb831894d7776c191671c3294c2ca0af23201498a7f5ce98d5440ca24116b40ac98b1c5e38b28c8b560afc4f4684b81ab34f8cf162201040d4779195ba0e4967d1dd8184b579208e9ebebafa2f5004c51f5902a94bf268fd498f0247e8ba1a46efec8d88fa44d5ecb206fbe728ee56c24af36442eba416ea4d06e1ea267309bc2e6f961c57069e2525d17e78748254729d7fdec56720aa85fe6d89b2756a7eeed0a7aa5d13cfb874e3c65576ec8a15d6df17d7d4856653696b10fb9ec205f5e4d1c7a1f3e2dd2994b12eeed93e84776d8dcd8a5d78aecd4f96ae95c0b090d104adf2aa84f0a1fbd8d319fea5476d1a306b2800716e60b00115a5cca678617361c5a89660b4536c56254bc8dd7035d96f05de62b042d16acaeff57c111fdf243b859984063e3fcfdf40c4c4a52889706857a7c3e90e264f30f40cc87bd20e74689f14284bc5ea0a540950dfcc8d33c503477eb1c60",
				"mmr_index": 4091742,
				"output_type": "Coinbase",
				"proof": "7adae7bcecf735c70eaa21e8fdce1d3c83d7b593f082fc29e16ff2c64ee5aaa15b682e5583257cf351de457dda8f877f4d8c1492af3aaf25cf5f496fce7ca54a0ef78cc61c4252c490386f3c69132960e9edc811add6415a6026d53d604414a5f4dd330a63fcbb005ba908a45b2fb1950a9529f793405832e57c89a36d3920715bc2d43db16a718ecd19aeb23428b5d3eeb89d73c28272a7f2b39b8923e777d8eb2c5ce9872353ba026dc79fdb093a6538868b4d184215afc29a9f90548f9c32aa663f9197fea1cadbb28d40d35ed79947b4b2b722e30e877a15aa2ecf95896faad173af2e2795b36ce342dfdacf13a2f4f273ab9927371f52913367d1d58246a0c35c8f0d2330fcddb9eec34c277b1cfdaf7639eec2095930b2adef17e0eb94f32e071bf1c607d2ef1757d66647477335188e5afc058c07fe0440a67804fbdd5d35d850391ead3e9c8a3136ae1c42a33d5b01fb2c6ec84a465df3f74358cbc28542036ae4ef3e63046fbd2bce6b12f829ed193fb51ea87790e88f1ea686d943c46714b076fb8c6be7c577bca5b2792e63d5f7b8f6018730b6f9ddaf5758a5fa6a3859d68b317ad4383719211e78f2ca832fd34c6a222a8488e40519179209ad1979f3095b7b7ba7f57e81c371989a4ace465149b0fe576d89473bc596c54cee663fbf78196e7eb31e4d56604c5226e9242a68bda95e1b45473c52f63fe865901839e82079a9935e25fe8d44e339484ba0a62d20857c6b3f15ab5c56b59c7523b63f86fa8977e3f4c35dc8b1c446c48a28947f9d9bd9992763404bcba95f94b45d643f07bb7c352bfad30809c741938b103a44218696206ca1e18f0b10b222d8685cc1ed89d5fdb0c7258b66486e35c0fd560a678864fd64c642b2b689a0c46d1be6b402265b7808cd61a95c2b4a4df280e3f0ec090197fb039d32538d05d3f0a082f5",
				"proof_hash": "cfd97db403c274220bb0dbaf3ecc88e483c0b707d8e6f16dfda37cd4f2c3211c",
				"spent": false
				}
			]
			}
		}
	}
	# "#
	# );
	```
	*/

	fn get_block_ex(
		&self,
		height: Option<u64>,
		hash: Option<String>,
		commit: Option<String>,
		include_proof: Option<bool>,
		include_merkle_proof: Option<bool>,
	) -> RpcResult<BlockPrintable>;

	/**
	Networked version of [Foreign::get_blocks](struct.Foreign.html#method.get_blocks).

	# Json rpc example

	```
	# mwc_api::doctest_helper_json_rpc_foreign_assert_response!(
	# r#"
	{
		"jsonrpc": "2.0",
		"method": "get_blocks",
		"params": [2299309, 2300309, 2, false],
		"id": 1
	}
	# "#
	# ,
	# r#"
	{
		"id": 1,
		"jsonrpc": "2.0",
		"result": {
			"Ok": {
				"blocks": [
					{
						"header": {
							"cuckoo_solution": [
								20354215,
								100524565,
								169529296,
								259818619,
								261952555,
								265003136,
								290685286,
								307792709,
								329993483,
								331550733,
								478902211,
								707186317,
								717277083,
								742312701,
								763869950,
								785680094,
								791217416,
								1156641404,
								1244452354,
								1277970471,
								1405106926,
								1663783361,
								1701259732,
								1795507572,
								1845900835,
								2060172013,
								2067055232,
								2169213199,
								2191128830,
								2253855427,
								2626425322,
								2678973678,
								2815586448,
								2921010487,
								3042894274,
								3103031603,
								3492595971,
								3603041347,
								3853538391,
								3974438280,
								4199558832,
								4262968379
							],
							"edge_bits": 32,
							"hash": "0004331bb122685f12644e40b163e4557951b2b835ad2493502750ea787af7cc",
							"height": 2299309,
							"kernel_mmr_size": 8568165,
							"kernel_root": "6b4adb9ee193ad043910b5a8c1bac0864ab99f57845101a3b422031bcf5c2ce1",
							"nonce": 4185528505858938389,
							"output_mmr_size": 13524183,
							"output_root": "b642891741b56adaf7762813490d161377d0fbf7b47170d235beef33c25a4d77",
							"prev_root": "a0ba3206b6a8089ef05690d40767c41cc0514eaa5031ebce1960a7cc2edcc211",
							"previous": "000207548609a9007eacd7dfcdc8006252d6b1ad70864ea8ddebe4ca9e82bd74",
							"range_proof_root": "d8cefda00f325fd9a1223454f23276b73d8a1d7c72ec74cdfb9bdf5c77a04dee",
							"secondary_scaling": 0,
							"timestamp": "2023-06-05T20:18:45+00:00",
							"total_difficulty": 2072532663425232,
							"total_kernel_offset": "b0a0c21326532b4a91c18d2355aedca4d8ed68b77db9882feb85da8120b4f533",
							"version": 5
						},
						"inputs": [
							"092b140b1500812ac58ef68c17a2bbf2ec3531bcf0ce4dc32bbf8a29351d1784d7",
							"083b72230921abeacd637dae8505233ab035c20dff1bfdab5ff5bb41b2f5238458"
						],
						"kernels": [
							{
								"excess": "08ab720dc374f099e6726e2dceada508a0331bb1f13b8a4e56afde83ff42f7a351",
								"excess_sig": "6858120e9758d7587e27fd5dc9c26117a2ce0d5a7d871ce805e03eb494bfa1f86a27991865b3ab709064c43692433fd58f008c3bba2c88ad5f95a0c8ff3cf11f",
								"features": "Plain",
								"fee": 23500000,
								"fee_shift": 0,
								"lock_height": 0
							},
							{
								"excess": "08d0a44b22952b03b29e3d88391102c281dcab4763def22cab65ed45e35b9078e8",
								"excess_sig": "32f91d5671e334a87843a8b02c550c9e0fbdfe507ee62417cc123b5078d7884701a42e257357a1bed9dc4a8e07540b1629e9fa95a05c44adb5cb001c8fb777ee",
								"features": "Coinbase",
								"fee": 0,
								"fee_shift": 0,
								"lock_height": 0
							}
						],
						"outputs": [
							{
								"block_height": 2299309,
								"commit": "0857c94df51dd226fa0c5920aae6d73d069603f973b2e06551698c6d39fdc2c192",
								"merkle_proof": null,
								"mmr_index": 13524176,
								"output_type": "Coinbase",
								"proof": null,
								"proof_hash": "0937291a8a3c81cea4421fa0d0b291aacb5d46065cfd93747a15f58d99d781b6",
								"spent": false
							},
							{
								"block_height": 2299309,
								"commit": "08d4681b904695edee6e183cd40564ea0f5589b35d4d386da2eb980a6a92b1b307",
								"merkle_proof": null,
								"mmr_index": 0,
								"output_type": "Transaction",
								"proof": null,
								"proof_hash": "41694ab6dcd9b1664ca28e79c3302144b99a4c1cb45d13c8728604c1d26e37bf",
								"spent": true
							},
							{
								"block_height": 2299309,
								"commit": "08255a260a65fc87cfd924780d896eaadb42468b0fe3ba6adeace378793b5d8172",
								"merkle_proof": null,
								"mmr_index": 13524182,
								"output_type": "Transaction",
								"proof": null,
								"proof_hash": "58c77a5716ec4806dbddac64a83d6e4351b6eeffca391be1b11ec74aac0514dc",
								"spent": false
							}
						]
					},
					{
						"header": {
							"cuckoo_solution": [
								898450,
								353949138,
								440882514,
								500154010,
								555236503,
								615120852,
								740100750,
								754668484,
								1056458121,
								1071299788,
								1130460099,
								1414281857,
								1444894533,
								1481124421,
								1551877341,
								1666859923,
								1682642953,
								1837365586,
								1845508478,
								1872787697,
								2040619654,
								2078971700,
								2104947318,
								2206501084,
								2233951742,
								2360961460,
								2378988856,
								2402500295,
								2438384422,
								2532261092,
								2879360933,
								3011869457,
								3023365279,
								3412207020,
								3509607650,
								3793770861,
								3850043972,
								3873426868,
								3965579806,
								4007877324,
								4090157476,
								4141650723
							],
							"edge_bits": 32,
							"hash": "00006871e1fb8e7dddcc46343d7fbba14d08946c67b4568f3c2e98ec8c554ae9",
							"height": 2299310,
							"kernel_mmr_size": 8568166,
							"kernel_root": "87184dc2f9efa6467ce797191c5d3ef086403d0103ba0b5adc6a71ed203a053c",
							"nonce": 13726392224838330049,
							"output_mmr_size": 13524184,
							"output_root": "9570fbccef29609c5d3c68b07771bf4e7e80d0b139d9bd0215d1e9d1aaaed813",
							"prev_root": "df1c67366b9cdd8deea570534a00a320748899e146288be067c0f402038e6aa0",
							"previous": "0004331bb122685f12644e40b163e4557951b2b835ad2493502750ea787af7cc",
							"range_proof_root": "987d7aff01e201269d4c6b00e885b9ed9c10f47205edd7727e3490aab953ca80",
							"secondary_scaling": 0,
							"timestamp": "2023-06-05T20:19:27+00:00",
							"total_difficulty": 2072532872584027,
							"total_kernel_offset": "b0a0c21326532b4a91c18d2355aedca4d8ed68b77db9882feb85da8120b4f533",
							"version": 5
						},
						"inputs": [],
						"kernels": [
							{
								"excess": "08224a7946a75071b127af45496ddd3fc438db325cc35c3e4b0fdf23ed27703dd8",
								"excess_sig": "d8c81bd8130c30016e38655a32b4c7a1f8fffda34a736dd8cdbcad05d28d09e3708d1f01e21276747eb03f28b9f5a834cb0ef8532330183df2b10d47ae7e68c6",
								"features": "Coinbase",
								"fee": 0,
								"fee_shift": 0,
								"lock_height": 0
							}
						],
						"outputs": [
							{
								"block_height": 2299310,
								"commit": "09997d3c1eff72b7efa7bfb52032d713f5907755838c01a6e178a87a0ac170a279",
								"merkle_proof": null,
								"mmr_index": 13524184,
								"output_type": "Coinbase",
								"proof": null,
								"proof_hash": "6c2c10af5c4b6d2bcf71084c2bd9685ae91427f03a8b78736ab27d6c5bc7e4db",
								"spent": false
							}
						]
					}
				],
				"last_retrieved_height": 2299310
			}
		}
	}
	# "#
	# );
	```
	 */
	fn get_blocks(
		&self,
		start_height: u64,
		end_height: u64,
		max: u64,
		include_proof: Option<bool>,
	) -> RpcResult<BlockListing>;

	/**
	Networked version of [Foreign::get_version](struct.Foreign.html#method.get_version).

	# Json rpc example

	```
	# mwc_api::doctest_helper_json_rpc_foreign_assert_response!(
	# r#"
	{
		"jsonrpc": "2.0",
		"method": "get_version",
		"params": [],
		"id": 1
	}
	# "#
	# ,
	# r#"
	{
		"id": 1,
		"jsonrpc": "2.0",
		"result": {
			"Ok": {
			"node_version": "2.1.0-beta.2",
			"block_header_version": 2
			}
		}
	}
	# "#
	# );
	```
	 */
	fn get_version(&self) -> RpcResult<Version>;

	/**
	Networked version of [Foreign::get_tip](struct.Foreign.html#method.get_tip).

	# Json rpc example

	```
	# mwc_api::doctest_helper_json_rpc_foreign_assert_response!(
	# r#"
	{
		"jsonrpc": "2.0",
		"method": "get_tip",
		"params": [],
		"id": 1
	}
	# "#
	# ,
	# r#"
	{
		"id": 1,
		"jsonrpc": "2.0",
		"result": {
			"Ok": {
			"height": 374350,
			"last_block_pushed": "000000543c69a0306b5463b92939643442a44a6d9be5bef72bea9fc1d718d310",
			"prev_block_to_last": "000001237c6bac162f1add2b122fab6a254b9fcc2c4b4c8c632a8c39855521f1",
			"total_difficulty": 1133621604919005
			}
		}
	}
	# "#
	# );
	```
	 */
	fn get_tip(&self) -> RpcResult<ApiTip>;

	/**
	Networked version of [Foreign::get_kernel](struct.Foreign.html#method.get_kernel).

	# Json rpc example

	```
	# mwc_api::doctest_helper_json_rpc_foreign_assert_response!(
	# r#"
	{
		"jsonrpc": "2.0",
		"method": "get_kernel",
		"params": ["09c868a2fed619580f296e91d2819b6b3ae61ab734bf3d9c3eafa6d9700f00361b", null, null],
		"id": 1
	}
	# "#
	# ,
	# r#"
	{
		"id": 1,
		"jsonrpc": "2.0",
		"result": {
			"Ok": {
			"height": 374557,
			"mmr_index": 2211662,
			"tx_kernel": {
				"excess": "09c868a2fed619580f296e91d2819b6b3ae61ab734bf3d9c3eafa6d9700f00361b",
				"excess_sig": "1720ec1b94aa5d6ba4d567f7446314f9a6d064eea69c5675cc5659f65f290d80b0e9e3a48d818cadba0a4e894bbc6eb6754b56f53813e2ee0b1447969894ca4a",
				"features": "Coinbase"
			}
			}
		}
	}
	# "#
	# );
	```
	 */
	fn get_kernel(
		&self,
		excess: String,
		min_height: Option<u64>,
		max_height: Option<u64>,
	) -> RpcResult<LocatedTxKernel>;

	/**
	Networked version of [Foreign::get_outputs](struct.Foreign.html#method.get_outputs).

	# Json rpc example

	```
	# mwc_api::doctest_helper_json_rpc_foreign_assert_response!(
	# r#"
	{
		"jsonrpc": "2.0",
		"method": "get_outputs",
		"params": [
			[
				"09bab2bdba2e6aed690b5eda11accc13c06723ca5965bb460c5f2383655989af3f",
				"08ecd94ae293863286e99d37f4685f07369bc084ba74d5c59c7f15359a75c84c03"
			],
			true,
			true
		],
		"id": 1
	}
	# "#
	# ,
	# r#"
	{
		"id": 1,
		"jsonrpc": "2.0",
		"result": {
			"Ok": [
			{
				"block_height": 374568,
				"commit": "09bab2bdba2e6aed690b5eda11accc13c06723ca5965bb460c5f2383655989af3f",
				"merkle_proof": null,
				"mmr_index": 4093403,
				"output_type": "Transaction",
				"proof": "e30aa961d6f89361a9a3c60f73e3551f50a3887212e524b5874ac50c1759bb95bc8e588d82dd51d84c7cbaa9abe79e0b8fe902bcfda17276c24d269fbf636aa2016c65a760a02e18338a33e83dec8e51fbfd953ee5b765d97ce39ba0850790d2104812a1d15d5eaa174de548144d3a7d413906d85e22f89065ef727910ee4c573494520c43e36e83dacee8096666aa4033b5e8322e72930c3f8476bb7be9aef0838a2ad6c28f4f5212708bf3e5954fc3971d66b7835383b96406fa65415b64ecd53a747f41d785c3e3615c18dfdbe39a0920fefcf6bc55fe65b4b215b1ad98c80fdafbef6f21ab60596f2d9a3e7bc45d750e807d5eb883dadde1625d4f20af9f1315b8bea08c97fad922afe2000c84c9eb5f96b2a24da7a637f95c1102ecfc1257e19bc4120082f5ee76448c90abd55108256f8341e0f4009cfc3906a598de465467ee1ee072bfd3384e1a0b9039192d1edc33092d7b09d1164c4fc4c378227a391600a8a5d5ba5fe36a2a4eabe0dbae270aefa5a5f2df810cda79211805206ad93ae08689e2675aad025db3499d43f1effc110dfb2f540ccd6eb972c02f98e8151535c099381c8aeb1ea8aad2cfdf952e6ab9d26e74a5611d943d02315e212eb06ce2cd20b4675e6f245e5302cdb8b31d46bb2e718b50ecfad2d440323826570447c2498376c8bad6e4ee97bde41c47f6a20eea406d758c53fb9e8542f114c1a277a6335ad97fdc542c6bbec756dc4a9085c319fe6f0c9e1bb043f01a43c12aa6f4dff8b1220e7f16bc56dee9ccb59fb7c3b7aa6bb33b41c33d8e4b03b6b9cb89491504210dd691b46ffe2862387339d2b62a9dc4c20d629e23eb8b06490c4999433c1b4626fb4d21517072bd8e82511c115ee47bf9a5e40f0a74177f5b573db2e277459877a01b172e026cbb3f76aaf0c61f244584f3a76804dea62175a80d777238",
				"proof_hash": "660d706330fc36f611c50d90cb965fddf750cc91f8891a58b5e39b83a5fc6b46",
				"spent": false
			},
			{
				"block_height": 376151,
				"commit": "08ecd94ae293863286e99d37f4685f07369bc084ba74d5c59c7f15359a75c84c03",
				"merkle_proof": "6b2abbd334c9d75409461fba9c1acd4a8d7bc2ab0bc43143f42388b2a3a87b881505ccf8ffc8737fa6fd4fe412a082d974911bd223eae612d0d1d7ddcc09b5e6079c40b011405b2ccb49ce32473c93aea6d843488d5765fea114d3368d34cd05fcb8c2de3903fbaf39b1f064c809f9f1c0d47959d81a508957040eda55c6dce6dd8c43a79c72faffacfabe1d73055790b6249de2f7c603f186cb109eee58fb1426ea48cb781f88df9acd8996d235fe6bfe60e02aae6e3bfe38ed2599baca1430b3b637072d9bdcdc7644f873728e3cd38eff7124ea848cfad67f8e114cf8595c89a3686a4271cfb2b5098597c315c01d04270ca8f70262af967a947f49adacfa4aad8b6fd196dd0ef4e5cefa132c38c7e5f43db12b3d74f0a8d83c3404e73c6b25a12bff70a8ef4526c89b1558810bb744ede53f8c4cc8cc2555e953637722adb41ea5752281cf1f75599f7e59b17f11f5f9ce4f6b2da4141a3398f51d8b834cdc8b00f61915a41d200572a10bb2102cbae7e94aa7ced3c388dcd58282932c99a8fa66f6fc511ff3e8c60d442bbdb49cca1166328ca8c9bbc97d024570b4cc1ca6c7dba3db223e9e27fd9345b94d3cf10e2b54915b87c57e32965bc2db1b1f956d1962812738ca9b2c93fd7825adf4dffddc97aa85ca0f3f412f02d30678a816d2efbfb6778305fd5e610b6e8af30030bc059880c337bfde326b392d5dcd7c36cb0076fbccc7099b94f1f03bdb525d6e3818b6d50b93ced802957a4b03892c71b6679052bd35e92ceea71a96b22b2ed2c129755f0c74fa172f43da2790f3132a7e57e408d2fc5f1126b088cd0398e6dedcb237242e6720e12e8d7a5a1e196eda6241cfee1cc85e9d20af67f3f9bdf91160516ebcd0b8da6bb7b12229e1112b22c9f1aaef1d75441465cfee2ac1c47b5255514316ed4637e192b00ff28491168f2f2b00",
				"mmr_index": 4107711,
				"output_type": "Coinbase",
				"proof": "7083884b5f64e4e61fb910d2c3c603f7c94490716d95e7144b4c927d0ca6ccc0e069cc285e25f38ee90c402ef26005cad2b4073eeba17f0ae3ea2b87095106ef00634f321d8a49c2feaad485bc9ee552564a6a883c99886d0d3a85af3490d718f5a5cbc70f9dcc9bf5d987fb6072132a4c247d4bbd4af927532a887b1e4250b7277771f6b82f43f4fb5a48089ed58e7d3190a19197e07acfed650f8b2cd5f103e994fb3d3735c5727f06f302bd1f182586297dd57a7951ff296bdf6106704abedc39db77f1293effaa7496a77d19420a6208bc1c589b33dad9540cb6180cccf5e085006b01309419f931e54531d770e5fe00eca584072692a7e4883fd65ed4a7c460665608ab96bf0c7d564fe96a341f14066db413a6fddc359eb11f6f962aca70ca1414c35d7941ce06b77d0a0606081b78d5e64a4501f8e8eba9f0e0889042bc54b4cbfd71087a95af63e0306dba214084d4860b0ce66dc80af44224e5a6fef55800650b05cf1639f81bfdc30950f3634d1fd4375d50c22c7f13f3dfb690e5f155a535aff041b7f800bfe74c60f606e8ab47df60754a0e08221c2a50abe643bb086433afd040a7e6290d1d00b3fe657be3bb05c67f90eb183c2acb53c81e1ca15cd8d35fe9d7d52d8f455398e905bdc77ffb211697d477af25704cf9896e8ce797f4fed03e2ba1615e3ad5646eecaa698470f99437d01d5193f041201502763e8bde51e6dc830b5c676d05c8f7f87c4972c578b8d9d5922ba29f6e4a89a123311d02b5ac44a7d5307f7ed5e4e66aaf749afc76c6fc1114445d6fafeea816a0f985eeacdbe9e6d32a8514ca4aaf7faad4e9d43cde55327ac84bac4d70a9319840e136e713aa31d639e43302f3c71a79f08f4e5c9a19a48d4b46403734cd8f3cc9b67bc26ea8e2a01e63a6f5be6e044e8ed5db5f26d15d25de75f672a79315c5e2407e",
				"proof_hash": "7cf77fdaecef6c6fc01edca744c1521581f854a9bac0153971edbb1618fc36ad",
				"spent": false
			},
			{
				"block_height": 376154,
				"commit": "095c12db5e57e4a1ead0870219bda4ebfb1419f6ab1501386b9dd8dc9811a8c5ff",
				"merkle_proof": "00000000003eadc6000000000000000e13c509a17cbb0d81634215cd2482ab6d9eb58b332fcbe6b2c4fa458a63d3cb0dfe3614ebe6e52657870df225d132179fa1ea0fdc2105f0e51d03bc3765a9cd059c60d434a7cae0a3d669b37588c25410f57405c841312cfa50cf514678877a3f4ce8bd3e57723ba75a2b7d61027b2088fbabebdb7336b97ea88b00a7e809a6245def980eba18d987601f4cbd6c3cc9f12a5684fe7a1bc2565a9f8ab63c2db1afa8304f5e23d4754cd97f29c8b06dcb3de4f6d3a83079676b6e9941afe5553a7195384b564ecd6d37522cb5e452cc930d2b549af22698a8fd9bf6cad05a06b09e3f6e672b94e82c0255394b5c187ab76fda653a2491378997ba3d49f9d9c34ca93bc627fe5d98b327c03d429b5473f62672e9d73c4eafd9cb8f62e5158a1ec7eb56653696b10fb9ec205f5e4d1c7a1f3e2dd2994b12eeed93e84776d8dcd8a5d78aecd4f96ae95c0b090d104adf2aa84f0a1fbd8d319fea5476d1a306b2800716e60b00115a5cca678617361c5a89660b4536c56254bc8dd7035d96f05de62b042d16acaeff57c111fdf243b859984063e3fcfdf40c4c4a52889706857a7c3e90e264f30f40cc87bd20e74689f14284bc5ea0a540950dfcc8d33c503477eb1c60",
				"mmr_index": 4107717,
				"output_type": "Coinbase",
				"proof": "073593bc475478f1e4b648ab261df3b0a6e5a58a617176dd0c8f5e0e1d58b012b40eb9b341d16ee22baf3645ea37705895e731dee5c220b58b0f780d781806a10dfa33e870d0494fba18aaa8a7a709bfb3ddf9eb3e4e75a525b382df68dc6f710275cdffb623373c47c1310ae63479826f435ca4520fdc13bb0d995b7d9a10a7587d61bd4a51c9e32c87f3eb6b0f862cdff19a9ac6cb04d6f7fafb8e94508a851dcf5dc6acea4271bb40117a45319da5522b966091b089698f4f940842458b5b49e212d846be35e0c2b98a00ac3d0b7ceaf081272dbed8abd84fe8f26d57bac1340e8184602436ed8c4470ef9dc214df3405de0e71703abec4456b15e122a94706852bb476213ceadf00529d00d8d3b16dc57f4e4a9a86dacfa719e00366728de42f3f830e73f6113f1e391fab07eba1b40f6466203b0ce14701230e934f6138c575660a03dbb0e59d7295df3115a4fc0909a5520d74657b319fc83481079ad6c13400175e39fa2b86071ba563ce8836320713ef8f55d4e90bee3f57df96c7aef0f2e896f57192fae9675471cd9751bcaf2b15e5a65a9733a6f7f9b8147b8f6e8dac51d056018d411fd252225cf88e56f143143f49e8a0d2e43c10de0442dbc84966817532b1256b6769db987526790a389c371a1fe7a36eacffef82877b4db7a9b5e58722ffbd0fc4fdbd7624365ee326bb8b1e60b999f513715b30f37ef6116eabf53b3524b46c33a1fac49205b39e24aa388d823269c1fc43c3599a06b69433a0a47a03bd871321afb7846a6dbfd5891bd84f89c556231745c929d08445f66f332857bfda1c4f86ae58a01007b7303f870ac24e0ba72d84c0ef4903ac2ff777e2c2dcb4d8e303c74e0c8a559686b4d4c25024ee97601787d4e5a97224af41e5d35d91744292f5a41f64d4e1cae77bebebd77a473f3b54e86f7221aac230942f0468",
				"proof_hash": "5dd69c083e2c0fd797a499bbafedee0728849afa3476034280ecadf6eb4bffc2",
				"spent": false
			},
			{
				"block_height": 376153,
				"commit": "0948cb346b7affe004a6f84fa4b5b44995830f1c332b03537df4c258d51d1afb50",
				"merkle_proof": "00000000003eadc4000000000000000dfe3614ebe6e52657870df225d132179fa1ea0fdc2105f0e51d03bc3765a9cd059c60d434a7cae0a3d669b37588c25410f57405c841312cfa50cf514678877a3f4ce8bd3e57723ba75a2b7d61027b2088fbabebdb7336b97ea88b00a7e809a6245def980eba18d987601f4cbd6c3cc9f12a5684fe7a1bc2565a9f8ab63c2db1afa8304f5e23d4754cd97f29c8b06dcb3de4f6d3a83079676b6e9941afe5553a7195384b564ecd6d37522cb5e452cc930d2b549af22698a8fd9bf6cad05a06b09e3f6e672b94e82c0255394b5c187ab76fda653a2491378997ba3d49f9d9c34ca93bc627fe5d98b327c03d429b5473f62672e9d73c4eafd9cb8f62e5158a1ec7eb56653696b10fb9ec205f5e4d1c7a1f3e2dd2994b12eeed93e84776d8dcd8a5d78aecd4f96ae95c0b090d104adf2aa84f0a1fbd8d319fea5476d1a306b2800716e60b00115a5cca678617361c5a89660b4536c56254bc8dd7035d96f05de62b042d16acaeff57c111fdf243b859984063e3fcfdf40c4c4a52889706857a7c3e90e264f30f40cc87bd20e74689f14284bc5ea0a540950dfcc8d33c503477eb1c60",
				"mmr_index": 4107716,
				"output_type": "Coinbase",
				"proof": "72950da23ad7f0d0381e2f788bf0ac6b6bcb17aaccf0373534122a95714d2d0dbf6a24822b4aab0711a595c80bc36122957111c39292f2a36a973252fb88cbda0b1d61ea8ea84f5171a61f751cac97332637b7cf74cc73144b912ba700dedaa60895f06e947f1e42a8c79d70f924f45fdcb6df5d30289f36ff77d0ae368df5775a739b7a25cbfb63f0cdbdc167b046067c2a021fe0950c7b67515b185b9e4a00ce63b795d49ae184fe5cc726d72fc05d717c4fb55dd5f65967dc282d3c47cb6f8a92cb696e5a1d8cca21214bc766e3de6271791cebf646cda97ae77035da16606f3397f71e103137358c97b9943c3e15403184f61230bd0e3954c7681a0891aa7a0cc32e82d830fb7d8759a04d1da7058630a853508df095142f22158c28bd5e3f2477ad6c8990e63d0377a0fa3d588b6584453778eb38cbaec8a33c1d3772c97a826d4a2f6953c35342993b04567e9fea6fc64fb714653f934faa1a8f635d39eb2903de4bed960a3df07dce7c2e3ff517bbc15f467d0190a579bc07b0f1a910b23269d794835bbb34e8318dcc4fd4159f8f03faa77842d445cf61af9e33caf46aa5fae0812a6476a09c0757e929271a96a245701ab14c1fdd836b92b7e763afa623017f68f1bc4eb716ce735820a1311b743dd8d5c6bb275a2e4e7d2eff8f45417b60cc937086c3e7fd3b612ae064d7237eb6a7bd1a39d8575fac312068fa060bc1ceac4df0754601edaf04ecb1b89c0661ea01a593c3763e456bebbd8487edc0ff3bc6f203965cd92b1706070c59a3795f9dee23087cea0aaec015f1b7bfe4df81818d7a37af781ca7b757ace2fa489f85215ecb85976b1c74c7f1df6d834a8bc63e887407ef6e233c55ea040bc5f2471e99ebc92f2283ff592ff751d9226bd105e68e187c91ecb236c9fa4fb060ae4d706c571ac2123da1debd12737d98be118578",
				"proof_hash": "0ce421970d13fe9b3981e308c5d0b549982cdda9f69918289cd95ffcd09e0fc2",
				"spent": false
			}
			]
		}
	}
	# "#
	# );
	```
	 */
	fn get_outputs(
		&self,
		commits: Vec<String>,
		include_proof: Option<bool>,
		include_merkle_proof: Option<bool>,
	) -> RpcResult<Vec<OutputPrintable>>;

	/**
	Networked version of [Foreign::get_unspent_outputs](struct.Foreign.html#method.get_unspent_outputs).

	# Json rpc example

	```
	# mwc_api::doctest_helper_json_rpc_foreign_assert_response!(
	# r#"
	{
		"jsonrpc": "2.0",
		"method": "get_unspent_outputs",
		"params": [1, null, 2, true],
		"id": 1
	}
	# "#
	# ,
	# r#"
	{
		"id": 1,
		"jsonrpc": "2.0",
		"result": {
			"Ok": {
			"highest_index": 2078061,
			"last_retrieved_index": 30,
			"outputs": [
				{
				"block_height": 1,
				"commit": "08b7e57c448db5ef25aa119dde2312c64d7ff1b890c416c6dda5ec73cbfed2edea",
				"merkle_proof": null,
				"mmr_index": 1,
				"output_type": "Coinbase",
				"proof": "9330ad8cde205f317c6537eca96b866293a0489615a9a277b4d3a597c873544c82474932b641e06ac8719604ee52e895e8cd4621b6bfb85780cd9becce14d0700b83a664db2f52a26c425fd777ad88944cdfff38043a2793ed4d9aa67e36cbfd5585579fc69dda930418af5eaf603654f6f751258d2dfc8c2113c171e130f31ec1e6cce2a718e435298fce5d64ffe1bd3464fd7c87cfa92093855be034bfe4439e928bd92ad77fd0a0e00355ee1d1a9ceb1ed0c408dcfdba8c583e7598dc700aaa9f91432097259a405f5b7315a2f7658861e3349bb0dc8bf883726a215f0149ded6613e5ac0670c0c5202247d7c27c8a7d03bdb03c9cf5455463f9b42cf87403e31f8383cc4f49a34c62ae459f5801a9eed4f0ee3dfd5f55b7011c0cae393c474abd6f8c7965b9b5fff3104dd4e39542077c0c8dd2f8ffceb6bb598512d90506d0a7184f20f1498cf458787f23284b54888c9be416d103f760406357a16b6d841a303d5c95b6b474d2d7f0fea0a2a76c897dd2110e9303f54684169421147684c6f1819c33cef3f38ec995a508450c02cd1872f8065fdee723109c18b1dd2ddde75825546ecf0df0793c353b20c946cd64122cea8c116f432336899a16ad24a2aafcb8f900e09a1147135fcf2a54cbf81db308a47a08a49c77c130e5dc5e661cd55a5cc69e607055a5b08111bf61a62ea5778f85119043633f1cab8c756d756c5a34851024ac311a596b1cd919bbca43226f0ba057f6b57de2f6955b0823c3826de7f6096c1c1b6b9b8e4063e1645c0bff32f80561aaa959d97120fbc2ecd9d2be28bd0c17811dc59a88049f6d8952ee9a0a0207693c89ca3ad1197e9bfdfc03be9d845aea8d663969217e3b494cee9e652bc9f8713e2fd5cb1843848f46c3a6ab024d0e3d57ca45454cdbda414adaa835fa147deb4ffb7129cf3a8d86726a0144794",
				"proof_hash": "6c301688d9186c3a99444f827bdfe3b858fe87fc314737a4dc1155d9884491d2",
				"spent": false
				},
				{
				"block_height": 29,
				"commit": "09bab1ddad0f6fec1aedcd3830c5c647515ad543929e722344e4a8d390b6fdd51b",
				"merkle_proof": null,
				"mmr_index": 55,
				"output_type": "Coinbase",
				"proof": "4a5f858d4311bdd902f4446682f27f64be376283b1171060fd2ad33d85350fee13c25a030874d6308d2b325995a3fe545eb1d85ba66e2ba002b794edfdeacb3f0fd2a690b9a78137771b3633aaef2a77f62fbe4d6b4b373c4bdb7e5f58cfae361a3b4c2e4420cc0d38465b2444e01b50e57c6ebfc2afd6dda9017e54585638bddef17d181d1fd7064d975d8bb1dcfd96c89486aed4680b4d39294a141581d1f51c1acfbb80e2ffc40f8499cdc43be04cacda1e34dd6592edfc500229aa70db1c2869f974cfe9aee0cab696c198624de8ecdaf5ae481a1e46fe79fe983209459b89492f2b24416c368394c43c60c33d0fdd1792f0a58d11763e7c8b89d27da25109db346e4d7b62935d182b45dfb659829c55922350e6f7e3452d9311e527ec5b561f4d043cef865f683fce1ce2d410d414f5bcee63c4bbc00964b0fa757bdfd68158e22c1068d871a45759fbd527883c0451db6f36b15139864b6177a78ad64d326e0152914e5313a97ed7b685e5089f2758bf072c804560306bd944831f067c3413ded09330fd788f353e4ee875d3c9303dd4ec0dda9d55b4a27d7748b3247fe85cf3d26b7004e6e3379041fad136fccdacd02b06456a50ad40a3259842c0794f2d59dbd8fa6b4af065b38c388d76b82136b633b06779e4eb05b5b62ec37cdc2986327639bafa8651318f4c00c066e6f45504ec9a96874d5510b519f434a1a88175d51f86e8ee36ae18d107cfaf83e60b2e62fff032c7539be66d776e3a52c5f9b0ee6fe08820d65cd75d35c793e5ab3914adf5a97b7dba75e90d4a4c9aa844e2f1e9464cd5fc4923b475defca4e3b03e1b33353ff91ac1084712cf4445e329ffdbe1e2da16ae71dee0e914b546fdc0db9b0fcde80822ee716e9f2eec90db7aa4417d53a1266e1e8383e20c9a9548bae35c2a8e1293a49e7afbd8011a9e66e79ed6be",
				"proof_hash": "a64ed774d824dc55123c6c5ba46d84bac15b6ead8cb60200836c2a0e74506ab0",
				"spent": false
				}
			]
			}
		}
	}
	# "#
	# );
	```
	 */
	fn get_unspent_outputs(
		&self,
		start_index: u64,
		end_index: Option<u64>,
		max: u64,
		include_proof: Option<bool>,
	) -> RpcResult<OutputListing>;

	/**
	Networked version of [Foreign::get_pmmr_indices](struct.Foreign.html#method.get_pmmr_indices).

	# Json rpc example

	```
	# mwc_api::doctest_helper_json_rpc_foreign_assert_response!(
	# r#"
	{
		"jsonrpc": "2.0",
		"method": "get_pmmr_indices",
		"params": [0, 100],
		"id": 1
	}
	# "#
	# ,
	# r#"
	{
		"id": 1,
		"jsonrpc": "2.0",
		  "result": {
			"Ok": {
				  "highest_index": 398,
				  "last_retrieved_index": 2,
				  "outputs": []
			}
		}
	}
	# "#
	# );
	```
	 */
	fn get_pmmr_indices(
		&self,
		start_block_height: u64,
		end_block_height: Option<u64>,
	) -> RpcResult<OutputListing>;

	/**
	Networked version of [Foreign::get_pool_size](struct.Foreign.html#method.get_pool_size).

	# Json rpc example

	```
	# mwc_api::doctest_helper_json_rpc_foreign_assert_response!(
	# r#"
	{
		"jsonrpc": "2.0",
		"method": "get_connected_peers",
		"params": [],
		"id": 1
	}
	# "#
	# ,
	# r#"
	{
		"id": 1,
		"jsonrpc": "2.0",
		"result": {
			"Ok": []
		}
	}
	# "#
	# );
	```
	 */
	fn get_connected_peers(&self) -> RpcResult<Vec<PeerInfoDisplayLegacy>>;

	/**
	Networked version of [Foreign::get_process_status](struct.Foreign.html#method.get_process_status).
	 */
	fn get_process_status(&self) -> RpcResult<ProcessStatus>;

	/**
	Networked version of [Foreign::get_pool_size](struct.Foreign.html#method.get_pool_size).

	# Json rpc example

	```
	# mwc_api::doctest_helper_json_rpc_foreign_assert_response!(
	# r#"
	{
		"jsonrpc": "2.0",
		"method": "get_pool_size",
		"params": [],
		"id": 1
	}
	# "#
	# ,
	# r#"
	{
		"id": 1,
		"jsonrpc": "2.0",
		"result": {
			"Ok": 1
		}
	}
	# "#
	# );
	```
	 */
	fn get_pool_size(&self) -> RpcResult<usize>;

	/**
	Networked version of [Foreign::get_unconfirmed_transactions](struct.Foreign.html#method.get_unconfirmed_transactions).
	Returns up to 1,000 unconfirmed transactions from the transaction pool.

	# Json rpc example

	```
	# mwc_api::doctest_helper_json_rpc_foreign_assert_response!(
	# r#"
	{
		"jsonrpc": "2.0",
		"method": "get_unconfirmed_transactions",
		"params": [],
		"id": 1
	}
	# "#
	# ,
	# r#"
	{
		"id": 1,
		"jsonrpc": "2.0",
		"result": {
			"Ok": [
				{
				"body": {
					"inputs": [
					{
						"commit": "0992ce1827ec349e9f339ce183ffd01db39bf43999799d8191bfc267a58f0a715c",
						"features": "Coinbase"
					},
					{
						"commit": "0943a3c4ee4a22a5b086c26f8e6dc534204dafde0cf4c07e0c468d224dd79127ec",
						"features": "Plain"
					}
					],
					"kernels": [
					{
						"excess": "083c49eaaf6380d44596f52cce4cf278cfac6dd34fbef73981002d8f1e8ee8abe4",
						"excess_sig": "3f011e7e288231d67f42cb4f6416c4720e6170d5e3c805a52d33aa4521328f9be0303be654bc8ddcd3111aadc27c848b9cf07e0a70885ef79be70b7bb70f8c75",
						"features": {
						"Plain": {
							"fee": 7000000
						}
						}
					}
					],
					"outputs": [
					{
						"commit": "0873fafd4a0e4f365939e24c68eeb18aafc6674ca244a364dcdbfa8fa525e7bae1",
						"features": "Plain",
						"proof": "4b675be40672d5965c43d9f03880560a8ac784ee3de8768e28c236a4bc43b8c3d4bc83dee00d2b96530af9607c3b91d9a828f0234bf2aaf7e7c0e9cf936db69c04ca1b267668fbdb2f08ce05c8b119c9d886ceaafb4634b7fae7ea01966ad825dddc9ffab8093155d9c5d268160b86fcad95f4f5e66bf46ff642a51629dbdfd7bba7936846915b925d547337a1b95c33030fad4178468825936242e631797aa3a8f0a5ae0d23040938622648c8432fc247a902abad27e383affb4ec518e4f6f55f55e264bc0f99957be203cfb26d4b8e561fb36da55a50b6ef5861134c484556d701133e1dceda5ea53e731184e0a11f33d06e13ca37d03d39dd047170580534b049862fcd6c73decc7c0af45a267ed148fe6ef2cc375ffebfa8187d2fa0a134428a036d2ec1f65d3ce036b955730fc1ee43b23b574bae2b58b7adfa2a7a45cdec393d9b658857c911560aa3c44cf4435a99d68f3dbc81c82ea43e426ef0198148a90336ee72472aab5f7feea1df93ec830fe5ec642c93c1046dec955df361bfdc3ab74477f847a1b72e8735ef65a8a6d1680745c0152bfb5cbb2a4b4671491a253a1a09d5a07d55f4872c9f0a3d25e07b257926629d5bb96aed96f5debab02503eb0ac45033323cc5a46c8e5d4469ee9f3dd618a20d54d6f5740c010fe5a0fe853efeb253a6df196bd24469ac51c1be8ba84737cecdb5ab73d7c52570d2273621fb69bd7ed985bbc6999dbd2d6fd2687ae44a391d604ff232cc6b3fbedd5d1cd0cd8c658c5d56069b5a5099cc5c9f48bbf7d7e83b4f9a7bdef6eabd164c8395468f818e8cd8c1c800bc3adfd66dbcb247d1bda5a7af38c288c0beb8e0d9160bf67500094530a0f8be52e97b5c2114f5a4a333a11c7f37f4c47a437422455d8cbcfa770cdc85ec55accf48cf14550b07f1346a02fccdf280fcb24c1fb38751d889a17e"
					},
					{
						"commit": "08de9e42d361cabd99e566c67f7f8599c7e6985cd285a841277f1aeb89ad6c8fe3",
						"features": "Plain",
						"proof": "5eb7afa00e9681e3b6425fb4256c96905303505787d6a065e88a50154410b9a371b0f879d3f97cfa00425e9c8266e180188656acdbb46cacfdfb159fb135c5eb03b08be3c231c4b21df777da2e2afe8d30db91e602dc4ceed71aeb1b45a0266cfeadc4acbf9fdf7a67f67408fbbea7bf14182bc407373d243c6875373b655695604deb575369a9b28274885601b338882219c7f508aa2a0ae1d02736af2249327145f1d3d00093f9587f0e0b408692700fac0f2a048c329e81cabaa4b997dd88923fe97420125f394e21b4835e36cce9de383d9e223df1b5a6ba6f48ffeac315991189dc2716cc7ec07f6ccc8062344d5ed4fcaddf9070f44f0c59ffe8160d1f6fdfe42b40066f51e687d38b6b5255771800ac060bd8034cd68d14eee1b2f43b6d7bf20d71549ea9a50006dd30b9a795e785385801546eb9a83721a09fc34d3b69d4ccdc0ff0fb74d224048aeb66ecff5515296cadd57f42e0717cbba7c70719a10c007db4520e868efe98a51001b67952d7bda3174195a3d76b93ee4dac60137a38b2e8309cad13ef1cfb6c467f1969385e5b334b52f4fd55da440e036d2a428e9f3be905d79f717c169060468acc6d469636fed098b1aba5cd055a120314bcab55d5b8b6889321edf373517e93ef67fbe74557ec6c0211265efefa25a34ac267cf1db891c47163bfed20d2b535abfe60390c2844dcef5f0aad5fa7f1db9f726d7f223c025861069603936a22377707cdd3915e762e7061132124c716212b0e91bb7fc5d7816366f5d169d93fe75669a6ba19057bb2450958aa6f5ada09042570f46215af5a41b623d140be574b7a8c9ab24ea48da416dbe6ec0fa3b889206fb804df8d69805ceb80f1e9d4e8b664b3939491cba946d87585c830e3dab0638fa279b5e911642f18452e2731764aa62f92bbcf194c97f344c90c1931fd2c3af4bcf6b0"
					}
					]
				},
				"offset": "0eb2c2669ce918675c72697891e5527bd13da5a499396381409219b8bbbd8129"
				}
			]
		}
	}
	# "#
	# );
	```
	 */
	fn get_unconfirmed_transactions(&self) -> RpcResult<Vec<Transaction>>;

	/**
	Networked version of [Foreign::push_transaction](struct.Foreign.html#method.push_transaction).

	This method reports success once the transaction is accepted into the local
	transaction pool. Relay through the network adapter is best-effort; adapter
	failures after local acceptance are logged and are not returned to the caller.

	# Json rpc example

	```
	# mwc_api::doctest_helper_json_rpc_foreign_assert_response!(
	# r#"
	{
		"jsonrpc": "2.0",
		"method": "push_transaction",
		"params": [ {
		"body": {
				"inputs": [
				{
					"commit": "0904cbd34d0745eb00ffc3e95c9f4746738794d00268e243e9b57163a73b384102",
					"features": "Coinbase"
				}
				],
				"kernels": [
				{
					"excess": "08385257d22f1b8a758903f78ae12545245d620cffc50e7ee7bc852c5815513dc7",
					"excess_sig": "e001a7349fd40d4a9dfc1df275d30906fb3b304f8c7892a20ed5c9b10923c871cbabedcf322511a9ce56f10113b48855441f681280133e121b25ea1ff7efad9e",
					"features": {
					"Plain": {
						"fee": 8000000
					}
					}
				}
				],
				"outputs": [
				{
					"commit": "087c3ca7419751e96cdae4908bb8a92fc2826f2ad36690420b905d51beb7409ca0",
					"features": "Plain",
					"proof": "379ae236937883c2e1e613fb30f1b18d2a44d4173360e94bcd07862aafaf81b3aaa1154d67287cc03efde0d3981c6da8a18e2e426f5c30afc0f2e3a75012448402d8d56df52b87f4815575a56d4da174f8187e4faae64bf883b249ceed694271f84ef62a3711d36c997dff7a11111419011e36e3a070b7552415a55faaa3999f99439edccdfe5313277147fdb42be1798442bb225c2b546f5347920584b365aa81a0365b4a706c97c89617b0e6218d2c9bc15805caab27c438ed06340cc4f8dc7bfca0e9d38864c88bb0c834372f6b662b9159134f3f8ec9b8a87878739a7e516b97419ac29e1d4a2b250321470a9a6b98d07065bb7e79afc25a5ab6fc47108f53223078a64502bd4af1a109641447dab82741ebe3fbdbd803ee7a42fe2554e78fa86bd1d1e6e3b913118e9419b0be6f976b2404447d943b5f1bac19a5809fd6834797945a62d21b1ecb6ddebbc5ef94ca9e704d033bd64afde67bd3e06e2cca3bb10190188afc0af80b48dd862b86753d8b4af314763324deb1c97cf020cb87285a47cd28874bb91c6cdf858965e8b9daafbcbc1b4817d334a97d7e25e01b2d072d8dcc6418e3dc7b8e7712632f939238e65ed0731c7af02d55a8884cd8f7f88dc0f63a21955a7364562532f5716c89e14f8f23ad78f6fe2f1649e13ea8f8185f3ee63cc174684d1ef8d8c33fb25bc802f8e05e53fe200b1ea5231f588a020942e6fd7eec67301700088dae8816c16a337120063c21e1604e009df932032812f88be6473af13f802b42d8ad6fc14230fbe13ede178319a7b6540656234ec1f2fcfa70f6faa9c4b6b8150b81fe0fdc273a9bb385d766a02041a5c3f58471d42059c17d84d13ad592aa0ccf337970e7eef06f306b13288795123c9c005b815d848f359b23450656b310f09cda9ad4b7b6931805d47dcd10a8745d834a984e2055168ac3"
				},
				{
					"commit": "09a7b2c1d4b346c4ebe9c6c979e32e7740446624d5439d9d7abb82166c2545e5be",
					"features": "Plain",
					"proof": "5fb0ee4093a153e2ed173207dbfa02b4d185f1f313ea4cbf222558819074543f19e9bcdb595a23d4ee971aafcc614b6d2774e22cee6627bc4388297fe6ebf03e0d422f3eb8003cc8516417a6b32eb22f87e1745e0ae5bf1733f2ea253399719b1ef0067934dc548c58729604d24a44040165b32d05e82c9efc9a1f30151dd73ce893ae94709ec2fe5d0f409bb54a86604f0e92915b4f93e7adde823eccf87830ae91d71a7b99967dbcc8531fee44c20c24fb6fe2a34fe86ba5da3a9235cbcdcde033ead57d65c03903a9c9ed877bf0fab9f26d08552c64ea668d5408c84b74bc3ac8335aaaa04ebcf523d36d2207fb8770e976b6fde7d04e2148de5a4169c60b1958bb840b79a8c8f356e1f1fadc35a5a7e276fcd67c354cde546548c9bf788981f38edf5a406977826aa4524004e770b3d3cd6b26f0dc99729ffd9929fa4509b145ef0c3e4293e71b964da731a47cc9f082350acf32afb64b3b12f8383c8f2cc9880131a80ea957b2908c92f21d2db7aa5d67bafb11eb07674e52b920e67a86259dd9c5dcdd18bad182fd85ec4b659c47ea2e2e8a89c57e4d2cde87958fc2ab932e169f6805d2fb14549ac93807bc426eb4cf6d29ff6a4cf22e35dbb27f04211b06b65173501c17a3bb3ff0eecc9bb05dca23379abe457ca3010ebea69e1a2f7f3ed6531bf766007cdd1ac7d6c762785fb56f36194cc2ccaee76a499a7383288e84981b103d76cbe007f66c913eacb277746e78ae08627b279ac1f9a43ab284d8a3b32c6edcd2ea99e8ea836b31a1e2582be6c41f2282cf5fc7bdb95e4b412a5eeccad29670197873a888a100c4b2704ce75137fc997a5632d81001f9b57300a9bf99edd857065be83f835e4c49d852165ba18e1c96316c153459a913773d5d86ddc26c5cd1fff38a8fbb62506b0aef6076382674c0fa95a50a03b0c3df0a688a2cbf"
				}
				]
			},
			"offset": "0ec14d3875ad5a366418256fe65bad2a4d4ff1914e1b9488db72dd355138ca3a"
			},
			true
		],
		"id": 1
	}
	# "#
	# ,
	# r#"
	{
		"id": 1,
		"jsonrpc": "2.0",
		"result": {
			"Ok": null
		}
	}
	# "#
	# );
	```
	 */
	fn push_transaction(&self, tx: Transaction, fluff: Option<bool>) -> RpcResult<()>;

	/**
	Check ordered unsigned transactions against a current body-chain snapshot and
	the node's local public-pool view without publication.
	Signatures and rangeproofs are not supplied. `expected_tip` may be the current
	body-chain tip or an ancestor; `checked_tip` identifies the body-chain state checked.

	Public-pool checks are intentionally best-effort: the local pool may lack
	parents or still await reconciliation with `checked_tip`. A missing parent
	can cause rejection, while a stale parent can temporarily let a child's
	checks pass. Preflight does not wait for reconciliation or revalidate pool
	ancestors. Normal transaction admission performs its own validation.

	Supply `transactions` in parent-before-child order. Each result has the same
	position as its transaction. Only complete parents that pass every check can
	provide outputs to later children; duplicate spends within the request fail.

	Wallets should sort each transaction's inputs and outputs before sending it.
	Public-pool duplicate detection compares them in order. Sort inputs by the
	v2 input hash (features and commitment) and outputs by the output identifier
	hash. A different order can make a transaction conflict with itself.

	Each transaction carries `is_complete`. With `false`, only supplied components
	are checked and `balance_checked` is false. Complete transactions require
	inputs, outputs, kernel excesses and the transaction offset for balance checks.

	`allow_future_height` defaults to false. Set it on a future refund to validate
	its current inputs, outputs, balance and fees without requiring its absolute
	timelock to have elapsed. Success reports `valid_from_height`, including any
	supplied parent's timelock. Coinbase maturity and other current-state checks
	still apply. This is no guarantee of future input availability or admission.

	# Successful partial validation

	Here the output commitment is unused and the supplied anchor is an ancestor
	of the current tip. The response reports the newer tip without rejecting it.

	```
	# mwc_api::doctest_helper_json_rpc_foreign_assert_response!(
	# r#"
	{
		"jsonrpc": "2.0",
		"method": "testmempoolaccept",
		"params": [
			{
				"transactions": [
					{
						"is_complete": false,
						"inputs": [],
						"outputs": [
							{
								"commitment": "087c3ca7419751e96cdae4908bb8a92fc2826f2ad36690420b905d51beb7409ca0",
								"features": "Plain"
							}
						],
						"kernels": [],
						"offset": null,
						"allow_future_height": false
					}
				],
				"expected_tip": "0000015957d92c9e04c6f3aec8c5b9976f3d25f52ff459c630a01a643af4a88c"
			}
		],
		"id": 1
	}
	# "#,
	# r#"
	{
		"jsonrpc": "2.0",
		"id": 1,
		"result": {
			"Ok": {
				"checks_passed": true,
				"checked_tip": "00000100c54dcb7a9cbb03aaf55da511aca2c98b801ffd45046b3991e4f697f9",
				"checked_height": 374336,
				"transactions": [
					{
						"is_complete": false,
						"checks_passed": true,
						"balance_checked": false,
						"valid_from_height": 0,
						"already_known": false,
						"failures": []
					}
				]
			}
		}
	}
	# "#);
	```

	# Validation error

	An unknown anchor, or one removed from the active body chain, fails the
	`tip` check. Validation failures use `result.Ok` with `checks_passed: false`
	and a nonempty per-transaction `failures` list. Malformed requests and node
	errors that prevent validation, such as unavailable chain data, return
	`result.Err`.

	```
	# mwc_api::doctest_helper_json_rpc_foreign_assert_response!(
	# r#"
	{
		"jsonrpc": "2.0",
		"method": "testmempoolaccept",
		"params": [
			{
				"transactions": [
					{
						"is_complete": false,
						"inputs": [],
						"outputs": [
							{
								"commitment": "087c3ca7419751e96cdae4908bb8a92fc2826f2ad36690420b905d51beb7409ca0",
								"features": "Plain"
							}
						],
						"kernels": [],
						"offset": null,
						"allow_future_height": false
					}
				],
				"expected_tip": "0000000000000000000000000000000000000000000000000000000000000000"
			}
		],
		"id": 2
	}
	# "#,
	# r#"
	{
		"jsonrpc": "2.0",
		"id": 2,
		"result": {
			"Ok": {
				"checks_passed": false,
				"checked_tip": "00000100c54dcb7a9cbb03aaf55da511aca2c98b801ffd45046b3991e4f697f9",
				"checked_height": 374336,
				"transactions": [
					{
						"is_complete": false,
						"checks_passed": false,
						"balance_checked": false,
						"valid_from_height": 0,
						"already_known": false,
						"failures": [
							{
								"check": "tip",
								"reason": "Requested anchor is not on the current body chain"
							}
						]
					}
				]
			}
		}
	}
	# "#);
	```
	*/
	fn testmempoolaccept(&self, request: MempoolAcceptRequest) -> RpcResult<MempoolAcceptResponse>;
}

/// Compatibility handler for older positional JSON-RPC clients.
pub struct ForeignRpcCompat<'a, B, P>
where
	B: BlockChain,
	P: PoolAdapter,
{
	inner: &'a Foreign<B, P>,
}

impl<'a, B, P> ForeignRpcCompat<'a, B, P>
where
	B: BlockChain + 'static,
	P: PoolAdapter + 'static,
{
	pub fn new(inner: &'a Foreign<B, P>) -> Self {
		ForeignRpcCompat { inner }
	}

	fn generated(&self) -> &(dyn ForeignRpc + 'static) {
		self.inner as &(dyn ForeignRpc + 'static)
	}

	fn handle_get_outputs(&self, params: Params) -> Result<Value, easy_jsonrpc_mwc::Error> {
		match normalize_get_outputs_params(params)? {
			GetOutputsParams::Current(params) => self.generated().handle("get_outputs", params),
			GetOutputsParams::Legacy(args) => {
				let output_handler = OutputHandler {
					chain: self.inner.chain.clone(),
				};
				let result = output_handler.get_outputs_v2(
					args.commits,
					args.start_height,
					args.end_height,
					args.include_proof,
					args.include_merkle_proof,
				);
				easy_jsonrpc_mwc::try_serialize(&result.into_rpc_result())
			}
		}
	}

	fn handle_push_transaction(&self, params: Params) -> Result<Value, easy_jsonrpc_mwc::Error> {
		let context_id = self
			.inner
			.chain
			.upgrade()
			.ok_or_else(|| {
				easy_jsonrpc_mwc::Error::invalid_params("chain is not available".to_string())
			})?
			.get_context_id();
		let (tx, fluff) = parse_push_transaction_args(params, context_id)?;
		// Relay may re-enter the thread-local secp context while serializing the tx.
		let result = Secp256k1::with_caps(ContextFlag::Commit)
			.map_err(Error::from)
			.and_then(|mut secp| Foreign::push_transaction(self.inner, tx, fluff, &mut secp));
		easy_jsonrpc_mwc::try_serialize(&result.into_rpc_result())
	}
}

impl<B, P> Handler for ForeignRpcCompat<'_, B, P>
where
	B: BlockChain + 'static,
	P: PoolAdapter + 'static,
{
	fn handle(&self, method: &str, params: Params) -> Result<Value, easy_jsonrpc_mwc::Error> {
		match method {
			"get_header" => self.generated().handle(
				method,
				normalize_trailing_optional_params(params, 0, 3, method)?,
			),
			"get_block" => self.generated().handle(
				"get_block_ex",
				normalize_trailing_optional_params(params, 0, 5, method)?,
			),
			"get_block_ex" => self.generated().handle(
				method,
				normalize_trailing_optional_params(params, 0, 5, method)?,
			),
			"get_blocks" => self.generated().handle(
				method,
				normalize_trailing_optional_params(params, 3, 4, method)?,
			),
			"get_kernel" => self.generated().handle(
				method,
				normalize_trailing_optional_params(params, 1, 3, method)?,
			),
			"get_outputs" => self.handle_get_outputs(params),
			"get_unspent_outputs" => self
				.generated()
				.handle(method, normalize_get_unspent_outputs_params(params)?),
			"get_pmmr_indices" => self.generated().handle(
				method,
				normalize_trailing_optional_params(params, 1, 2, method)?,
			),
			"push_transaction" => self.handle_push_transaction(params),
			_ => self.generated().handle(method, params),
		}
	}
}

fn normalize_trailing_optional_params(
	params: Params,
	min_len: usize,
	max_len: usize,
	method: &str,
) -> Result<Params, easy_jsonrpc_mwc::Error> {
	match params {
		Params::Positional(mut args) => {
			if args.len() < min_len || args.len() > max_len {
				return Err(wrong_number_of_args(method, min_len, max_len, args.len()));
			}
			while args.len() < max_len {
				args.push(Value::Null);
			}
			Ok(Params::Positional(args))
		}
		Params::Named(args) => Ok(Params::Named(args)),
	}
}

fn normalize_get_unspent_outputs_params(params: Params) -> Result<Params, easy_jsonrpc_mwc::Error> {
	match params {
		Params::Positional(args) => match args.len() {
			2 => {
				let mut args = args.into_iter();
				Ok(Params::Positional(vec![
					args.next().unwrap(),
					Value::Null,
					args.next().unwrap(),
					Value::Null,
				]))
			}
			3 => {
				let mut args = args.into_iter();
				let start_index = args.next().unwrap();
				let second = args.next().unwrap();
				let third = args.next().unwrap();
				if is_optional_bool(&third) {
					Ok(Params::Positional(vec![
						start_index,
						Value::Null,
						second,
						third,
					]))
				} else {
					Ok(Params::Positional(vec![
						start_index,
						second,
						third,
						Value::Null,
					]))
				}
			}
			4 => Ok(Params::Positional(args)),
			actual => Err(wrong_number_of_args("get_unspent_outputs", 2, 4, actual)),
		},
		Params::Named(args) => Ok(Params::Named(args)),
	}
}

fn parse_push_transaction_args(
	params: Params,
	context_id: u32,
) -> Result<(Transaction, Option<bool>), easy_jsonrpc_mwc::Error> {
	match params {
		Params::Positional(mut args) => {
			if args.len() < 1 || args.len() > 2 {
				return Err(wrong_number_of_args("push_transaction", 1, 2, args.len()));
			}
			while args.len() < 2 {
				args.push(Value::Null);
			}
			let mut args = args.into_iter();
			let tx = parse_transaction_arg(args.next().unwrap(), "tx", 0, context_id)?;
			let fluff = parse_arg(args.next().unwrap(), "fluff", 1)?;
			Ok((tx, fluff))
		}
		Params::Named(mut args) => {
			let tx = parse_transaction_arg(
				args.remove("tx").unwrap_or(Value::Null),
				"tx",
				0,
				context_id,
			)?;
			let fluff = parse_arg(args.remove("fluff").unwrap_or(Value::Null), "fluff", 1)?;
			if let Some(key) = args.keys().next() {
				return Err(InvalidArgs::ExtraNamedParameter { name: key.clone() }.into());
			}
			Ok((tx, fluff))
		}
	}
}

fn parse_transaction_arg(
	mut value: Value,
	name: &'static str,
	index: usize,
	context_id: u32,
) -> Result<Transaction, easy_jsonrpc_mwc::Error> {
	if let Some(tx) = parse_transaction_hex_arg(&value, context_id)? {
		return Ok(tx);
	}

	if let Ok(tx) = easy_jsonrpc_mwc::serde_json::from_value::<Transaction>(value.clone()) {
		return Ok(tx);
	}

	let parsing_error = || -> easy_jsonrpc_mwc::Error {
		InvalidArgs::invalid_arg_structure(name, index, "parsing error".to_string()).into()
	};
	normalize_legacy_transaction_value(&mut value).map_err(|_| parsing_error())?;
	easy_jsonrpc_mwc::serde_json::from_value::<Transaction>(value).map_err(|_| parsing_error())
}

/// `push_transaction` accepts three forms of `tx`, either as the first positional
/// argument or as the named `tx` parameter.
///
/// - `"<hex>"` encodes a protocol v1 transaction.
/// - `{"tx_hex": "<hex>"}` wraps the same encoding in a JSON object.
/// - `{"offset": "...", "body": {...}}` is a structured transaction. Return
///   `Ok(None)` so the caller can parse current or legacy JSON.
///
/// Reject invalid `tx_hex` values and objects that combine `tx_hex` with `body`
/// or `offset` so the parser never silently chooses between two transactions.
fn parse_transaction_hex_arg(
	value: &Value,
	context_id: u32,
) -> Result<Option<Transaction>, easy_jsonrpc_mwc::Error> {
	let parsing_error = || -> easy_jsonrpc_mwc::Error {
		InvalidArgs::invalid_arg_structure("tx", 0, "parsing error".to_string()).into()
	};
	let tx_hex = match value {
		Value::String(hex) => hex.as_str(),
		Value::Object(args) => {
			let Some(hex) = args.get("tx_hex") else {
				return Ok(None);
			};
			if args.contains_key("body") || args.contains_key("offset") {
				return Err(parsing_error());
			}
			hex.as_str().ok_or_else(parsing_error)?
		}
		_ => return Ok(None),
	};

	let tx_bin = mwc_util::from_hex(tx_hex).map_err(|_| parsing_error())?;
	let tx: Transaction =
		ser::deserialize_network_strict(&mut &tx_bin[..], ProtocolVersion(1), context_id, true)
			.map_err(|_| parsing_error())?;
	Ok(Some(tx))
}

#[derive(Debug)]
struct LegacyNormalizationError;

fn normalize_legacy_transaction_value(value: &mut Value) -> Result<(), LegacyNormalizationError> {
	let Some(kernels) = value
		.get_mut("body")
		.and_then(|body| body.get_mut("kernels"))
		.and_then(Value::as_array_mut)
	else {
		return Ok(());
	};

	for kernel in kernels {
		normalize_legacy_kernel_value(kernel)?;
	}
	Ok(())
}

fn normalize_legacy_kernel_value(kernel: &mut Value) -> Result<(), LegacyNormalizationError> {
	let Some(kernel) = kernel.as_object_mut() else {
		return Ok(());
	};
	if kernel.get("features").is_some_and(Value::is_object) {
		normalize_nested_kernel_features(kernel);
		return Ok(());
	}

	let Some(feature_name) = legacy_kernel_feature_name(kernel.get("features")) else {
		return Ok(());
	};

	match feature_name {
		"Plain" => {
			let fee = kernel
				.get("fee")
				.cloned()
				.and_then(normalize_u64_json_value)
				.ok_or(LegacyNormalizationError)?;
			if normalized_u64_field(kernel.get("lock_height")) != Some(0) {
				return Err(LegacyNormalizationError);
			}

			kernel.remove("fee");
			kernel.remove("lock_height");
			kernel.insert(
				"features".to_string(),
				easy_jsonrpc_mwc::serde_json::json!({ "Plain": { "fee": fee } }),
			);
		}
		"Coinbase" => {
			if normalized_u64_field(kernel.get("fee")) != Some(0)
				|| normalized_u64_field(kernel.get("lock_height")) != Some(0)
			{
				return Err(LegacyNormalizationError);
			}

			kernel.remove("fee");
			kernel.remove("lock_height");
			kernel.insert(
				"features".to_string(),
				Value::String("Coinbase".to_string()),
			);
		}
		"HeightLocked" => {
			let fee = kernel
				.get("fee")
				.cloned()
				.and_then(normalize_u64_json_value)
				.ok_or(LegacyNormalizationError)?;
			let lock_height = kernel
				.get("lock_height")
				.cloned()
				.and_then(normalize_u64_json_value)
				.ok_or(LegacyNormalizationError)?;

			kernel.remove("fee");
			kernel.remove("lock_height");
			kernel.insert(
				"features".to_string(),
				easy_jsonrpc_mwc::serde_json::json!({
					"HeightLocked": {
						"fee": fee,
						"lock_height": lock_height
					}
				}),
			);
		}
		_ => {}
	}
	Ok(())
}

fn normalize_nested_kernel_features(kernel: &mut easy_jsonrpc_mwc::serde_json::Map<String, Value>) {
	if let Some(Value::Object(features)) = kernel.get_mut("features") {
		for payload in features.values_mut() {
			let Some(payload) = payload.as_object_mut() else {
				continue;
			};
			for field in ["fee", "lock_height", "relative_height"] {
				if let Some(value) = payload.remove(field) {
					let value = match normalize_u64_json_value(value.clone()) {
						Some(value) => value,
						None => value,
					};
					payload.insert(field.to_string(), value);
				}
			}
		}
	}
}

fn legacy_kernel_feature_name(value: Option<&Value>) -> Option<&'static str> {
	match value {
		Some(Value::String(feature)) => match feature.as_str() {
			"Plain" => Some("Plain"),
			"Coinbase" => Some("Coinbase"),
			"HeightLocked" => Some("HeightLocked"),
			_ => None,
		},
		Some(Value::Number(feature)) => match feature.as_u64() {
			Some(0) => Some("Plain"),
			Some(1) => Some("Coinbase"),
			Some(2) => Some("HeightLocked"),
			_ => None,
		},
		_ => None,
	}
}

fn normalize_u64_json_value(value: Value) -> Option<Value> {
	match value {
		Value::Number(_) => Some(value),
		Value::String(value) => value.parse::<u64>().ok().map(Value::from),
		_ => None,
	}
}

fn normalized_u64_field(value: Option<&Value>) -> Option<u64> {
	value
		.cloned()
		.and_then(normalize_u64_json_value)
		.and_then(|value| value.as_u64())
}

struct LegacyGetOutputsArgs {
	commits: Option<Vec<String>>,
	start_height: Option<u64>,
	end_height: Option<u64>,
	include_proof: Option<bool>,
	include_merkle_proof: Option<bool>,
}

enum GetOutputsParams {
	Current(Params),
	Legacy(LegacyGetOutputsArgs),
}

fn normalize_get_outputs_params(
	params: Params,
) -> Result<GetOutputsParams, easy_jsonrpc_mwc::Error> {
	match params {
		Params::Positional(args) => normalize_get_outputs_positional(args),
		Params::Named(args) => normalize_get_outputs_named(args),
	}
}

fn normalize_get_outputs_positional(
	args: Vec<Value>,
) -> Result<GetOutputsParams, easy_jsonrpc_mwc::Error> {
	let actual = args.len();
	if !(1..=5).contains(&actual) {
		return Err(wrong_number_of_args("get_outputs", 1, 5, actual));
	}
	if uses_current_get_outputs_layout(&args) {
		return normalize_trailing_optional_params(Params::Positional(args), 1, 3, "get_outputs")
			.map(GetOutputsParams::Current);
	}
	parse_legacy_get_outputs_args(args).map(GetOutputsParams::Legacy)
}

fn normalize_get_outputs_named(
	mut args: easy_jsonrpc_mwc::serde_json::Map<String, Value>,
) -> Result<GetOutputsParams, easy_jsonrpc_mwc::Error> {
	if !args.contains_key("start_height") && !args.contains_key("end_height") {
		return Ok(GetOutputsParams::Current(Params::Named(args)));
	}

	let commits = parse_named_arg(&mut args, "commits", 0)?;
	let start_height = parse_named_arg(&mut args, "start_height", 1)?;
	let end_height = parse_named_arg(&mut args, "end_height", 2)?;
	let include_proof = parse_named_arg(&mut args, "include_proof", 3)?;
	let include_merkle_proof = parse_named_arg(&mut args, "include_merkle_proof", 4)?;
	if let Some(key) = args.keys().next() {
		return Err(InvalidArgs::ExtraNamedParameter { name: key.clone() }.into());
	}

	Ok(GetOutputsParams::Legacy(LegacyGetOutputsArgs {
		commits,
		start_height,
		end_height,
		include_proof,
		include_merkle_proof,
	}))
}

fn parse_legacy_get_outputs_args(
	mut args: Vec<Value>,
) -> Result<LegacyGetOutputsArgs, easy_jsonrpc_mwc::Error> {
	while args.len() < 5 {
		args.push(Value::Null);
	}
	let mut args = args.into_iter();
	Ok(LegacyGetOutputsArgs {
		commits: parse_arg(args.next().unwrap(), "commits", 0)?,
		start_height: parse_arg(args.next().unwrap(), "start_height", 1)?,
		end_height: parse_arg(args.next().unwrap(), "end_height", 2)?,
		include_proof: parse_arg(args.next().unwrap(), "include_proof", 3)?,
		include_merkle_proof: parse_arg(args.next().unwrap(), "include_merkle_proof", 4)?,
	})
}

fn parse_named_arg<T: DeserializeOwned>(
	args: &mut easy_jsonrpc_mwc::serde_json::Map<String, Value>,
	name: &'static str,
	index: usize,
) -> Result<T, easy_jsonrpc_mwc::Error> {
	parse_arg(args.remove(name).unwrap_or(Value::Null), name, index)
}

fn parse_arg<T: DeserializeOwned>(
	value: Value,
	name: &'static str,
	index: usize,
) -> Result<T, easy_jsonrpc_mwc::Error> {
	easy_jsonrpc_mwc::serde_json::from_value(value).map_err(|_| -> easy_jsonrpc_mwc::Error {
		InvalidArgs::invalid_arg_structure(name, index, "parsing error".to_string()).into()
	})
}

fn uses_current_get_outputs_layout(args: &[Value]) -> bool {
	match args.len() {
		1 => true,
		2 => is_optional_bool(&args[1]),
		3 => is_optional_bool(&args[1]) && is_optional_bool(&args[2]),
		_ => false,
	}
}

fn is_optional_bool(value: &Value) -> bool {
	value.is_null() || value.is_boolean()
}

fn wrong_number_of_args(
	method: &str,
	min_len: usize,
	max_len: usize,
	actual: usize,
) -> easy_jsonrpc_mwc::Error {
	let expected = if min_len == max_len {
		min_len.to_string()
	} else {
		format!("{} to {}", min_len, max_len)
	};
	easy_jsonrpc_mwc::Error::invalid_params(format!(
		"WrongNumberOfArgs for {}. Expected {}. Actual {}",
		method, expected, actual
	))
}

#[cfg(test)]
mod tests {
	use super::*;
	use mwc_core::core::transaction::{FeeFields, KernelFeatures, OutputFeatures};
	use mwc_core::libtx::build;
	use mwc_core::libtx::proof::ProofBuilder;
	use mwc_crates::rand::rngs::SysRng;
	use mwc_crates::secp::{ContextFlag, Secp256k1, SecretKey};
	use mwc_crates::serde_json;
	use mwc_crates::serde_json::json;
	use mwc_keychain::{ExtKeychain, Keychain};
	use mwc_util::ToHex;

	#[test]
	fn normalize_trailing_optional_params_pads_positional_args() {
		let params = Params::Positional(vec![json!(1), Value::Null, Value::Null]);

		let params = normalize_trailing_optional_params(params, 0, 5, "get_block").unwrap();

		match params {
			Params::Positional(args) => {
				assert_eq!(
					args,
					vec![json!(1), Value::Null, Value::Null, Value::Null, Value::Null]
				);
			}
			Params::Named(_) => panic!("expected positional params"),
		}
	}

	#[test]
	fn normalize_get_outputs_accepts_current_positional_layout() {
		let params = Params::Positional(vec![
			json!(["09bab2bdba2e6aed690b5eda11accc13c06723ca5965bb460c5f2383655989af3f"]),
			json!(false),
			json!(true),
		]);

		let params = normalize_get_outputs_params(params).unwrap();

		match params {
			GetOutputsParams::Current(Params::Positional(args)) => {
				assert_eq!(args.len(), 3);
				assert_eq!(args[1], json!(false));
				assert_eq!(args[2], json!(true));
			}
			_ => panic!("expected current positional params"),
		}
	}

	#[test]
	fn normalize_get_outputs_accepts_legacy_positional_layout() {
		let params = Params::Positional(vec![
			Value::Null,
			json!(10),
			json!(12),
			json!(false),
			json!(true),
		]);

		let params = normalize_get_outputs_params(params).unwrap();

		match params {
			GetOutputsParams::Legacy(args) => {
				assert_eq!(args.commits, None);
				assert_eq!(args.start_height, Some(10));
				assert_eq!(args.end_height, Some(12));
				assert_eq!(args.include_proof, Some(false));
				assert_eq!(args.include_merkle_proof, Some(true));
			}
			_ => panic!("expected legacy get_outputs params"),
		}
	}

	#[test]
	fn normalize_get_unspent_outputs_accepts_omitted_middle_arg() {
		let params = Params::Positional(vec![json!(1), json!(100), json!(true)]);

		let params = normalize_get_unspent_outputs_params(params).unwrap();

		match params {
			Params::Positional(args) => {
				assert_eq!(args.len(), 4);
				assert_eq!(args[0], json!(1));
				assert_eq!(args[1], Value::Null);
				assert_eq!(args[2], json!(100));
				assert_eq!(args[3], json!(true));
			}
			Params::Named(_) => panic!("expected positional params"),
		}
	}

	#[test]
	fn normalize_trailing_optional_params_rejects_out_of_range_arg_counts() {
		let params = Params::Positional(vec![
			json!(1),
			Value::Null,
			Value::Null,
			json!(true),
			json!(false),
			json!(false),
		]);

		assert!(normalize_trailing_optional_params(params, 0, 5, "get_block").is_err());
	}

	#[test]
	fn normalize_legacy_plain_kernel_accepts_zero_lock_height() {
		for lock_height in [json!(0), json!("0")] {
			let mut kernel = json!({
				"features": "Plain",
				"fee": "42",
				"lock_height": lock_height,
			});

			normalize_legacy_kernel_value(&mut kernel).unwrap();

			assert_eq!(kernel["features"], json!({ "Plain": { "fee": 42 } }));
			assert!(kernel.get("fee").is_none());
			assert!(kernel.get("lock_height").is_none());
		}
	}

	#[test]
	fn normalize_legacy_plain_kernel_rejects_invalid_lock_height_without_mutating() {
		let lock_heights = [
			None,
			Some(json!(1)),
			Some(json!("1")),
			Some(json!("invalid")),
			Some(json!(-1)),
			Some(json!(0.0)),
			Some(Value::Null),
			Some(json!({})),
		];

		for lock_height in lock_heights {
			let mut kernel = json!({
				"features": "Plain",
				"fee": "42",
			});
			if let Some(lock_height) = lock_height {
				kernel["lock_height"] = lock_height;
			}
			let original = kernel.clone();

			assert!(normalize_legacy_kernel_value(&mut kernel).is_err());
			assert_eq!(kernel, original);
		}
	}

	#[test]
	fn normalize_legacy_coinbase_kernel_validates_discarded_fields() {
		let mut valid = json!({
			"features": "Coinbase",
			"fee": "0",
			"lock_height": "0",
		});
		normalize_legacy_kernel_value(&mut valid).unwrap();
		assert_eq!(valid["features"], json!("Coinbase"));
		assert!(valid.get("fee").is_none());
		assert!(valid.get("lock_height").is_none());

		for (fee, lock_height) in [(json!(1), json!(0)), (json!(0), json!(1))] {
			let mut kernel = json!({
				"features": "Coinbase",
				"fee": fee,
				"lock_height": lock_height,
			});
			let original = kernel.clone();

			assert!(normalize_legacy_kernel_value(&mut kernel).is_err());
			assert_eq!(kernel, original);
		}
	}

	#[test]
	fn parse_push_transaction_accepts_legacy_flat_plain_kernel() {
		let tx = transaction_with_kernel(KernelFeatures::Plain {
			fee: FeeFields::new(42).unwrap(),
		});
		let mut value = serde_json::to_value(&tx).unwrap();
		let kernel = value["body"]["kernels"][0].as_object_mut().unwrap();
		kernel.insert("features".to_string(), json!("Plain"));
		kernel.insert("fee".to_string(), json!("42"));
		kernel.insert("lock_height".to_string(), json!("0"));

		let parsed = parse_transaction_arg(value, "tx", 0, 0).unwrap();

		match parsed.kernels()[0].features {
			KernelFeatures::Plain { fee } => assert_eq!(fee.fee(), 42),
			other => panic!("unexpected kernel features: {:?}", other),
		}
	}

	#[test]
	fn parse_push_transaction_rejects_invalid_legacy_plain_lock_height() {
		let tx = transaction_with_kernel(KernelFeatures::Plain {
			fee: FeeFields::new(42).unwrap(),
		});

		for lock_height in [json!(1), json!("invalid")] {
			let mut value = serde_json::to_value(&tx).unwrap();
			let kernel = value["body"]["kernels"][0].as_object_mut().unwrap();
			kernel.insert("features".to_string(), json!("Plain"));
			kernel.insert("fee".to_string(), json!("42"));
			kernel.insert("lock_height".to_string(), lock_height);

			assert!(parse_transaction_arg(value, "tx", 0, 0).is_err());
		}
	}

	#[test]
	fn parse_push_transaction_accepts_string_nested_fee() {
		let tx = transaction_with_kernel(KernelFeatures::Plain {
			fee: FeeFields::new(84).unwrap(),
		});
		let mut value = serde_json::to_value(&tx).unwrap();
		value["body"]["kernels"][0]["features"]["Plain"]["fee"] = json!("84");

		let parsed = parse_transaction_arg(value, "tx", 0, 0).unwrap();

		match parsed.kernels()[0].features {
			KernelFeatures::Plain { fee } => assert_eq!(fee.fee(), 84),
			other => panic!("unexpected kernel features: {:?}", other),
		}
	}

	#[test]
	fn parse_push_transaction_accepts_legacy_compact_kernel_signature() {
		let tx = transaction_with_kernel(KernelFeatures::Plain {
			fee: FeeFields::new(126).unwrap(),
		});
		let secp = Secp256k1::with_caps(ContextFlag::Commit).unwrap();
		let compact_sig = tx.kernels()[0].excess_sig.serialize_compact(&secp).unwrap();
		let value = serde_json::to_value(&tx).unwrap();
		assert_eq!(
			value["body"]["kernels"][0]["excess_sig"],
			json!((&compact_sig[..]).to_hex())
		);

		let parsed = parse_transaction_arg(value, "tx", 0, 0).unwrap();

		parsed.kernels()[0].verify(0, &secp).unwrap();
		assert_eq!(parsed.kernels()[0].excess_sig, tx.kernels()[0].excess_sig);
	}

	fn hex_test_tx(fee: u64) -> Transaction {
		mwc_core::global::set_local_chain_type(mwc_core::global::ChainTypes::AutomatedTesting);
		mwc_core::global::set_local_nrd_enabled(false);
		transaction_with_kernel(KernelFeatures::Plain {
			fee: FeeFields::new(fee).unwrap(),
		})
	}

	fn tx_v1(tx: &Transaction) -> Vec<u8> {
		ser::serialize_network_vec(0, tx, ProtocolVersion(1), true).unwrap()
	}

	#[test]
	fn hex_arg_supported_forms_roundtrip() {
		let tx = hex_test_tx(42);
		let bytes = tx_v1(&tx);
		let hex = bytes.to_hex();
		for value in [
			json!(hex),
			json!({"tx_hex": hex}),
			json!(format!(" 0x{}\n", hex.to_uppercase())),
		] {
			let parsed = parse_transaction_hex_arg(&value, 0).unwrap().unwrap();
			assert_eq!(tx_v1(&parsed), bytes);
			let mut secp = Secp256k1::with_caps(ContextFlag::Commit).unwrap();
			parsed
				.validate(
					0,
					mwc_core::core::transaction::Weighting::AsTransaction,
					&mut secp,
				)
				.unwrap();
		}
		let obj = serde_json::to_value(&tx).unwrap();
		assert!(parse_transaction_hex_arg(&obj, 0).unwrap().is_none());
		assert_eq!(
			tx_v1(&parse_transaction_arg(obj, "tx", 0, 0).unwrap()),
			bytes
		);
	}

	#[test]
	fn hex_arg_invalid_text_or_framing_returns_invalid_params() {
		let bytes = tx_v1(&hex_test_tx(42));
		for invalid in [
			String::new(),
			"0x".into(),
			"a".into(),
			"0g".into(),
			"é".into(),
			(&bytes[..bytes.len() - 1]).to_hex(),
			format!("{}00", bytes.to_hex()),
		] {
			for value in [json!(invalid), json!({"tx_hex": invalid})] {
				let error = parse_transaction_hex_arg(&value, 0).unwrap_err();
				assert_eq!(error.code.code(), -32602);
				assert_eq!(
					error.message,
					"InvalidArgStructure tx at position 0. parsing error"
				);
				assert!(error.data.is_none());
			}
		}
	}

	#[test]
	fn hex_arg_invalid_counts_or_fields_return_invalid_params() {
		let bytes = tx_v1(&hex_test_tx(42));
		// Version 1 with one input, one output and one plain kernel.
		let proof_len = 32 + 3 * 8 + 2 * (1 + 33);
		let kernel = bytes.len() - mwc_core::core::transaction::TxKernel::DATA_SIZE;
		for (start, len, fill) in [
			(0, 32, 255),
			(32, 8, 255),
			(40, 8, 255),
			(48, 8, 255),
			(56, 1, 255),
			(57, 33, 0),
			(proof_len, 8, 255),
			(kernel, 1, 255),
			(kernel + 1, 8, 0),
			(kernel + 1, 8, 255),
			(kernel + 9, 8, 1),
			(kernel + 17, 33, 0),
			(kernel + 50, 64, 255),
		] {
			let mut raw = bytes.clone();
			raw[start..start + len].fill(fill);
			let error = parse_transaction_hex_arg(&json!(raw.to_hex()), 0).unwrap_err();
			assert_eq!(error.code.code(), -32602, "field at {start}");
		}
	}

	#[test]
	fn hex_arg_rejects_non_string_tx_hex() {
		let mut object = serde_json::to_value(hex_test_tx(42)).unwrap();
		for wrong in [Value::Null, json!(false), json!(123), json!([]), json!({})] {
			let wrapper = json!({"tx_hex": wrong});
			let err = parse_transaction_hex_arg(&wrapper, 0).expect_err("invalid tx_hex type");
			assert_eq!(err.code.code(), -32602);

			object["tx_hex"] = wrong;
			let params = Params::Positional(vec![object.clone()]);
			assert_eq!(
				parse_push_transaction_args(params, 0)
					.unwrap_err()
					.code
					.code(),
				-32602
			);
		}
	}

	#[test]
	fn hex_arg_rejects_mixed_transaction_encodings() {
		let mut object = serde_json::to_value(hex_test_tx(42)).unwrap();
		let hex = tx_v1(&hex_test_tx(84)).to_hex();
		object["tx_hex"] = json!(hex);
		for value in [
			json!({"tx_hex": hex, "body": object["body"]}),
			json!({"tx_hex": hex, "offset": object["offset"]}),
			object,
		] {
			let params = Params::Named([("tx".to_owned(), value)].into_iter().collect());
			let err = parse_push_transaction_args(params, 0).expect_err("mixed encodings");
			assert_eq!(err.code.code(), -32602);
		}
	}

	fn transaction_with_kernel(features: KernelFeatures) -> Transaction {
		let fee = match features {
			KernelFeatures::Plain { fee }
			| KernelFeatures::HeightLocked { fee, .. }
			| KernelFeatures::NoRecentDuplicate { fee, .. } => fee.fee(),
			KernelFeatures::Coinbase => 0,
		};
		let mut secp = Secp256k1::with_caps(ContextFlag::Commit).unwrap();
		let keychain =
			ExtKeychain::from_seed(&secp, &SecretKey::new(&secp, &mut SysRng).unwrap().0, false)
				.unwrap();
		let builder = ProofBuilder::new(&secp, &keychain).unwrap();
		let key_id1 = ExtKeychain::derive_key_id(3, 1, 0, 0, 0).unwrap();
		let key_id2 = ExtKeychain::derive_key_id(3, 2, 0, 0, 0).unwrap();
		let tx = build::transaction(
			0,
			&mut secp,
			features,
			&[
				build::feature_input(fee + 10, OutputFeatures::Plain, key_id1),
				build::height_tagged_output(10, key_id2, 1),
			],
			&keychain,
			&builder,
		)
		.unwrap();
		tx
	}
}

impl<B, P> ForeignRpc for Foreign<B, P>
where
	B: BlockChain,
	P: PoolAdapter,
{
	fn get_header(
		&self,
		height: Option<u64>,
		hash: Option<String>,
		commit: Option<String>,
	) -> RpcResult<BlockHeaderPrintable> {
		let mut parsed_hash: Option<Hash> = None;
		if let Some(hash) = hash {
			parsed_hash = Some(
				Hash::from_hex(&hash)
					.map_err(|e| Error::Argument(format!("invalid block hash: {}", e)))?,
			);
		}
		Foreign::get_header(self, height, parsed_hash, commit).into_rpc_result()
	}

	fn get_block(
		&self,
		height: Option<u64>,
		hash: Option<String>,
		commit: Option<String>,
	) -> RpcResult<BlockPrintable> {
		self.get_block_ex(height, hash, commit, None, None)
	}

	fn get_block_ex(
		&self,
		height: Option<u64>,
		hash: Option<String>,
		commit: Option<String>,
		include_proof: Option<bool>,
		include_merkle_proof: Option<bool>,
	) -> RpcResult<BlockPrintable> {
		let mut parsed_hash: Option<Hash> = None;
		if let Some(hash) = hash {
			parsed_hash = Some(
				Hash::from_hex(&hash)
					.map_err(|e| Error::Argument(format!("invalid block hash: {}", e)))?,
			);
		}

		Foreign::get_block(
			self,
			height,
			parsed_hash,
			commit,
			include_proof,
			include_merkle_proof,
		)
		.into_rpc_result()
	}

	fn get_blocks(
		&self,
		start_height: u64,
		end_height: u64,
		max: u64,
		include_proof: Option<bool>,
	) -> RpcResult<BlockListing> {
		Foreign::get_blocks(self, start_height, end_height, max, include_proof).into_rpc_result()
	}

	fn get_version(&self) -> RpcResult<Version> {
		Foreign::get_version(self).into_rpc_result()
	}

	fn get_tip(&self) -> RpcResult<ApiTip> {
		Foreign::get_tip(self).into_rpc_result()
	}

	fn get_kernel(
		&self,
		excess: String,
		min_height: Option<u64>,
		max_height: Option<u64>,
	) -> RpcResult<LocatedTxKernel> {
		Foreign::get_kernel(self, excess, min_height, max_height).into_rpc_result()
	}

	fn get_outputs(
		&self,
		commits: Vec<String>,
		include_proof: Option<bool>,
		include_merkle_proof: Option<bool>,
	) -> RpcResult<Vec<OutputPrintable>> {
		Foreign::get_outputs(self, commits, include_proof, include_merkle_proof).into_rpc_result()
	}

	fn get_unspent_outputs(
		&self,
		start_index: u64,
		end_index: Option<u64>,
		max: u64,
		include_proof: Option<bool>,
	) -> RpcResult<OutputListing> {
		Foreign::get_unspent_outputs(self, start_index, end_index, max, include_proof)
			.into_rpc_result()
	}

	fn get_pmmr_indices(
		&self,
		start_block_height: u64,
		end_block_height: Option<u64>,
	) -> RpcResult<OutputListing> {
		Foreign::get_pmmr_indices(self, start_block_height, end_block_height).into_rpc_result()
	}

	fn get_connected_peers(&self) -> RpcResult<Vec<PeerInfoDisplayLegacy>> {
		Foreign::get_connected_peers(self).into_rpc_result()
	}

	fn get_process_status(&self) -> RpcResult<ProcessStatus> {
		let tor_online_time =
			mwc_p2p::tor::arti::get_arti_online_duration().map_or(0, |duration| duration.as_secs());

		let host_metrics = self.process_status_cache.lock().get();

		Ok(ProcessStatus {
			process_running_time: self.get_running_time(),
			tor_online_time,
			host_cpu_usage: host_metrics.host_cpu_usage,
			host_ram_usage: host_metrics.host_ram_usage,
			host_swap_usage: host_metrics.host_swap_usage,
		})
	}

	fn get_pool_size(&self) -> RpcResult<usize> {
		Foreign::get_pool_size(self).into_rpc_result()
	}

	fn get_unconfirmed_transactions(&self) -> RpcResult<Vec<Transaction>> {
		Foreign::get_unconfirmed_transactions(self).into_rpc_result()
	}
	fn testmempoolaccept(&self, request: MempoolAcceptRequest) -> RpcResult<MempoolAcceptResponse> {
		Foreign::testmempoolaccept(self, request).into_rpc_result()
	}
	fn push_transaction(&self, tx: Transaction, fluff: Option<bool>) -> RpcResult<()> {
		// Relay may re-enter the thread-local secp context while serializing the tx.
		Secp256k1::with_caps(ContextFlag::Commit)
			.map_err(Error::from)
			.and_then(|mut secp| Foreign::push_transaction(self, tx, fluff, &mut secp))
			.into_rpc_result()
	}
}

#[doc(hidden)]
#[macro_export]
macro_rules! doctest_helper_json_rpc_foreign_assert_response {
	($request:expr, $expected_response:expr) => {{
		$crate::json_rpc::doctest_assert_json_rpc_response(
			$request,
			$expected_response,
			&[
				("get_header", &["height", "hash", "commit"]),
				("get_block", &["height", "hash", "commit"]),
				(
					"get_block_ex",
					&[
						"height",
						"hash",
						"commit",
						"include_proof",
						"include_merkle_proof",
					],
				),
				(
					"get_blocks",
					&["start_height", "end_height", "max", "include_proof"],
				),
				("get_version", &[]),
				("get_tip", &[]),
				("get_kernel", &["excess", "min_height", "max_height"]),
				(
					"get_outputs",
					&["commits", "include_proof", "include_merkle_proof"],
				),
				(
					"get_unspent_outputs",
					&["start_index", "end_index", "max", "include_proof"],
				),
				(
					"get_pmmr_indices",
					&["start_block_height", "end_block_height"],
				),
				("get_connected_peers", &[]),
				("get_process_status", &[]),
				("get_pool_size", &[]),
				("get_unconfirmed_transactions", &[]),
				("push_transaction", &["tx", "fluff"]),
				("testmempoolaccept", &["request"]),
			],
		)
		.unwrap_or_else(|err| panic!("{}", err));
	}};
}
