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

use mwc_crates::ctrlc;
/// Mwc server commands processing
use mwc_util::cli::ArgMatchesExt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::Duration;

use mwc_crates::clap::ArgMatches;

use crate::cmd::error::Error;
use crate::cmd::utf8_arg_value;
use crate::tui::ui;
use mwc_config::GlobalConfig;
use mwc_crates::log::{error, info, warn};
use mwc_p2p::msg::PeerAddrs;
use mwc_p2p::PeerAddr;
use mwc_p2p::Seeding;
use mwc_util::logger::TuiLogBuffer;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

/// wrap below to allow UI to clean up on stop
pub fn start_server(
	context_id: u32,
	config: mwc_servers::ServerConfig,
	tui_logs: Option<TuiLogBuffer>,
	offline: bool,
	skip_start_blockchain_validation: bool,
) -> Result<(), Error> {
	start_server_tui(
		context_id,
		config,
		tui_logs,
		offline,
		skip_start_blockchain_validation,
	)
	.map_err(|e| Error::ServerStart(e.to_string()))
}

fn start_server_tui(
	context_id: u32,
	config: mwc_servers::ServerConfig,
	tui_logs: Option<TuiLogBuffer>,
	offline: bool,
	skip_start_blockchain_validation: bool,
) -> Result<(), mwc_node_workflow::Error> {
	let run_tui = config.run_tui.unwrap_or(false);
	let running = Arc::new(AtomicBool::new(true));
	let startup_stop_state = Arc::new(mwc_util::StopState::new());

	let signal_running = running.clone();
	let stop_state = startup_stop_state.clone();
	if let Err(e) = ctrlc::set_handler(move || {
		signal_running.store(false, Ordering::SeqCst);
		stop_state.stop();
		// Tor bootstrap observes a separate, process-wide shutdown token.
		// Cancel it before waiting for server cleanup.
		mwc_p2p::tor::arti::shutdown_arti();
		// The UI controller releases the server on the same path as 'q'.
		if !run_tui {
			mwc_node_workflow::server::release_server(context_id);
		}
	}) {
		return Err(mwc_node_workflow::Error::ServerError(format!(
			"Error setting handler for both SIGINT (Ctrl+C) and SIGTERM (kill): {}",
			e
		)));
	}

	info!("Creating MWC node server...");
	if let Err(e) = mwc_node_workflow::server::create_server(
		context_id,
		config.clone(),
		startup_stop_state,
		skip_start_blockchain_validation,
	) {
		if !running.load(Ordering::SeqCst) {
			warn!("Received SIGINT (Ctrl+C) or SIGTERM (kill).");
			mwc_node_workflow::server::release_server(context_id);
			return Err(mwc_node_workflow::Error::ServerError(format!(
				"Server start was cancelled, {}",
				e
			)));
		}
		return Err(e);
	}
	if !running.load(Ordering::SeqCst) {
		warn!("Received SIGINT (Ctrl+C) or SIGTERM (kill).");
		mwc_node_workflow::server::release_server(context_id);
		return Err(mwc_node_workflow::Error::ServerError(
			"Server start was cancelled".into(),
		));
	}

	let res = (|| {
		if !offline && config.tor_config.need_start_arti() {
			info!("Bootstrapping tor rich client Arti...");
			mwc_node_workflow::server::start_tor(&config.tor_config, &config.db_root)?;
		}

		if !offline {
			info!("Starting listening peers...");
			mwc_node_workflow::server::start_listen_peers(context_id)?;
			info!("Starting discovery peers...");
			mwc_node_workflow::server::start_discover_peers(context_id)?;
			info!("Starting syncyng...");
			mwc_node_workflow::server::start_sync_monitoring(context_id)?;

			info!("Starting node API...");
			mwc_node_workflow::server::start_rest_api(context_id)?;

			info!("Starting dandellion...");
			mwc_node_workflow::server::start_dandelion(context_id)?;

			if config
				.stratum_mining_config
				.enable_stratum_server
				.unwrap_or(false)
			{
				info!("Starting stratum server...");
				mwc_node_workflow::server::start_stratum(context_id)?;
			}
		}
		info!("MC node is started and running");

		// Run the UI controller.. here for now for simplicity to access
		// everything it might need
		if run_tui {
			warn!("Starting MWC UI...");

			match tui_logs {
				Some(tui_logs) => {
					let mut controller =
						ui::Controller::new(context_id, tui_logs).map_err(|e| {
							error!("{}", e);
							mwc_node_workflow::Error::UIError(e)
						})?;
					controller.run(context_id, &running);
					Ok(())
				}
				None => {
					let msg = "Internal error, tui_logs is not set properly";
					error!("{}", msg);
					Err(mwc_node_workflow::Error::UIError(msg.to_string()))
				}
			}
		} else {
			warn!("Running MWC w/o UI...");

			while running.load(Ordering::SeqCst) {
				thread::sleep(Duration::from_millis(300));
			}
			warn!("Received SIGINT (Ctrl+C) or SIGTERM (kill).");
			mwc_node_workflow::server::release_server(context_id);
			Ok(())
		}
	})();

	if res.is_err() {
		mwc_node_workflow::server::release_server(context_id);
	}
	res
}

/// Handles the server part of the command line, mostly running, starting and
/// stopping the Mwc blockchain server. Processes all the command line
/// arguments to build a proper configuration and runs Mwc with that
/// configuration.
pub fn server_command(
	context_id: u32,
	server_args: Option<&ArgMatches>,
	global_config: GlobalConfig,
	tui_logs: Option<TuiLogBuffer>,
	skip_start_blockchain_validation: bool,
) -> Result<(), Error> {
	// just get defaults from the global config
	let mut server_config = global_config.members.server.clone();
	let mut offline = false;

	if let Some(a) = server_args {
		let value_of = |name| {
			a.value_of_os(name)
				.map(|value| utf8_arg_value(name, value))
				.transpose()
		};

		if let Some(port) = value_of("port")? {
			server_config.p2p_config.port = port.parse().map_err(|e| {
				Error::ArgumentError(format!("Invalid value at 'port' value {}, {}", port, e))
			})?;
		}

		match (value_of("api_host")?, value_of("api_port")?) {
			(Some(host), Some(port)) => {
				server_config.api_http_addr = api_http_addr_from_host_port(host, port)?;
			}
			(None, Some(_)) => {
				return Err(Error::ArgumentError(
					"--api_port requires --api_host so API binding is explicit".into(),
				));
			}
			(Some(_), None) => {
				return Err(Error::ArgumentError(
					"--api_host requires --api_port so API binding is explicit".into(),
				));
			}
			(None, None) => {}
		}

		if let Some(wallet_url) = value_of("wallet_url")? {
			server_config.stratum_mining_config.wallet_listener_url = wallet_url.to_string();
		}

		if let Some(seeds) = a.values_of_os("seed") {
			let peers = seeds
				.map(|s| {
					let s = utf8_arg_value("seed", s)?;
					s.parse().map(PeerAddr::Ip).map_err(|e| {
						Error::ArgumentError(format!("Invalid value at 'seed' value {}, {}", s, e))
					})
				})
				.collect::<Result<Vec<_>, _>>()?;
			server_config.p2p_config.seeding_type = Seeding::List;
			server_config.p2p_config.seeds = Some(PeerAddrs { peers });
		}

		offline = a.is_present("offline");
	}

	if offline {
		warn!("Running in offline mode! Not connecting to any peers.");
	}

	if let Some(a) = server_args {
		match a.subcommand() {
			Some(("run", _)) => {
				start_server(
					context_id,
					server_config,
					tui_logs,
					offline,
					skip_start_blockchain_validation,
				)?;
			}
			None => {
				return Err(Error::ArgumentError(
					"Subcommand required, use 'mwc help server' for details".into(),
				));
			}
			Some((cmd, _)) => {
				return Err(Error::ArgumentError(format!(
					"Unknown server command '{}', use 'mwc help server' for details",
					cmd
				)));
			}
		}
	} else {
		start_server(
			context_id,
			server_config,
			tui_logs,
			offline,
			skip_start_blockchain_validation,
		)?;
	}
	Ok(())
}

fn api_http_addr_from_host_port(api_host: &str, api_port: &str) -> Result<String, Error> {
	let host = api_host.trim();
	let host = host
		.strip_prefix('[')
		.and_then(|host| host.strip_suffix(']'))
		.unwrap_or(host);
	if host.is_empty() {
		return Err(Error::ArgumentError(
			"Invalid value for --api_host: host must not be empty".into(),
		));
	}

	let ip = host.parse::<IpAddr>().map_err(|e| {
		Error::ArgumentError(format!(
			"Invalid value for --api_host '{}': {}",
			api_host, e
		))
	})?;
	let port = api_port.parse::<u16>().map_err(|e| {
		Error::ArgumentError(format!(
			"Invalid value for --api_port '{}': {}",
			api_port, e
		))
	})?;

	Ok(SocketAddr::new(ip, port).to_string())
}

#[cfg(all(test, unix))]
mod tests {
	use super::*;
	use mwc_crates::clap::builder::OsStringValueParser;
	use mwc_crates::clap::{Arg, ArgAction, Command};
	use mwc_crates::yaml_rust2::YamlLoader;
	use mwc_util::cli::command_from_yaml;
	use std::ffi::OsString;
	use std::os::unix::ffi::OsStringExt;

	fn server_command_with_args(args: Vec<OsString>) -> Result<(), Error> {
		let yaml = YamlLoader::load_from_str(include_str!("../mwc.yml")).unwrap();
		let matches = command_from_yaml(&yaml[0])
			.try_get_matches_from(args)
			.unwrap();
		// Omitting the run subcommand validates arguments without starting services.
		let server_args = matches.subcommand_matches("server").unwrap();
		server_command(0, Some(server_args), GlobalConfig::default(), None, false)
	}

	#[test]
	fn server_command_rejects_non_utf8_values() {
		for name in ["port", "api_host", "api_port", "wallet_url", "seed"] {
			let result = server_command_with_args(vec![
				"mwc".into(),
				"server".into(),
				format!("--{}", name).into(),
				OsString::from_vec(vec![0xff]),
			]);
			match result {
				Err(Error::ArgumentError(message)) => assert_eq!(
					message,
					format!("Invalid value for --{}: value must be valid UTF-8", name)
				),
				other => panic!(
					"expected UTF-8 argument error for --{}, got {:?}",
					name, other
				),
			}
		}
	}

	#[test]
	fn server_command_rejects_non_utf8_after_valid_seed() {
		let matches = Command::new("server")
			.arg(
				Arg::new("seed")
					.long("seed")
					.action(ArgAction::Append)
					.value_parser(OsStringValueParser::new()),
			)
			.try_get_matches_from(vec![
				OsString::from("server"),
				"--seed".into(),
				"127.0.0.1:3414".into(),
				"--seed".into(),
				OsString::from_vec(vec![0xff]),
			])
			.unwrap();
		assert_eq!(matches.values_of_os("seed").unwrap().count(), 2);
		let result = server_command(0, Some(&matches), GlobalConfig::default(), None, false);
		match result {
			Err(Error::ArgumentError(message)) => assert_eq!(
				message,
				"Invalid value for --seed: value must be valid UTF-8"
			),
			other => panic!(
				"expected UTF-8 argument error for later seed, got {:?}",
				other
			),
		}
	}

	#[test]
	fn server_command_accepts_valid_text_values() {
		let result = server_command_with_args(
			[
				"mwc",
				"server",
				"--port",
				"3414",
				"--api_host",
				"::1",
				"--api_port",
				"3413",
				"--wallet_url",
				"http://localhost:3415/кошелёк",
				"--seed",
				"[::1]:3414",
			]
			.iter()
			.map(OsString::from)
			.collect(),
		);
		match result {
			Err(Error::ArgumentError(message)) => assert_eq!(
				message,
				"Subcommand required, use 'mwc help server' for details"
			),
			other => panic!(
				"expected arguments to reach subcommand validation, got {:?}",
				other
			),
		}
	}
}
