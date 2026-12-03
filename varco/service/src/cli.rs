//! Validate the complete command line before initializing the numerical runtime.
use crate::{client_commands, http, keygen, runtime};
use std::path::Path;
use varco_wire::PROBE_DIM;

const USAGE: &str = "uso: varco-server keygen <dir> | encrypt <dir> <probe.txt> <out> | decrypt <dir> <esito.ct> | serve <porta> [dim] [T_default]";

#[derive(Debug)]
enum Command<'a> {
    Help,
    Keygen(&'a str),
    Encrypt {
        directory: &'a str,
        probe: &'a str,
        output: &'a str,
    },
    Decrypt {
        directory: &'a str,
        ciphertext: &'a str,
    },
    Serve {
        port: u16,
        dimension: usize,
        threshold: i64,
    },
}

fn parse(arguments: &[String]) -> Result<Command<'_>, String> {
    let args: Vec<&str> = arguments.iter().map(String::as_str).collect();
    match args.as_slice() {
        ["--help"] | ["-h"] => Ok(Command::Help),
        ["keygen", directory] => Ok(Command::Keygen(directory)),
        ["encrypt", directory, probe, output] => Ok(Command::Encrypt {
            directory,
            probe,
            output,
        }),
        ["decrypt", directory, ciphertext] => Ok(Command::Decrypt {
            directory,
            ciphertext,
        }),
        ["serve", port, optional @ ..] if optional.len() <= 2 => {
            let port = port
                .parse()
                .map_err(|_| "la porta deve essere un intero in 0..65535")?;
            let dimension = optional
                .first()
                .unwrap_or(&"512")
                .parse::<usize>()
                .map_err(|_| "dim deve essere un intero")?;
            if dimension != PROBE_DIM {
                return Err(format!("varco-server supporta dim={PROBE_DIM}"));
            }
            let threshold = optional
                .get(1)
                .unwrap_or(&"0")
                .parse()
                .map_err(|_| "T_default deve essere un intero i64")?;
            Ok(Command::Serve {
                port,
                dimension,
                threshold,
            })
        }
        _ => Err(format!(
            "comando sconosciuto o argomenti incompleti\n{USAGE}"
        )),
    }
}

pub(crate) fn run(arguments: Vec<String>) -> Result<(), String> {
    let command = parse(&arguments)?;
    if matches!(command, Command::Help) {
        println!("{USAGE}");
        return Ok(());
    }
    runtime::initialize_process()?;
    match command {
        Command::Help => unreachable!("help returns before numerical initialization"),
        Command::Keygen(directory) => keygen::generate(Path::new(directory)),
        Command::Encrypt {
            directory,
            probe,
            output,
        } => client_commands::encrypt(directory, probe, output),
        Command::Decrypt {
            directory,
            ciphertext,
        } => client_commands::decrypt(directory, ciphertext),
        Command::Serve {
            port,
            dimension,
            threshold,
        } => http::serve(port, dimension, threshold)?,
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(values: &[&str]) -> Vec<String> {
        values.iter().map(|value| (*value).into()).collect()
    }

    #[test]
    fn every_command_rejects_missing_and_excess_arguments_without_panicking() {
        for command in ["keygen", "encrypt", "decrypt", "serve"] {
            assert!(parse(&args(&[command])).is_err(), "{command}");
            assert!(
                parse(&args(&[command, "a", "b", "c", "d", "e", "f"])).is_err(),
                "{command}"
            );
        }
        assert!(parse(&[]).is_err());
        assert!(parse(&args(&["unknown"])).is_err());
    }

    #[test]
    fn invalid_numeric_arguments_and_profiles_are_rejected_before_runtime_setup() {
        for values in [
            vec!["serve", "no"],
            vec!["serve", "65536"],
            vec!["serve", "9005", "1"],
            vec!["serve", "9005", "512", "no"],
            vec!["encrypt", "keys", "probe", "out", "full51"],
        ] {
            assert!(parse(&args(&values)).is_err(), "{values:?}");
        }
    }

    #[test]
    fn documented_server_defaults_and_explicit_threshold_are_preserved() {
        assert!(matches!(
            parse(&args(&["serve", "9005"])).unwrap(),
            Command::Serve {
                port: 9005,
                dimension: 512,
                threshold: 0
            }
        ));
        assert!(matches!(
            parse(&args(&["serve", "9005", "512", "-4"])).unwrap(),
            Command::Serve { threshold: -4, .. }
        ));
        assert!(matches!(
            parse(&args(&["decrypt", "keys", "result"])).unwrap(),
            Command::Decrypt {
                directory: "keys",
                ciphertext: "result"
            }
        ));
        assert!(matches!(parse(&args(&["--help"])).unwrap(), Command::Help));
    }
}
