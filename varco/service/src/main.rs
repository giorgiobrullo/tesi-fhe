//! Varco server: evaluates encrypted queries against a plaintext gallery over local HTTP.
//! The trusted client validates its own inputs and decodes the encrypted 0/ID answer.

mod cli;
mod client_commands;
mod evaluation;
mod gallery;
mod http;
mod http_request;
mod keygen;
mod keys;
mod metadata;
mod routes;
mod runtime;

fn main() -> std::process::ExitCode {
    match cli::run(std::env::args().skip(1).collect()) {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("{error}");
            std::process::ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests;
#[cfg(test)]
mod threshold_tests;
