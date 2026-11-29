use xodus::bcrypt::microsoft_public_keys_iter;

use std::process::ExitCode;
use tokio::fs::File;

pub async fn run(path: String) -> ExitCode {
    let file = match File::open(path).await {
        Ok(f) => f,
        Err(e) => {
            tracing::error!("Failed to open MSIXVC file: {e:?}");
            return ExitCode::FAILURE;
        }
    };

    let verifier = match msixvc_new::header::read_header(file).await {
        Ok(v) => v,
        Err(e) => {
            tracing::error!("Failed to read MSIXVC header: {e:?}");
            return ExitCode::FAILURE;
        }
    };

    let header = match verifier.unlock_any(microsoft_public_keys_iter()) {
        Some(h) => h,
        None => {
            tracing::error!("Failed to verify MSIXVC header: {verifier:?}");
            return ExitCode::FAILURE;
        }
    };

    let header = match header.parse() {
        Ok(h) => h,
        Err(e) => {
            tracing::error!("Failed to parse MSIXVC header: {e:?}");
            return ExitCode::FAILURE;
        }
    };

    println!("header: {header:#?}");

    ExitCode::SUCCESS
}
