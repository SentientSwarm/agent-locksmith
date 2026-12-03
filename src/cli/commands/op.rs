//! `locksmith op refresh [--reference <ref>]` — re-read `op://` references
//! (AGENT-477). The daemon never re-reads on its own; this is how an
//! operator says a secret changed in 1Password.

use clap::Subcommand;
use serde_json::{Value, json};

use crate::client::{Auth, CliClient, CliError};
use crate::output::{Format, print};

#[derive(Subcommand)]
pub enum OpCmd {
    /// Re-read one `op://` reference, or every reference in use.
    Refresh {
        /// Reference to re-read; omit for all references in use.
        #[arg(long)]
        reference: Option<String>,
    },
}

pub async fn run(client: &CliClient, format: Format, cmd: OpCmd) -> Result<(), CliError> {
    let token = CliClient::op_token()?;
    let op = Auth::Operator(&token);
    match cmd {
        OpCmd::Refresh { reference } => {
            let body = match reference {
                Some(r) => json!({ "reference": r }),
                None => json!({}),
            };
            let resp: Value = client
                .json("POST", "/admin/operator/op/refresh", op, Some(&body))
                .await?;
            let results = resp["results"].as_array().cloned().unwrap_or_default();
            let failed = results.iter().any(|r| r["status"] != "refreshed");
            match format {
                Format::Table => {
                    if results.is_empty() {
                        println!("(no references in use)");
                    }
                    for r in &results {
                        println!(
                            "{}\t{}",
                            r["reference"].as_str().unwrap_or("?"),
                            r["status"].as_str().unwrap_or("?")
                        );
                    }
                }
                _ => print(&resp, format),
            }
            if failed {
                return Err(CliError::Io(std::io::Error::other(
                    "one or more references failed to refresh",
                )));
            }
        }
    }
    Ok(())
}
