//! `locksmith model ...` subcommands. Phase E.4 (v2.0.0).
//!
//! Symmetric to [`crate::commands::tool`] — same surface, kind=model.
//! All dispatch goes through [`crate::commands::registration`].

use clap::Subcommand;

use crate::client::{CliClient, CliError};
use crate::commands::registration::{self, CliKind, PutOpts, RequestPolicyOpts};
use crate::output::Format;

#[derive(Subcommand)]
pub enum ModelCmd {
    /// List configured models.
    List,
    /// Show one model by name.
    Get {
        /// Registration name.
        name: String,
    },
    /// Register or update a model. `--auth` is required (use `none` for authless).
    Put {
        /// Registration name.
        name: String,
        #[command(flatten)]
        opts: Box<PutOpts>,
    },
    /// Set (--allow, optional --deny), show (--show) or clear (--clear) the
    /// route's request policy: which methods and paths agents may call.
    RequestPolicy {
        /// Registration name.
        name: String,
        #[command(flatten)]
        opts: RequestPolicyOpts,
    },
    /// Seal the route's own key (a broker key) read from stdin.
    SetKey {
        /// Registration name.
        name: String,
        /// Send the key in this header instead of `Authorization: Bearer`.
        #[arg(long)]
        header: Option<String>,
    },
    /// Delete a model.
    Delete {
        /// Registration name.
        name: String,
    },
    /// Re-enable a previously-disabled model.
    Enable {
        /// Registration name.
        name: String,
    },
}

pub async fn run(client: &CliClient, format: Format, cmd: ModelCmd) -> Result<(), CliError> {
    match cmd {
        ModelCmd::List => registration::do_list(client, format, CliKind::Model).await,
        ModelCmd::Get { name } => registration::do_get(client, format, CliKind::Model, &name).await,
        ModelCmd::RequestPolicy { name, opts } => {
            registration::do_request_policy(client, format, CliKind::Model, &name, opts).await
        }
        ModelCmd::SetKey { name, header } => {
            registration::do_set_key(client, format, CliKind::Model, &name, header).await
        }
        ModelCmd::Put { name, opts } => {
            registration::do_put(client, format, CliKind::Model, &name, *opts).await
        }
        ModelCmd::Delete { name } => {
            registration::do_delete(client, format, CliKind::Model, &name).await
        }
        ModelCmd::Enable { name } => {
            registration::do_enable(client, format, CliKind::Model, &name).await
        }
    }
}
