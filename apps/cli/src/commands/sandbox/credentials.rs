//! `wssp sandbox credentials attach|free`: attach or free a saved tool sign-in
//! on a sandbox (`POST /v1/sandboxes/{id}/credentials`,
//! `DELETE /v1/sandboxes/{id}/credentials/{credentialId}`).

use anyhow::Result;
use serde::Serialize;
use serde_json::{Value, json};

use super::{await_operation, client, segment};
use crate::api::{Method, MutationReceipt, SANDBOX_NOT_FOUND};
use crate::commands::credentials::{credential_use_error, resolve_credential};
use crate::commands::resolve::sandbox_action;
use crate::output;

#[derive(Debug, clap::Args)]
pub struct Args {
    #[command(subcommand)]
    pub command: SandboxCredentialsCommand,
}

#[derive(Debug, clap::Subcommand)]
pub enum SandboxCredentialsCommand {
    /// Attach a saved tool sign-in to a sandbox (requires `credentials:use` and `sandboxes:manage`).
    Attach(AttachArgs),
    /// Free an attached tool sign-in from a sandbox (requires `credentials:use` and `sandboxes:manage`).
    Free(FreeArgs),
}

#[derive(Debug, clap::Args)]
pub struct AttachArgs {
    /// Sandbox id or exact name.
    pub id: String,
    /// Tool sign-in id or name.
    #[arg(value_name = "LOGIN", required_unless_present = "credential_flag")]
    pub credential: Option<String>,
    /// Tool sign-in id or name (alternative to the positional login).
    #[arg(
        long = "credential",
        value_name = "LOGIN",
        conflicts_with = "credential"
    )]
    pub credential_flag: Option<String>,
    /// Pin a specific provider account id for this attach only.
    #[arg(long, value_name = "ACCOUNT_ID")]
    pub account: Option<String>,
    /// Pin a specific credential instance id for this attach only.
    #[arg(long, value_name = "INSTANCE_ID")]
    pub instance: Option<String>,
    /// Wait until the attach operation finishes.
    #[arg(long)]
    pub wait: bool,
    /// Emit JSON instead of human-readable text.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, clap::Args)]
pub struct FreeArgs {
    /// Sandbox id or exact name.
    pub id: String,
    /// Tool sign-in id or name.
    #[arg(value_name = "LOGIN", required_unless_present = "credential_flag")]
    pub credential: Option<String>,
    /// Tool sign-in id or name (alternative to the positional login).
    #[arg(
        long = "credential",
        value_name = "LOGIN",
        conflicts_with = "credential"
    )]
    pub credential_flag: Option<String>,
    /// Tear down without copying updated login files back to the vault.
    #[arg(long)]
    pub skip_capture: bool,
    /// Wait until the free operation finishes.
    #[arg(long)]
    pub wait: bool,
    /// Emit JSON instead of human-readable text.
    #[arg(long)]
    pub json: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct AttachBody<'a> {
    credential_id: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    account_id: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    instance_id: Option<&'a str>,
}

pub(super) fn run(args: &Args) -> Result<()> {
    match &args.command {
        SandboxCredentialsCommand::Attach(args) => attach(args),
        SandboxCredentialsCommand::Free(args) => free(args),
    }
}

fn attach(args: &AttachArgs) -> Result<()> {
    let client = client(args.json)?;
    let selector = args
        .credential
        .as_deref()
        .or(args.credential_flag.as_deref());
    let selector = selector.ok_or_else(|| anyhow::anyhow!("a tool sign-in is required"))?;
    let (credential_id, unresolved) = resolve_credential(&client, selector)?;
    let account_id = args.account.as_deref().map(segment).transpose()?;
    let instance_id = args.instance.as_deref().map(segment).transpose()?;
    let body = AttachBody {
        credential_id: &credential_id,
        account_id,
        instance_id,
    };
    let receipt: MutationReceipt =
        sandbox_action(&client, &args.id, SANDBOX_NOT_FOUND, |sandbox_id| {
            client.mutate(
                Method::Post,
                &format!("/v1/sandboxes/{sandbox_id}/credentials"),
                &body,
            )
        })
        .map_err(|error| credential_use_error(error, unresolved))?;
    finish_operation(&client, &receipt, "attach", args.wait, args.json)
}

fn free(args: &FreeArgs) -> Result<()> {
    let client = client(args.json)?;
    let selector = args
        .credential
        .as_deref()
        .or(args.credential_flag.as_deref());
    let selector = selector.ok_or_else(|| anyhow::anyhow!("a tool sign-in is required"))?;
    let (credential_id, unresolved) = resolve_credential(&client, selector)?;
    let body: Value = if args.skip_capture {
        json!({ "credentialCapture": "skip" })
    } else {
        json!({})
    };
    let receipt: MutationReceipt =
        sandbox_action(&client, &args.id, SANDBOX_NOT_FOUND, |sandbox_id| {
            client.mutate(
                Method::Delete,
                &format!(
                    "/v1/sandboxes/{sandbox_id}/credentials/{}",
                    segment(&credential_id)?
                ),
                &body,
            )
        })
        .map_err(|error| credential_use_error(error, unresolved))?;
    finish_operation(&client, &receipt, "free", args.wait, args.json)
}

fn finish_operation(
    client: &crate::api::Client,
    receipt: &MutationReceipt,
    verb: &str,
    wait: bool,
    json_mode: bool,
) -> Result<()> {
    if !wait {
        return if json_mode {
            output::json(receipt)
        } else {
            output::line(format!(
                "{verb} accepted (operation {}, {})",
                output::remote_message(&receipt.operation_id),
                output::remote_message(&receipt.state)
            ))
        };
    }
    let operation = await_operation(client, &receipt.operation_id)?;
    if json_mode {
        output::json(&operation)
    } else {
        output::line(format!(
            "{verb} succeeded (operation {})",
            output::remote_message(&receipt.operation_id)
        ))
    }
}
