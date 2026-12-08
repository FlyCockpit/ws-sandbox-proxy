//! `wssp sandbox capture`: a sandbox into a template you own or a new private one.

use anyhow::Result;
use serde_json::{Value, json};

use super::{await_operation, client, segment, shell_quote};
use crate::api::{Method, MutationReceipt};
use crate::commands::resolve::{self, Resource, field};
use crate::commands::template::{parse_slug, write_error};
use crate::output;

#[derive(Debug, clap::Args)]
#[command(group(clap::ArgGroup::new("capture_target").required(true).args(["template", "new_template"])))]
pub struct Args {
    /// Sandbox id.
    pub id: String,
    /// Existing template id, slug or name.
    #[arg(long, value_name = "T")]
    pub template: Option<String>,
    /// Create a private template with this slug; choose --template or --new-template.
    #[arg(long, value_name = "SLUG", value_parser = parse_slug)]
    pub new_template: Option<String>,
    /// New template label (default: the slug).
    #[arg(long, requires = "new_template", conflicts_with = "template")]
    pub label: Option<String>,
    /// Extra absolute guest path to scrub (repeatable).
    #[arg(long, value_name = "GUEST_PATH")]
    pub scrub: Vec<String>,
    /// Revision default disk in GiB.
    #[arg(long, value_name = "GiB")]
    pub default_disk: Option<u32>,
    /// Wait for capture to finish and print the resulting revision.
    #[arg(long)]
    pub wait: bool,
    /// Emit JSON instead of human-readable text.
    #[arg(long)]
    pub json: bool,
}

pub(super) fn run(args: &Args) -> Result<()> {
    let client = client(args.json)?;
    let id = segment(&args.id)?;
    let mut body = json!({});
    let template = if let Some(template) = &args.template {
        let resolved = resolve::resolve(&client, Resource::Template, template)?;
        let id = resolve::id_or_value(resolved.as_ref(), template)?.to_owned();
        body["templateId"] = id.clone().into();
        id
    } else if let Some(slug) = &args.new_template {
        body["newTemplate"] = json!({"slug": slug, "label": args.label.as_ref().unwrap_or(slug)});
        slug.clone()
    } else {
        anyhow::bail!("choose --template or --new-template");
    };
    if !args.scrub.is_empty() {
        body["scrubPaths"] = Value::from(args.scrub.clone());
    }
    if let Some(disk) = args.default_disk {
        body["defaultDiskGiB"] = disk.into();
    }
    let receipt: MutationReceipt = client
        .mutate(Method::Post, &format!("/v1/sandboxes/{id}/capture"), &body)
        .map_err(|error| {
            if crate::api::api_error_of(&error)
                .is_some_and(|api| api.code == "template.community_managed")
            {
                error.context("use --new-template <slug> to capture into a new private template")
            } else {
                write_error(error)
            }
        })?;
    if !args.wait {
        return if args.json {
            output::json(&receipt)
        } else {
            output::line(format!(
                "capture accepted (operation {}, {}); follow: GET /v1/operations/{} (or use --wait on submission)",
                output::remote_message(&receipt.operation_id),
                output::remote_message(&receipt.state),
                output::remote_message(&receipt.operation_id)
            ))
        };
    }
    let operation = await_operation(&client, &receipt.operation_id)?;
    if args.json {
        return output::json(&operation);
    }
    output::line(format!(
        "revision: {}",
        field(&operation, "capturedRevisionId")
    ))?;
    for path in operation["symlinkedPaths"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
    {
        output::diagnostic(format!(
            "scrub removed symlink `{}`",
            output::remote_message(path)
        ))?;
    }
    output::line(format!(
        "template: {}; inspect: wssp template get {}",
        output::remote_message(&template),
        shell_quote(&output::remote_message(&template))
    ))
}
