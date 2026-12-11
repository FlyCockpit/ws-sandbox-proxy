//! `wssp sandbox ports …`: the preview tunnel routes of a sandbox
//! (`/v1/sandboxes/{id}/tunnel`, docs/guide/tunnels.md).

use anyhow::Result;
use serde::Serialize;
use serde_json::Value;

use super::{client, str_field};
use crate::api::{Method, SANDBOX_NOT_FOUND};
use crate::commands::resolve::sandbox_action;
use crate::output;

#[derive(Debug, clap::Args)]
pub struct Args {
    #[command(subcommand)]
    pub command: PortsCommand,
}

#[derive(Debug, clap::Subcommand)]
pub enum PortsCommand {
    /// Show the tunnel: exposed ports, state and preview URLs.
    Get(IdArgs),
    /// Expose declared ports through the tunnel (default: every declared port).
    Expose(ExposeArgs),
    /// Declare or remove preview ports. Adding the first port enables tunnels on a running sandbox.
    Set(SetArgs),
    /// Close the tunnel; every link to it stops working.
    Close(IdArgs),
    /// Mint a short-lived access link to one exposed port and print it.
    Link(LinkArgs),
}

#[derive(Debug, clap::Args)]
pub struct IdArgs {
    /// Sandbox id or exact name.
    pub id: String,
    /// Emit JSON instead of human-readable text.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, clap::Args)]
pub struct ExposeArgs {
    /// Sandbox id or exact name.
    pub id: String,
    /// Declared ports to expose (default: all of them).
    #[arg(value_name = "PORT")]
    pub ports: Vec<u16>,
    /// Emit JSON instead of human-readable text.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, clap::Args)]
#[command(group(clap::ArgGroup::new("change").required(true).multiple(true).args(["add", "remove"])))]
pub struct SetArgs {
    /// Sandbox id or exact name.
    pub id: String,
    /// Port to declare (repeatable).
    #[arg(long, value_name = "PORT")]
    pub add: Vec<u16>,
    /// Port to stop declaring (repeatable); removing an exposed port replaces the tunnel.
    #[arg(long, value_name = "PORT")]
    pub remove: Vec<u16>,
    /// Emit JSON instead of human-readable text.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, clap::Args)]
pub struct LinkArgs {
    /// Sandbox id or exact name.
    pub id: String,
    /// The exposed port the link opens.
    pub port: u16,
    /// Seconds the link can be redeemed, 30–3600 (default 60).
    #[arg(long, value_name = "S")]
    pub ttl: Option<u32>,
    /// Let the link be opened more than once.
    #[arg(long)]
    pub multi_use: bool,
    /// Seconds the browser session it grants lasts, 60–86400 (default 3600).
    #[arg(long, value_name = "S")]
    pub session_ttl: Option<u32>,
    /// Emit JSON instead of human-readable text.
    #[arg(long)]
    pub json: bool,
}

/// `exposeTunnelBodySchema`.
#[derive(Serialize)]
struct ExposeBody<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    ports: Option<&'a [u16]>,
}

/// `updateTunnelPortsBodySchema`.
#[derive(Serialize)]
struct PortsBody<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    add: Option<&'a [u16]>,
    #[serde(skip_serializing_if = "Option::is_none")]
    remove: Option<&'a [u16]>,
}

/// `createTunnelLinkBodySchema`.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct LinkBody {
    port: u16,
    #[serde(skip_serializing_if = "Option::is_none")]
    ttl_seconds: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    single_use: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    session_ttl_seconds: Option<u32>,
}

pub fn run(args: &Args) -> Result<()> {
    match &args.command {
        PortsCommand::Get(args) => {
            let client = client(args.json)?;
            let tunnel: Value = sandbox_action(&client, &args.id, SANDBOX_NOT_FOUND, |id| {
                client.get(&format!("/v1/sandboxes/{id}/tunnel"), &[])
            })?;
            print_tunnel(&tunnel, args.json)
        }
        PortsCommand::Expose(args) => {
            let client = client(args.json)?;
            let body = ExposeBody {
                ports: (!args.ports.is_empty()).then_some(args.ports.as_slice()),
            };
            let tunnel: Value = sandbox_action(&client, &args.id, SANDBOX_NOT_FOUND, |id| {
                client.send(
                    Method::Put,
                    &format!("/v1/sandboxes/{id}/tunnel"),
                    Some(&body),
                )
            })?;
            print_tunnel(&tunnel, args.json)
        }
        PortsCommand::Set(args) => {
            let client = client(args.json)?;
            let body = PortsBody {
                add: (!args.add.is_empty()).then_some(args.add.as_slice()),
                remove: (!args.remove.is_empty()).then_some(args.remove.as_slice()),
            };
            let ports: Value = sandbox_action(&client, &args.id, SANDBOX_NOT_FOUND, |id| {
                client.send(
                    Method::Post,
                    &format!("/v1/sandboxes/{id}/tunnel/ports"),
                    Some(&body),
                )
            })?;
            if args.json {
                return output::json(&ports);
            }
            output::line(declared_ports_line(&ports))
        }
        PortsCommand::Close(args) => {
            let client = client(args.json)?;
            let tunnel: Value = sandbox_action(&client, &args.id, SANDBOX_NOT_FOUND, |id| {
                client.send(
                    Method::Delete,
                    &format!("/v1/sandboxes/{id}/tunnel"),
                    None::<&Value>,
                )
            })?;
            print_tunnel(&tunnel, args.json)
        }
        PortsCommand::Link(args) => {
            let client = client(args.json)?;
            let body = LinkBody {
                port: args.port,
                ttl_seconds: args.ttl,
                single_use: args.multi_use.then_some(false),
                session_ttl_seconds: args.session_ttl,
            };
            let link: Value = sandbox_action(&client, &args.id, SANDBOX_NOT_FOUND, |id| {
                client.send(
                    Method::Post,
                    &format!("/v1/sandboxes/{id}/tunnel/links"),
                    Some(&body),
                )
            })?;
            if args.json {
                return output::json(&link);
            }
            output::line(output::remote_text(str_field(&link, "url")))?;
            output::diagnostic(link_notice(&link))
        }
    }
}

fn join_ports(ports: Option<&Value>) -> String {
    let ports: Vec<String> = ports
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .map(|port| output::remote_text(&port.to_string()))
        .collect();
    if ports.is_empty() {
        "none".to_owned()
    } else {
        ports.join(", ")
    }
}

fn print_tunnel(tunnel: &Value, json: bool) -> Result<()> {
    if json {
        return output::json(tunnel);
    }
    for line in tunnel_lines(tunnel) {
        output::line(line)?;
    }
    Ok(())
}

fn declared_ports_line(ports: &Value) -> String {
    format!(
        "declared ports: {} (revision {}, {})",
        join_ports(ports.get("ports")),
        output::remote_text(&ports.get("revision").unwrap_or(&Value::Null).to_string()),
        output::remote_text(str_field(ports, "state"))
    )
}

fn link_notice(link: &Value) -> String {
    format!(
        "wssp: {} link, expires {}; treat it as a secret",
        if link.get("singleUse").and_then(Value::as_bool) == Some(false) {
            "multi-use"
        } else {
            "single-use"
        },
        output::remote_text(str_field(link, "expiresAt"))
    )
}

fn tunnel_lines(tunnel: &Value) -> Vec<String> {
    let mut lines = vec![
        format!("state: {}", output::remote_text(str_field(tunnel, "state"))),
        format!("ports: {}", join_ports(tunnel.get("ports"))),
    ];
    if let Some(error) = tunnel.get("lastError").and_then(Value::as_str) {
        lines.push(format!("last error: {}", output::remote_text(error)));
    }
    for url in tunnel
        .get("urls")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        lines.push(format!(
            "{} {}",
            output::remote_text(&url.get("port").unwrap_or(&Value::Null).to_string()),
            output::remote_text(str_field(url, "url"))
        ));
    }
    lines
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_tunnel_fields_are_one_line() {
        let hostile = "value\u{202e}\x1b\n\tforged";
        let tunnel = serde_json::json!({
            "state":hostile,"lastError":hostile,"ports":[hostile],
            "urls":[{"port":hostile,"url":hostile}],
            "revision":hostile,"expiresAt":hostile
        });
        for line in tunnel_lines(&tunnel)
            .into_iter()
            .chain([declared_ports_line(&tunnel), link_notice(&tunnel)])
        {
            let line = crate::output::one_line(&line);
            assert!(
                !line.trim_end().chars().any(output::is_terminal_unsafe),
                "{line:?}"
            );
            assert!(line.contains("\\u202e"));
        }
        assert_eq!(tunnel["state"], hostile);
        assert_eq!(join_ports(Some(&serde_json::json!([80, 443]))), "80, 443");
        assert_eq!(tunnel_lines(&Value::Null), ["state: -", "ports: none"]);
    }
}
