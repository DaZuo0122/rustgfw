use clap::{Args, Parser, Subcommand, ValueEnum};
use rustgfw_core::{
    Verdict,
    inspect::InspectLimits,
    packet::Protocol,
    rules::{Rule, RulesLimits},
};
use std::{num::NonZeroU64, path::PathBuf, time::Duration};

#[cfg(target_os = "linux")]
const CLI_ABOUT: &str =
    "Packet and protocol inspection engine for Linux NFQUEUE and decoded HTTP/3 streams.";
#[cfg(target_os = "windows")]
const CLI_ABOUT: &str =
    "Packet and protocol inspection engine for Windows WinDivert and decoded HTTP/3 streams.";
#[cfg(not(any(target_os = "linux", target_os = "windows")))]
const CLI_ABOUT: &str = "Packet and protocol inspection engine for decoded HTTP/3 streams.";

#[derive(Debug, Parser)]
#[command(name = "rustgfw", version, about = CLI_ABOUT, propagate_version = true)]
pub struct Cli {
    /// Log filter directive (same syntax as RUST_LOG, e.g. info, debug, rustgfw_core=debug).
    #[arg(
        long,
        global = true,
        env = "RUST_LOG",
        default_value = "info",
        help_heading = "Logging"
    )]
    pub log_level: String,

    /// Log output format written to stderr.
    #[arg(
        long,
        global = true,
        env = "RUSTGFW_LOG_FORMAT",
        value_enum,
        default_value_t = LogFormat::Text,
        help_heading = "Logging"
    )]
    pub log_format: LogFormat,

    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum LogFormat {
    Text,
    Json,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum PolicyArg {
    Accept,
    Drop,
}

impl From<PolicyArg> for Verdict {
    fn from(value: PolicyArg) -> Self {
        match value {
            PolicyArg::Accept => Verdict::Accept,
            PolicyArg::Drop => Verdict::Drop,
        }
    }
}

#[cfg(target_os = "linux")]
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum NftHookArg {
    Input,
    Output,
    Forward,
}

#[cfg(target_os = "windows")]
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum WinDivertLayerArg {
    Network,
    Forward,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum ProtoFilter {
    Tcp,
    Udp,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Run packet inspection on a Linux NFQUEUE queue.
    #[cfg(target_os = "linux")]
    #[command(visible_alias = "nfq")]
    Nfqueue(NfqueueArgs),

    /// Run packet inspection using Windows WinDivert.
    #[cfg(target_os = "windows")]
    #[command(visible_alias = "wd")]
    Windivert(WinDivertArgs),

    /// Inspect line-delimited decoded HTTP/3 JSON events from stdin.
    #[command(visible_alias = "h3")]
    DecodedHttp3(DecodedHttp3Args),

    /// Validate a JSON expression rules file and show enabled analyzers.
    Check(CheckArgs),

    /// List available observable expression fields by analyzer.
    Fields(FieldsArgs),
}

#[cfg(target_os = "linux")]
#[derive(Debug, Args)]
pub struct NfqueueArgs {
    /// NFQUEUE queue number to bind.
    #[arg(short, long, default_value_t = 0)]
    pub queue: u16,

    /// Default verdict when no rule matches.
    #[arg(short, long, value_enum, default_value_t = PolicyArg::Accept)]
    pub policy: PolicyArg,

    /// Install and manage an isolated nftables hook for this queue.
    #[arg(long, value_enum)]
    pub nft: Option<NftHookArg>,

    /// Path to the nft executable used when --nft is enabled.
    #[arg(long, default_value = "/usr/sbin/nft")]
    pub nft_bin: PathBuf,

    /// Single reserved bit for conntrack mark dynamic offload (e.g. 0x80000000; requires --nft).
    #[arg(long, value_parser = parse_ctmark, requires = "nft")]
    pub ctmark: Option<u32>,

    #[command(flatten)]
    pub rules: RuleArgs,

    #[command(flatten)]
    pub limits: LimitArgs,
}

#[cfg(target_os = "windows")]
#[derive(Debug, Args)]
pub struct WinDivertArgs {
    /// Path to WinDivert.dll.
    #[arg(long, default_value = "WinDivert.dll")]
    pub dll: PathBuf,

    /// WinDivert capture layer.
    #[arg(short, long, value_enum, default_value_t = WinDivertLayerArg::Network)]
    pub layer: WinDivertLayerArg,

    /// Default verdict when no rule matches.
    #[arg(short, long, value_enum, default_value_t = PolicyArg::Accept)]
    pub policy: PolicyArg,

    #[command(flatten)]
    pub rules: RuleArgs,

    #[command(flatten)]
    pub limits: LimitArgs,
}

#[derive(Debug, Args)]
pub struct DecodedHttp3Args {
    /// Path to JSON expression rules file.
    #[arg(short, long, visible_alias = "rules-file", value_name = "PATH")]
    pub rules: PathBuf,

    #[command(flatten)]
    pub limits: LimitArgs,
}

#[derive(Debug, Args)]
pub struct CheckArgs {
    /// Path to JSON expression rules file to validate.
    #[arg(value_name = "RULES_FILE")]
    pub path: PathBuf,

    /// TCP reorder budget to evaluate warnings against (supports k/m suffixes, e.g. 128k).
    #[arg(long, value_parser = parse_byte_size, default_value_t = InspectLimits::default().reorder_bytes)]
    pub reorder_bytes: usize,

    /// Emit machine-readable JSON output.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct FieldsArgs {
    /// Filter fields by transport protocol.
    #[arg(long, value_enum)]
    pub proto: Option<ProtoFilter>,

    /// Filter fields by analyzer name (e.g. tls_behavior, udp_behavior, quic).
    #[arg(long)]
    pub analyzer: Option<String>,

    /// Emit machine-readable JSON output.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Default, Args)]
pub struct RuleArgs {
    /// Path to JSON expression rules file.
    #[arg(
        short,
        long,
        visible_alias = "rules-file",
        value_name = "PATH",
        help_heading = "Rules"
    )]
    pub rules: Option<PathBuf>,

    /// Ordered static transport rule in <tcp|udp|any>:<port|any>:<accept|drop> form (repeatable).
    #[arg(
        long = "rule",
        value_name = "SPEC",
        value_parser = parse_transport_rule,
        help_heading = "Rules"
    )]
    pub transport_rules: Vec<Rule>,

    /// Block matching plaintext HTTP Host (repeatable).
    #[arg(long = "http-host", value_name = "HOST", help_heading = "Rules")]
    pub http_hosts: Vec<String>,

    /// Block matching TLS ClientHello SNI (repeatable).
    #[arg(long = "tls-sni", value_name = "HOST", help_heading = "Rules")]
    pub tls_sni: Vec<String>,

    /// Block matching DNS query name on port 53 (repeatable).
    #[arg(long = "dns-name", value_name = "NAME", help_heading = "Rules")]
    pub dns_names: Vec<String>,
}

#[derive(Debug, Clone, Args)]
pub struct LimitArgs {
    /// Maximum concurrent application-layer inspection flows.
    #[arg(
        long,
        default_value_t = InspectLimits::default().max_flows,
        help_heading = "Resource Limits"
    )]
    pub inspect_flows: usize,

    /// Maximum concurrent transport-layer flows.
    #[arg(
        long,
        default_value_t = RulesLimits::default().max_flows,
        help_heading = "Resource Limits"
    )]
    pub transport_flows: usize,

    /// Idle timeout in seconds for both transport and inspection flow tables.
    #[arg(
        long,
        visible_alias = "flow-idle-seconds",
        default_value_t = NonZeroU64::new(InspectLimits::default().idle.as_secs()).expect("non-zero default idle"),
        help_heading = "Resource Limits"
    )]
    pub flow_idle: NonZeroU64,

    /// Per-direction TCP out-of-order reassembly byte budget (supports k/m suffixes, e.g. 128k).
    #[arg(
        long,
        value_parser = parse_byte_size,
        default_value_t = InspectLimits::default().reorder_bytes,
        help_heading = "Resource Limits"
    )]
    pub reorder_bytes: usize,

    /// Maximum plaintext HTTP/1 header bytes buffered per request/response.
    #[arg(
        long,
        value_parser = parse_nonzero_byte_size,
        default_value_t = 16_384,
        help_heading = "Resource Limits"
    )]
    pub http_header_bytes: usize,

    /// Maximum TLS ClientHello buffer bytes.
    #[arg(
        long,
        value_parser = parse_nonzero_byte_size,
        default_value_t = 131_072,
        help_heading = "Resource Limits"
    )]
    pub tls_buffer_bytes: usize,

    /// Maximum TCP DNS message buffer bytes.
    #[arg(
        long,
        value_parser = parse_nonzero_byte_size,
        default_value_t = 65_535,
        help_heading = "Resource Limits"
    )]
    pub dns_message_bytes: usize,

    /// Maximum SSH banner bytes inspected per direction.
    #[arg(
        long,
        value_parser = parse_nonzero_byte_size,
        default_value_t = 1_024,
        help_heading = "Resource Limits"
    )]
    pub ssh_banner_bytes: usize,
}

impl Default for LimitArgs {
    fn default() -> Self {
        let inspect = InspectLimits::default();
        let rules = RulesLimits::default();
        Self {
            inspect_flows: inspect.max_flows,
            transport_flows: rules.max_flows,
            flow_idle: NonZeroU64::new(inspect.idle.as_secs()).expect("non-zero default idle"),
            reorder_bytes: inspect.reorder_bytes,
            http_header_bytes: 16_384,
            tls_buffer_bytes: 131_072,
            dns_message_bytes: 65_535,
            ssh_banner_bytes: 1_024,
        }
    }
}

impl LimitArgs {
    pub fn inspect_limits(&self) -> InspectLimits {
        InspectLimits {
            max_flows: self.inspect_flows,
            idle: Duration::from_secs(self.flow_idle.get()),
            reorder_bytes: self.reorder_bytes,
        }
    }

    pub fn rules_limits(&self) -> RulesLimits {
        RulesLimits {
            max_flows: self.transport_flows,
            idle: Duration::from_secs(self.flow_idle.get()),
        }
    }
}

pub fn parse_transport_rule(text: &str) -> Result<Rule, String> {
    let fields: Vec<_> = text.split(':').collect();
    if fields.len() != 3 {
        return Err(format!(
            "invalid rule {text:?}; expected <tcp|udp|any>:<port|any>:<accept|drop>"
        ));
    }
    let protocol = match fields[0] {
        "tcp" => Some(Protocol::Tcp),
        "udp" => Some(Protocol::Udp),
        "any" => None,
        other => {
            return Err(format!(
                "unknown protocol {other:?}; expected tcp, udp, or any"
            ));
        }
    };
    let port = if fields[1] == "any" {
        None
    } else {
        Some(
            fields[1]
                .parse::<u16>()
                .map_err(|_| format!("invalid port {:?}; expected 0..=65535 or any", fields[1]))?,
        )
    };
    let verdict = match fields[2] {
        "accept" => Verdict::Accept,
        "drop" => Verdict::Drop,
        other => return Err(format!("unknown action {other:?}; expected accept or drop")),
    };
    Ok(Rule {
        protocol,
        port,
        verdict,
    })
}

#[cfg(target_os = "linux")]
pub fn parse_ctmark(text: &str) -> Result<u32, String> {
    let hex = text
        .strip_prefix("0x")
        .or_else(|| text.strip_prefix("0X"))
        .ok_or_else(|| "ctmark must be hexadecimal, for example 0x80000000".to_owned())?;
    let mask =
        u32::from_str_radix(hex, 16).map_err(|_| format!("invalid hexadecimal ctmark {text:?}"))?;
    if mask.count_ones() != 1 {
        return Err(format!(
            "ctmark {text:?} must set exactly one bit, for example 0x80000000"
        ));
    }
    Ok(mask)
}

pub fn parse_byte_size(text: &str) -> Result<usize, String> {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Err("byte size must not be empty".to_owned());
    }
    let split = trimmed
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(trimmed.len());
    let (digits, suffix) = trimmed.split_at(split);
    if digits.is_empty() {
        return Err(format!("invalid byte size {text:?}"));
    }
    let base = digits
        .parse::<usize>()
        .map_err(|_| format!("invalid byte size {text:?}"))?;
    let multiplier: usize = match suffix.to_ascii_lowercase().as_str() {
        "" | "b" => 1,
        "k" | "kb" | "kib" => 1024,
        "m" | "mb" | "mib" => 1024 * 1024,
        "g" | "gb" | "gib" => 1024 * 1024 * 1024,
        _ => {
            return Err(format!(
                "unknown byte size suffix {suffix:?} in {text:?}; expected b, k, m, or g"
            ));
        }
    };
    base.checked_mul(multiplier)
        .ok_or_else(|| format!("byte size {text:?} overflows usize"))
}

pub fn parse_nonzero_byte_size(text: &str) -> Result<usize, String> {
    let value = parse_byte_size(text)?;
    if value == 0 {
        return Err("value must be greater than 0".to_owned());
    }
    Ok(value)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(target_os = "linux")]
    #[test]
    fn parses_nfqueue_with_ergonomic_defaults_and_human_sizes() {
        let cli = Cli::try_parse_from([
            "rustgfw",
            "nfqueue",
            "-q",
            "100",
            "--nft",
            "forward",
            "--ctmark",
            "0x80000000",
            "-r",
            "rules.json",
            "--reorder-bytes",
            "128k",
            "--rule",
            "tcp:443:accept",
            "--tls-sni",
            "blocked.test",
        ])
        .unwrap();
        let Command::Nfqueue(args) = cli.command else {
            panic!("expected nfqueue");
        };
        assert_eq!(args.queue, 100);
        assert_eq!(args.policy, PolicyArg::Accept);
        assert_eq!(args.nft, Some(NftHookArg::Forward));
        assert_eq!(args.ctmark, Some(0x8000_0000));
        assert_eq!(
            args.rules.rules.as_deref(),
            Some(std::path::Path::new("rules.json"))
        );
        assert_eq!(args.limits.reorder_bytes, 131_072);
        assert_eq!(args.rules.transport_rules.len(), 1);
        assert_eq!(args.rules.tls_sni, vec!["blocked.test"]);
        assert!(Cli::try_parse_from(["rustgfw", "windivert"]).is_err());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn rejects_ctmark_without_nft_and_multi_bit_masks() {
        assert!(Cli::try_parse_from(["rustgfw", "nfqueue", "--ctmark", "0x80000000"]).is_err());
        assert!(
            Cli::try_parse_from(["rustgfw", "nfqueue", "--nft", "output", "--ctmark", "0x3"])
                .is_err()
        );
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn parses_windivert_and_hides_linux_nfqueue() {
        let wd = Cli::try_parse_from([
            "rustgfw",
            "wd",
            "--layer",
            "forward",
            "-r",
            "rules.json",
            "--reorder-bytes",
            "128k",
            "--rule",
            "tcp:443:accept",
            "--tls-sni",
            "blocked.test",
        ])
        .unwrap();
        let Command::Windivert(args) = wd.command else {
            panic!("expected windivert");
        };
        assert_eq!(args.layer, WinDivertLayerArg::Forward);
        assert_eq!(args.policy, PolicyArg::Accept);
        assert_eq!(
            args.rules.rules.as_deref(),
            Some(std::path::Path::new("rules.json"))
        );
        assert_eq!(args.limits.reorder_bytes, 131_072);
        assert_eq!(args.rules.transport_rules.len(), 1);
        assert_eq!(args.rules.tls_sni, vec!["blocked.test"]);
        assert!(Cli::try_parse_from(["rustgfw", "nfqueue"]).is_err());
    }

    #[test]
    fn parses_decoded_http3_check_and_fields() {
        let h3 = Cli::try_parse_from([
            "rustgfw",
            "decoded-http3",
            "--rules-file",
            "h3.json",
            "--flow-idle-seconds",
            "60",
        ])
        .unwrap();
        let Command::DecodedHttp3(h3_args) = h3.command else {
            panic!("expected decoded-http3");
        };
        assert_eq!(h3_args.rules, PathBuf::from("h3.json"));
        assert_eq!(h3_args.limits.flow_idle.get(), 60);

        let chk = Cli::try_parse_from(["rustgfw", "check", "rules.json", "--json"]).unwrap();
        assert!(matches!(chk.command, Command::Check(_)));

        let fld = Cli::try_parse_from([
            "rustgfw",
            "fields",
            "--proto",
            "udp",
            "--analyzer",
            "udp_behavior",
        ])
        .unwrap();
        assert!(matches!(fld.command, Command::Fields(_)));
    }

    #[test]
    fn parses_byte_sizes_and_rejects_invalid_values() {
        assert_eq!(parse_byte_size("131072").unwrap(), 131_072);
        assert_eq!(parse_byte_size("128k").unwrap(), 131_072);
        assert_eq!(parse_byte_size("128KiB").unwrap(), 131_072);
        assert_eq!(parse_byte_size("2m").unwrap(), 2 * 1024 * 1024);
        assert!(parse_byte_size("12x").is_err());
        assert!(parse_nonzero_byte_size("0").is_err());
    }
}
