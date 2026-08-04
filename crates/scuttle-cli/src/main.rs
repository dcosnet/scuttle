//! Layer 13 - scuttle CLI
//!
//! Subcommands per `docs/MANIFEST.md` §15 v0.2:
//!   * `list`       — enumerate block devices and print a table.
//!   * `inspect`    — print a detailed descriptor + media classification.
//!   * `profiles`   — list all available legacy profiles.
//!   * `wipe`       — wipe a device with a method or profile, write audit cert.
//!   * `providers`  — list registered PRNGs, hashes, and methods.
//!   * `version`    — print version + lineage + license.
//!
//! Legacy compatibility:
//!   * Legacy CLI flags are accepted and mapped to the new
//!     interface, with a deprecation warning emitted on stderr.
//!   * If the binary is invoked as `nwipe` (e.g. via symlink), it
//!     automatically enables `--legacy` mode: legacy option parsing with
//!     the legacy-style help text.
//!
//! Certificate output:
//!   * `--certificate <none|json|pdf|both>` (default: `json`)
//!   * `--out <path>` overrides the default output path

use std::path::PathBuf;
use std::sync::Arc;

use anyhow::{anyhow, bail, Context as _, Result};
use clap::{Parser, Subcommand};

use scuttle_core::{run, JobOptions};
use scuttle_devices::{enumerate, format_size, is_block_device, NwipeDevice};
use scuttle_hash::{Blake3, HashProvider, HashRegistry, Sha256, Sha512};
use scuttle_media::classify;
use scuttle_methods::{all_names, by_name as method_by_name};
use scuttle_prng::{PrngProvider, PrngRegistry};
use scuttle_profiles::by_name as profile_by_name;
use scuttle_verify::VerifyLevel;

#[derive(Parser, Debug)]
#[command(name = "scuttle", version, about = "scuttle — next-generation data sanitization framework", long_about = None)]
struct Cli {
    /// Increase verbosity (-v info, -vv debug, -vvv trace).
    #[arg(short, long, action = clap::ArgAction::Count, global = true)]
    verbose: u8,

    /// Enable legacy compat mode (auto-set when invoked as `nwipe`).
    /// Accepts all upstream --foo flags with deprecation warnings.
    #[arg(long, global = true)]
    legacy: bool,

    #[command(subcommand)]
    cmd: Option<Cmd>,
}

#[derive(Subcommand, Debug)]
enum Cmd {
    /// List all detected block devices.
    List,
    /// Inspect a single device in detail (Layer 1 + Layer 2 output).
    Inspect {
        /// Device path, e.g. /dev/sda or /dev/nvme0n1.
        device: PathBuf,
    },
    /// List all available legacy profiles.
    Profiles,
    /// Wipe a device with the given method or profile.
    Wipe(WipeArgs),
    /// List all registered PRNG and hash providers.
    Providers,
    /// Benchmark all PRNGs and hashes (Layer 16 Performance Laboratory).
    Benchmark {
        #[arg(long, default_value_t = 4 * 1024 * 1024)]
        bytes: u64,
        #[arg(long, default_value_t = 64 * 1024)]
        block: usize,
    },
    /// Read SMART data from a device.
    Smart {
        device: PathBuf,
    },
    /// TPM operations (detect, list, erase).
    Tpm {
        #[command(subcommand)]
        action: Option<TpmAction>,
    },
    /// Run a batch wipe from a YAML/JSON spec file.
    Batch {
        spec: PathBuf,
    },
    /// Start the JSON API server on a Unix-domain socket.
    Serve {
        #[arg(short, long, default_value = "/tmp/scuttle.sock")]
        socket: PathBuf,
    },
    /// Run startup KAT self-tests.
    Selftest,
    /// Generate a CycloneDX SBOM.
    Sbom,
    /// Print the API stability declaration.
    Conformance,
    /// Launch the modern TUI.
    Tui,
    /// Print version and license info.
    Version,
    /// Show the legacy-compatible help text (legacy mode).
    LegacyHelp,
}

#[derive(Subcommand, Debug)]
enum TpmAction {
    /// Detect if TPM 2.0 is present.
    Detect,
    /// List persistent TPM key handles.
    List,
    /// Read current PCR values.
    Pcrread {
        #[arg(long, default_value = "sha256")]
        bank: String,
    },
    /// Erase a TPM-sealed key (crypto-erase).
    Erase {
        #[arg(long)]
        handle: Option<String>,
    },
}

#[derive(clap::Args, Debug)]
struct WipeArgs {
    /// Device path, e.g. /dev/sda or a loopback file.
    device: PathBuf,

    /// Method name. One of: zero, one, random, dod, dodshort, gutmann,
    /// ops2, is5enh, schneier, bmb. Mutually exclusive with --profile.
    #[arg(short, long, value_parser = method_value_parser)]
    method: Option<String>,

    /// Profile name (e.g. legacy_dod, legacy_gutmann). See `scuttle profiles`.
    /// Mutually exclusive with --method.
    #[arg(long)]
    profile: Option<String>,

    /// PRNG to use for random passes. Default: ChaCha20 (CSPRNG).
    #[arg(short, long)]
    prng: Option<String>,

    /// Hash to use for whole-device verification. Default: SHA-256.
    #[arg(long)]
    hash: Option<String>,

    /// Verification level: none, final, every. (Legacy: off, last, all.)
    #[arg(long)]
    verify: Option<String>,

    /// Certificate output format: none, json, pdf, both. Default: json.
    #[arg(long)]
    certificate: Option<String>,

    /// I/O block size in bytes (default 4 MiB).
    #[arg(long, default_value_t = 4 * 1024 * 1024)]
    io_block: usize,

    /// Number of rounds (default 1).
    #[arg(short, long)]
    rounds: Option<u32>,

    /// Skip the final zero-blank pass.
    #[arg(long)]
    noblank: bool,

    /// Output path for the audit certificate. Default: ./<device-basename>.<method>.{json,pdf}
    #[arg(short, long)]
    out: Option<PathBuf>,

    /// Required safety flag: must be set to actually wipe a real block device.
    #[arg(long)]
    i_know_this_destroys_data: bool,

    /// Free-space-only mode: do NOT touch the block device. Instead, fill
    /// the filesystem's free space with temp files containing the wipe
    /// pattern, then delete them. User data is left untouched.
    #[arg(long)]
    freespace_only: bool,

    /// Operator intent for modern profiles (quick_clear, modern_random,
    /// nist_clear, nist_purge, enterprise, paranoid, research, forensic,
    /// government, air_gap, custom). If a modern profile is selected via
    /// --profile, the intent is inferred from the profile name unless
    /// overridden.
    #[arg(long)]
    intent: Option<String>,

    /// Maximum size of any single temp file in freespace-only mode (MiB).
    #[arg(long, default_value_t = 1024)]
    max_file_mib: u64,

    // ----- Legacy-compatible flags (v0.2 compatibility shim) -----
    // All of these are accepted but emit a deprecation warning and map to
    // the new interface. They are silently ignored if their effect is
    // already covered by another flag.

    /// Legacy: --autonuke (no-op; scuttle wipe is always non-interactive).
    #[arg(long)]
    autonuke: bool,

    /// Legacy: --autopoweroff (no-op; scuttle does not power off).
    #[arg(long)]
    autopoweroff: bool,

    /// Legacy: --force (no-op; scuttle wipe requires --i-know-this-destroys-data).
    #[arg(long)]
    force: bool,

    /// Legacy: --nogui (no-op; scuttle has no GUI yet).
    #[arg(long)]
    nogui: bool,

    /// Legacy: --nousb (skips USB devices during enumeration; scheduled for a future release).
    #[arg(long)]
    nousb: bool,

    /// Legacy: --nowait (no-op; scuttle always exits after wipe).
    #[arg(long)]
    nowait: bool,

    /// Legacy: --nosignals (no-op; signal handling scheduled for a future release).
    #[arg(long)]
    nosignals: bool,

    /// Legacy: --quiet (anonymize serial numbers in output).
    #[arg(short = 'q', long)]
    quiet: bool,

    /// Legacy: --verbose (use -v instead).
    #[arg(long)]
    verbose_legacy: bool,

    /// Legacy: --sync=NUM (sync rate; not used in v0.2 — scuttle uses per-pass fdatasync).
    #[arg(long)]
    sync: Option<String>,

    /// Legacy: --logfile=FILE (write logs to FILE instead of stderr).
    #[arg(short = 'l', long)]
    logfile: Option<PathBuf>,

    /// Legacy: --PDFreportpath=PATH (directory for PDF reports; same as --out for PDF).
    /// Note: upstream's `-P` short flag conflicts with our `--prng`, so only
    /// the long form is accepted.
    #[arg(long = "PDFreportpath", alias = "pdfreportpath")]
    pdf_report_path: Option<PathBuf>,

    /// Legacy: --exclude=DEVICES (comma-separated list of devices to skip).
    #[arg(short = 'e', long)]
    exclude: Option<String>,

    /// Legacy: --pdftag (enables a host-id tag on the PDF).
    #[arg(long)]
    pdftag: bool,

    /// Legacy: --pdfduplex (insert blank pages between sections).
    #[arg(long)]
    pdfduplex: bool,

    /// Legacy: --directio (force O_DIRECT; scheduled for a future release — scheduled for a future release Layer 8).
    #[arg(long)]
    directio: bool,

    /// Legacy: --cachedio (force cached I/O; the default in v0.2).
    #[arg(long)]
    cachedio: bool,

    /// Legacy: --reverse (reverse I/O direction; scheduled for a future release).
    #[arg(long)]
    reverse: bool,

    /// Legacy: --scatter (random I/O order; scheduled for a future release).
    #[arg(long)]
    scatter: bool,

    /// Legacy: --no-retry-on-io-errors (do not retry on I/O errors).
    #[arg(long)]
    no_retry_on_io_errors: bool,

    /// Legacy: --no-abort-on-block-errors (continue past block errors).
    #[arg(long)]
    no_abort_on_block_errors: bool,

    /// Legacy: --prng-benchmark (run PRNG benchmark and exit).
    #[arg(long)]
    prng_benchmark: bool,

    /// Legacy: --prng-bench-seconds=N.
    #[arg(long)]
    prng_bench_seconds: Option<f64>,
}

fn method_value_parser(s: &str) -> Result<String, String> {
    // Accept both the canonical scuttle names and the legacy aliases.
    let canonical = match s.to_ascii_lowercase().as_str() {
        // Canonical names.
        "zero" | "one" | "random" | "dod" | "dodshort" | "gutmann"
        | "ops2" | "is5enh" | "schneier" | "bmb" => s.to_string(),
        // Legacy aliases (mapped to canonical).
        "dod522022m" => "dod".into(),
        "dod3pass"   => "dodshort".into(),
        "quick"      => "zero".into(),
        "prng" | "stream" => "random".into(),
        "bruce7"     => "schneier".into(),
        other => return Err(format!(
            "unknown method '{other}'; choices: zero, one, random, dod, dodshort, gutmann, ops2, is5enh, schneier, bmb (legacy aliases: dod522022m, dod3pass, quick, prng, stream, bruce7)"
        )),
    };
    Ok(canonical)
}

/// In legacy mode, the user invokes `nwipe [opts] [devices]` with no subcommand.
/// We need to transform this into `scuttle --legacy wipe [opts] [devices]`.
///
/// If no device is provided (just `nwipe` or `nwipe --help`), we DON'T prepend
/// `wipe` — the top-level CLI will print help instead.
fn prepend_wipe_subcommand(args: Vec<String>) -> Vec<String> {
    let known_subcmds = ["list", "inspect", "profiles", "wipe", "providers",
                         "version", "legacy-help", "help"];
    let has_subcmd = args.iter().any(|a| known_subcmds.contains(&a.as_str()));
    if has_subcmd {
        return args;
    }
    // If the only args are help/version flags or `--legacy` itself or empty,
    // don't prepend `wipe` — let the top-level CLI handle it (prints help).
    let is_meta_only = args.iter().all(|a| matches!(a.as_str(),
        "--help" | "-h" | "--version" | "-V" | "--legacy"));
    if args.is_empty() || is_meta_only {
        return args;
    }
    let mut out = Vec::with_capacity(args.len() + 1);
    out.push("wipe".into());
    out.extend(args);
    out
}

fn main() -> Result<()> {
    // Detect legacy invocation: if argv[0] is `nwipe` or `nwipe-bin`,
    // auto-enable legacy mode.
    let argv0 = std::env::args().next().unwrap_or_default();
    let invoked_as_nwipe = argv0.rsplit('/').next().map(|s| s == "nwipe").unwrap_or(false);

    let pre_legacy = invoked_as_nwipe
        || std::env::args().any(|a| a == "--legacy");

    let mut cli_args: Vec<String> = std::env::args().skip(1).collect();

    // In legacy mode, if the user did not specify a subcommand, we auto-insert
    // `wipe` as the subcommand. Legacy mode has no subcommands; the bare
    // invocation `nwipe [options] [devices...]` is a wipe.
    if pre_legacy {
        // In legacy mode, intercept -h/--help and print the legacy help text.
        if cli_args.iter().any(|a| a == "--help" || a == "-h") {
            print_legacy_help();
            return Ok(());
        }
        // Intercept -V/--version: print version and exit.
        if cli_args.iter().any(|a| a == "--version" || a == "-V") {
            println!("scuttle {} — GPL-2.0-or-later", env!("CARGO_PKG_VERSION"));
            println!("Lineage: Scuttle — inspired by nwipe and DBAN. An independent reimplementation.");
            return Ok(());
        }
        if !cli_args.iter().any(|a| a == "--legacy") {
            cli_args.insert(0, "--legacy".to_string());
        }
        cli_args = prepend_wipe_subcommand(cli_args);
    }

    let cli: Cli = Cli::parse_from(std::iter::once("scuttle".to_string()).chain(cli_args));

    let level = match cli.verbose {
        0 => "warn",
        1 => "info",
        2 => "debug",
        _ => "trace",
    };
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or(level))
        .format_timestamp(None)
        .init();

    if cli.legacy {
        eprintln!("scuttle: legacy compatibility mode enabled (invoked as: {})",
            if invoked_as_nwipe { "nwipe (legacy compat)" } else { "scuttle --legacy" });
        eprintln!("scuttle: legacy flags are accepted but deprecated; consider using the new --profile / --method interface.");
        eprintln!();
    }

    let cmd = match cli.cmd {
        Some(c) => c,
        None => {
            // No subcommand.
            if cli.legacy {
                // Legacy mode with no args prints the help text.
                print_legacy_help();
                return Ok(());
            } else {
                // Print scuttle's top-level help and exit 0.
                let _ = Cli::parse_from(["scuttle", "--help"]);
                return Ok(());
            }
        }
    };

    match cmd {
        Cmd::List => cmd_list(),
        Cmd::Inspect { device } => cmd_inspect(&device),
        Cmd::Profiles => cmd_profiles(),
        Cmd::Wipe(args) => cmd_wipe(args, cli.legacy),
        Cmd::Providers => cmd_providers(),
        Cmd::Benchmark { bytes, block } => cmd_benchmark(bytes, block),
        Cmd::Smart { device } => cmd_smart(&device),
        Cmd::Tpm { action } => cmd_tpm(action),
        Cmd::Batch { spec } => cmd_batch(&spec),
        Cmd::Serve { socket } => cmd_serve(&socket),
        Cmd::Selftest => cmd_selftest(),
        Cmd::Sbom => cmd_sbom(),
        Cmd::Conformance => cmd_conformance(),
        Cmd::Tui => cmd_tui(),
        Cmd::Version => {
            println!("scuttle {} — GPL-2.0-or-later", env!("CARGO_PKG_VERSION"));
            println!("Lineage: Scuttle — inspired by nwipe and DBAN. An independent reimplementation.");
            println!("See docs/MANIFEST.md for the architectural reference.");
            Ok(())
        }
        Cmd::LegacyHelp => { print_legacy_help(); Ok(()) }
    }
}

fn cmd_list() -> Result<()> {
    let devs = enumerate().context("enumerating /sys/block")?;
    if devs.is_empty() {
        println!("(no block devices found)");
        return Ok(());
    }
    println!("{:<14} {:<10} {:<18} {:<14} {:<14} {}",
             "DEVICE", "BUS", "MODEL", "SIZE", "SERIAL", "DRIVER");
    for d in &devs {
        println!("{:<14} {:<10} {:<18} {:<14} {:<14} {}",
                 d.path,
                 d.bus.as_str(),
                 truncate(&d.model, 18),
                 format_size(d.size_bytes),
                 truncate(&d.serial, 14),
                 d.driver,
        );
    }
    Ok(())
}

fn cmd_inspect(device: &std::path::Path) -> Result<()> {
    if !is_block_device(device) && !device.exists() {
        return Err(anyhow!("device path does not exist: {}", device.display()));
    }
    let devs = enumerate().context("enumerating /sys/block")?;
    let dev = devs.iter().find(|d| std::path::Path::new(&d.path) == device)
        .ok_or_else(|| anyhow!("device not found in /sys/block enumeration: {}", device.display()))?;

    print_device(dev, 0);
    let media = classify(dev).context("classifying device media")?;
    println!("\n=== Layer 2 — Media Intelligence ===");
    println!("  media_class:    {}", media.media_class);
    println!("  media_subclass: {}", media.media_subclass);
    println!("  NIST class:     {}", media.primary_nist_class().as_str());
    println!("  recommends_clear:   {}", media.recommends_clear);
    println!("  recommends_purge:   {}", media.recommends_purge);
    println!("  recommends_destroy: {}", media.recommends_destroy);
    println!("  purge_method:       {:?}", media.purge_method);
    println!("  overwrite_after_purge: {}", media.overwrite_recommended_after_purge);
    println!("  rationale: {}", media.rationale);
    Ok(())
}

fn cmd_profiles() -> Result<()> {
    let names = scuttle_profiles::list();
    if names.is_empty() {
        println!("(no profiles available)");
        return Ok(());
    }
    println!("{:<22} {:<8} {:<24} {:<10} {:<12} {}",
             "NAME", "TYPE", "METHOD/POLICY", "NIST", "PASSES", "DESCRIPTION");
    for n in names {
        let p = profile_by_name(&n)?;
        let ptype = if p.is_modern { "modern" } else { "legacy" };
        let method_or_policy = p.method.as_ref().map(|m| m.label.to_string())
            .unwrap_or_else(|| "(policy-driven)".into());
        let passes_str = p.method.as_ref()
            .map(|m| format!("{} pass(es)", m.pass_count()))
            .unwrap_or_else(|| "(per policy)".into());
        println!("{:<22} {:<8} {:<24} {:<10} {:<12} {}",
            n,
            ptype,
            truncate(&method_or_policy, 24),
            p.nist_class.as_str(),
            passes_str,
            truncate(&p.description, 50),
        );
    }
    Ok(())
}

fn cmd_wipe(args: WipeArgs, legacy: bool) -> Result<()> {
    if !args.device.exists() {
        return Err(anyhow!("device path does not exist: {}", args.device.display()));
    }
    let is_block = is_block_device(&args.device);
    if is_block && !args.i_know_this_destroys_data {
        return Err(anyhow!(
            "refusing to wipe a real block device without --i-know-this-destroys-data\n\
             path: {}\n\
             this flag exists to prevent accidental data loss.",
             args.device.display(),
        ));
    }

    // Emit deprecation warnings for legacy flags that have an effect.
    if legacy {
        if args.autonuke     { eprintln!("scuttle: --autonuke is deprecated (scuttle wipe is always non-interactive)"); }
        if args.autopoweroff { eprintln!("scuttle: --autopoweroff is deprecated (scuttle does not power off)"); }
        if args.force        { eprintln!("scuttle: --force is deprecated (use --i-know-this-destroys-data)"); }
        if args.nogui        { eprintln!("scuttle: --nogui is a no-op (scuttle has no GUI yet)"); }
        if args.nousb        { eprintln!("scuttle: --nousb is accepted but scheduled for a future release "); }
        if args.nowait       { eprintln!("scuttle: --nowait is a no-op (scuttle always exits after wipe)"); }
        if args.nosignals    { eprintln!("scuttle: --nosignals is a no-op (signal handling scheduled for a future release)"); }
        if args.verbose_legacy { eprintln!("scuttle: --verbose is deprecated (use -v / -vv / -vvv)"); }
        if args.sync.is_some()    { eprintln!("scuttle: --sync is a no-op (scuttle uses per-pass fdatasync)"); }
        if args.logfile.is_some() { eprintln!("scuttle: --logfile is accepted but logs go to stderr (v0.7 will wire it)"); }
        if args.exclude.is_some() { eprintln!("scuttle: --exclude is accepted but scheduled for a future release (v0.7)"); }
        if args.pdftag       { eprintln!("scuttle: --pdftag is a no-op (host tag scheduled for a future release)"); }
        if args.pdfduplex    { eprintln!("scuttle: --pdfduplex is a no-op (duplex scheduled for a future release)"); }
        if args.directio     { eprintln!("scuttle: --directio is a no-op (O_DIRECT scheduled for a future release)"); }
        if args.cachedio     { eprintln!("scuttle: --cachedio is the default in v0.2"); }
        if args.reverse      { eprintln!("scuttle: --reverse is accepted but scheduled for a future release (v0.7)"); }
        if args.scatter      { eprintln!("scuttle: --scatter is accepted but scheduled for a future release (v0.7)"); }
        if args.no_retry_on_io_errors { eprintln!("scuttle: --no-retry-on-io-errors is accepted but scheduled for a future release (v0.7)"); }
        if args.no_abort_on_block_errors { eprintln!("scuttle: --no-abort-on-block-errors is accepted but scheduled for a future release (v0.7)"); }
        if args.prng_benchmark { eprintln!("scuttle: --prng-benchmark is a no-op (use `scuttle providers` to see PRNGs)"); }
        if args.prng_bench_seconds.is_some() { eprintln!("scuttle: --prng-bench-seconds is a no-op"); }
    }

    // Resolve method or profile (mutually exclusive).
    if args.method.is_some() && args.profile.is_some() {
        bail!("--method and --profile are mutually exclusive");
    }
    if args.method.is_none() && args.profile.is_none() && !args.freespace_only {
        // Default to legacy_random profile for parity with legacy behavior
        // (whose default method is PRNG Stream).
        eprintln!("scuttle: no --method or --profile specified; defaulting to --profile legacy_random");
    }
    if args.freespace_only && args.profile.is_none() && args.method.is_none() {
        // Default for freespace: legacy_zero (single-pass zero fill).
        eprintln!("scuttle: --freespace-only with no --method/--profile; defaulting to --method zero");
    }

    // Branch: freespace-only mode takes a completely different code path
    // (no block-device access, file-fill instead).
    if args.freespace_only {
        return cmd_wipe_freespace(args, legacy);
    }

    // ----- Block-device wipe path (legacy or modern profile) -----
    // Resolve the method spec, PRNG, and options.
    let (method_label_for_output, method_spec, prng_name, mut rounds, mut verify_str, mut cert_str, mut noblank): (String, Option<scuttle_methods::MethodSpec>, Option<String>, u32, String, String, bool) =
        if let Some(prof_name) = &args.profile {
            let p = profile_by_name(prof_name)
                .map_err(|e| anyhow!("profile error: {e}"))?;
            if p.is_modern {
                // Modern profile: defer to the policy engine after we have
                // the device descriptor. Uses policy-driven values.
                ("(policy-driven)".to_string(), None, None, p.rounds, p.verify.clone(),
                 p.certificate.clone(), p.noblank)
            } else {
                // Legacy profile: use its method directly.
                let m = p.method.clone()
                    .ok_or_else(|| anyhow!("legacy profile {} has no method", prof_name))?;
                (m.label.to_string(), Some(m), None, p.rounds, p.verify, p.certificate, p.noblank)
            }
        } else if let Some(m) = &args.method {
            let prng = match &args.prng {
                Some(n) => arc_for_prng_name(n)?,
                None => Arc::new(scuttle_prng::ChaCha20Prng),
            };
            let spec = method_by_name(m, prng.clone())
                .ok_or_else(|| anyhow!("unknown method '{m}"))?;
            (spec.label.to_string(), Some(spec), args.prng.clone(), 1,
                "final".to_string(), "json".to_string(), false)
        } else {
            // Default: legacy_random profile.
            let p = profile_by_name("legacy_random")
                .map_err(|e| anyhow!("profile error: {e}"))?;
            let m = p.method.clone()
                .ok_or_else(|| anyhow!("default profile has no method"))?;
            (m.label.to_string(), Some(m), None, p.rounds, p.verify, p.certificate, p.noblank)
        };
    let _ = method_label_for_output; // will be reassigned after policy engine
    let mut method_spec = method_spec;

    // CLI overrides (saved here; re-applied after the policy engine runs).
    let cli_rounds = args.rounds;
    let cli_verify = args.verify.clone();
    let cli_certificate = args.certificate.clone();
    let cli_noblank = args.noblank;

    // Build the device descriptor.
    let dev: NwipeDevice = if is_block {
        let devs = enumerate().context("enumerating /sys/block")?;
        devs.iter().find(|d| std::path::Path::new(&d.path) == &args.device).cloned()
            .ok_or_else(|| anyhow!("device not found in /sys/block enumeration: {}", args.device.display()))?
    } else {
        let meta = std::fs::metadata(&args.device)?;
        NwipeDevice {
            path: args.device.to_string_lossy().to_string(),
            model: "LoopbackFile".into(), serial: String::new(), wwn: String::new(),
            firmware_rev: String::new(), bus: scuttle_devices::Bus::Loop,
            size_bytes: meta.len(), logical_block_size: 512, physical_block_size: 512,
            rotational: false, removable: false,
            smart_health_ok: None, wear_level_pct: None,
            supports_ata_se: false, supports_ata_se_enhanced: false,
            supports_nvme_sanitize: false, supports_nvme_format: false,
            supports_scsi_sanitize: false,
            hpa_present: false, dco_present: false,
            media_class: String::new(), sysfs_path: String::new(),
            driver: String::new(),
        }
    };

    let media = classify(&dev).context("classifying device media")?;

    // Resolve PRNG (used for any PrngStream pass).
    let _prng_reg = PrngRegistry::default();
    let prng: Arc<dyn PrngProvider> = match &prng_name {
        Some(n) => arc_for_prng_name(n)?,
        None => {
            // For modern profiles, try to use the first PRNG in the pool.
            if let Some(prof_name) = &args.profile {
                let p = profile_by_name(prof_name).ok();
                if let Some(p) = p {
                    if !p.prng_pool.is_empty() {
                        arc_for_prng_name(&p.prng_pool[0]).unwrap_or_else(|_| Arc::new(scuttle_prng::ChaCha20Prng))
                    } else {
                        Arc::new(scuttle_prng::ChaCha20Prng)
                    }
                } else {
                    Arc::new(scuttle_prng::ChaCha20Prng)
                }
            } else {
                Arc::new(scuttle_prng::ChaCha20Prng)
            }
        }
    };

    // If we're using a modern profile, invoke the policy engine now to
    // produce a WipePlan (which contains the resolved MethodSpec).
    let mut firmware_erase: Option<scuttle_media::PurgeMethod> = None;
    let method_spec: scuttle_methods::MethodSpec = match method_spec.take() {
        Some(m) => m,
        None => {
            // Modern profile: resolve via policy engine.
            let profile_name = args.profile.as_deref().unwrap_or("custom");
            let intent = args.intent.as_deref()
                .and_then(scuttle_policy::OperatorIntent::from_str)
                .or_else(|| scuttle_policy::OperatorIntent::from_str(profile_name))
                .unwrap_or(scuttle_policy::OperatorIntent::Custom);
            let reg = scuttle_policy::PolicyRegistry::default();
            let plan = reg.plan(&dev, &media, intent, prng.clone())
                .map_err(|e| anyhow!("policy error: {e}"))?;
            // Override with profile defaults where the policy didn't decide.
            rounds = plan.rounds;
            verify_str = plan.verify.clone();
            cert_str = plan.certificate.clone();
            noblank = plan.noblank;
            firmware_erase = plan.firmware_erase;
            plan.method
        }
    };
    // Re-apply CLI overrides (the policy engine may have set profile defaults
    // that the operator explicitly overrode on the command line).
    if let Some(r) = cli_rounds { rounds = r; }
    if let Some(v) = &cli_verify { verify_str = v.clone(); }
    if let Some(c) = &cli_certificate { cert_str = c.clone(); }
    if cli_noblank { noblank = true; }
    let method_label_for_output = method_spec.label.to_string();

    // Resolve hash.
    let _hash_reg = HashRegistry::default();
    let hash: Box<dyn HashProvider> = match args.hash.as_deref() {
        Some("sha-256") | Some("sha256") | None => Box::new(Sha256),
        Some("sha-512") | Some("sha512") => Box::new(Sha512),
        Some("blake3") => Box::new(Blake3),
        Some(other) => return Err(anyhow!("unknown hash '{other}'")),
    };

    let verify_level = match verify_str.to_ascii_lowercase().as_str() {
        "none" | "off" | "0" => VerifyLevel::None,
        "final" | "last" | "1" => VerifyLevel::FinalPass,
        "every" | "all" | "2" => VerifyLevel::EveryPass,
        other => return Err(anyhow!("unknown verify level '{other}'")),
    };

    // Anonymize serials if --quiet.
    let dev_for_run: NwipeDevice = if args.quiet {
        let mut d = dev.clone();
        d.serial = if d.serial.is_empty() { "??????".into() } else { "XXXXXX".into() };
        d.wwn = String::new();
        d
    } else {
        dev
    };

    let opts = JobOptions {
        io_block: args.io_block,
        verify: verify_level,
        noblank,
        rounds,
        firmware_erase,
        on_progress: Some(std::sync::Arc::new(|pi: usize, pt: usize, bd: u64, bt: u64| {
            let pct = if bt > 0 { (bd as f64 / bt as f64) * 100.0 } else { 0.0 };
            eprint!("\r  pass {}/{}: {:>6.2}% ({:>10} / {:<10})   ",
                    pi, pt, pct, format_size(bd), format_size(bt));
        })),
    };

    eprintln!("scuttle v{} — about to wipe {} with method '{}', rounds={}",
        env!("CARGO_PKG_VERSION"), dev_for_run.path, method_label_for_output, rounds);
    eprintln!("  size:      {}", format_size(dev_for_run.size_bytes));
    eprintln!("  media:     {} ({})", media.media_class, media.primary_nist_class().as_str());
    eprintln!("  prng:      {}", prng.name());
    eprintln!("  hash:      {}", hash.name());
    eprintln!("  verify:    {}", verify_str);
    eprintln!("  certificate: {}", cert_str);
    eprintln!("  io_block:  {} bytes", args.io_block);
    eprintln!();

    let outcome = run(&args.device, &dev_for_run, &media, &method_spec,
                      hash.as_ref(), &_prng_reg, &opts)
        .context("running wipe job")?;

    eprintln!();
    eprintln!("result: {} ({:.2}s, {:.2} MB/s avg, {} bytes written)",
        outcome.audit.result,
        outcome.audit.duration_sec,
        outcome.audit.avg_bandwidth_mbps,
        outcome.audit.bytes_written);

    // Certificate output dispatch.
    let basename = std::path::Path::new(&dev_for_run.path).file_name()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_else(|| "device".into());
    let method_slug = method_label_for_output.to_lowercase()
        .replace(' ', "-").replace('/', "-");
    let out_dir = args.out.as_ref().and_then(|p| p.parent().map(|x| x.to_path_buf()))
        .unwrap_or_else(|| PathBuf::from("."));
    let out_stem = args.out.as_ref().and_then(|p| p.file_stem().map(|x| PathBuf::from(x)))
        .map(|s| out_dir.join(s))
        .unwrap_or_else(|| out_dir.join(format!("{}.{}", basename, method_slug)));

    match cert_str.to_ascii_lowercase().as_str() {
        "none" => {
            eprintln!("scuttle: certificate output suppressed (--certificate none)");
        }
        "json" => {
            let path = format!("{}.json", out_stem.to_string_lossy());
            let json = outcome.audit.to_canonical_json().context("serializing audit record")?;
            std::fs::write(&path, json).context("writing audit certificate")?;
            eprintln!("audit certificate (JSON) written to: {}", path);
        }
        "pdf" => {
            let path = format!("{}.pdf", out_stem.to_string_lossy());
            scuttle_pdf::render_to_file(&outcome.audit, std::path::Path::new(&path))
                .context("rendering PDF certificate")?;
            eprintln!("audit certificate (PDF)  written to: {}", path);
        }
        "xml" => {
            let path = format!("{}.xml", out_stem.to_string_lossy());
            let xml = scuttle_audit::to_xml(&outcome.audit).context("rendering XML")?;
            std::fs::write(&path, xml)?;
            eprintln!("audit certificate (XML)  written to: {}", path);
        }
        "csv" => {
            let path = format!("{}.csv", out_stem.to_string_lossy());
            let csv = scuttle_audit::to_csv(&outcome.audit)?;
            std::fs::write(&path, csv)?;
            eprintln!("audit certificate (CSV)  written to: {}", path);
        }
        "html" => {
            let path = format!("{}.html", out_stem.to_string_lossy());
            let html = scuttle_audit::to_html(&outcome.audit)?;
            std::fs::write(&path, html)?;
            eprintln!("audit certificate (HTML) written to: {}", path);
        }
        "yaml" => {
            let path = format!("{}.yaml", out_stem.to_string_lossy());
            let yaml = scuttle_audit::to_yaml(&outcome.audit)?;
            std::fs::write(&path, yaml)?;
            eprintln!("audit certificate (YAML) written to: {}", path);
        }
        "both" => {
            let jpath = format!("{}.json", out_stem.to_string_lossy());
            let json = outcome.audit.to_canonical_json().context("serializing audit record")?;
            std::fs::write(&jpath, json).context("writing audit certificate JSON")?;
            eprintln!("audit certificate (JSON) written to: {}", jpath);
            let ppath = format!("{}.pdf", out_stem.to_string_lossy());
            scuttle_pdf::render_to_file(&outcome.audit, std::path::Path::new(&ppath))
                .context("rendering PDF certificate")?;
            eprintln!("audit certificate (PDF)  written to: {}", ppath);
        }
        "all" => {
            let jpath = format!("{}.json", out_stem.to_string_lossy());
            std::fs::write(&jpath, outcome.audit.to_canonical_json()?)?;
            eprintln!("audit certificate (JSON) written to: {}", jpath);
            let ppath = format!("{}.pdf", out_stem.to_string_lossy());
            scuttle_pdf::render_to_file(&outcome.audit, std::path::Path::new(&ppath))?;
            eprintln!("audit certificate (PDF)  written to: {}", ppath);
            let xpath = format!("{}.xml", out_stem.to_string_lossy());
            std::fs::write(&xpath, scuttle_audit::to_xml(&outcome.audit)?)?;
            eprintln!("audit certificate (XML)  written to: {}", xpath);
            let cpath = format!("{}.csv", out_stem.to_string_lossy());
            std::fs::write(&cpath, scuttle_audit::to_csv(&outcome.audit)?)?;
            eprintln!("audit certificate (CSV)  written to: {}", cpath);
            let hpath = format!("{}.html", out_stem.to_string_lossy());
            std::fs::write(&hpath, scuttle_audit::to_html(&outcome.audit)?)?;
            eprintln!("audit certificate (HTML) written to: {}", hpath);
            let ypath = format!("{}.yaml", out_stem.to_string_lossy());
            std::fs::write(&ypath, scuttle_audit::to_yaml(&outcome.audit)?)?;
            eprintln!("audit certificate (YAML) written to: {}", ypath);
        }
        other => return Err(anyhow!("unknown certificate format '{other}' (use none|json|pdf|xml|csv|html|yaml|both|all)")),
    }

    // Legacy --PDFreportpath: also write a PDF to that directory if specified.
    if let Some(p) = &args.pdf_report_path {
        if p.to_string_lossy() != "noPDF" && cert_str.to_ascii_lowercase() != "none" {
            let ppath = p.join(format!("{}.{}.pdf", basename, method_slug));
            scuttle_pdf::render_to_file(&outcome.audit, &ppath)
                .context("rendering legacy PDFreportpath PDF")?;
            eprintln!("legacy PDFreportpath PDF written to: {}", ppath.display());
        }
    }

    if !outcome.ok {
        std::process::exit(1);
    }
    Ok(())
}

/// Free-space-only wipe: no block-device access; file-fill + delete.
fn cmd_wipe_freespace(args: WipeArgs, _legacy: bool) -> Result<()> {
    use scuttle_freespace::{FreespaceOptions, run as fs_run};

    if !args.device.exists() {
        return Err(anyhow!("target path does not exist: {}", args.device.display()));
    }

    // Resolve method (default: zero).
    let method = if let Some(m) = &args.method {
        let prng = match &args.prng {
            Some(n) => arc_for_prng_name(n)?,
            None => Arc::new(scuttle_prng::ChaCha20Prng),
        };
        method_by_name(m, prng).ok_or_else(|| anyhow!("unknown method '{m}"))?
    } else if let Some(prof_name) = &args.profile {
        let p = profile_by_name(prof_name).map_err(|e| anyhow!("profile error: {e}"))?;
        p.method.clone().ok_or_else(|| anyhow!("modern profile {} cannot be used with --freespace-only (use --method instead)", prof_name))?
    } else {
        scuttle_methods::zero()
    };

    // Resolve hash.
    let hash: Box<dyn HashProvider> = match args.hash.as_deref() {
        Some("sha-256") | Some("sha256") | None => Box::new(Sha256),
        Some("sha-512") | Some("sha512") => Box::new(Sha512),
        Some("blake3") => Box::new(Blake3),
        Some(other) => return Err(anyhow!("unknown hash '{other}'")),
    };

    let verify_level = match args.verify.as_deref().unwrap_or("none") {
        "none" | "off" | "0" => scuttle_verify::VerifyLevel::None,
        "final" | "last" | "1" => scuttle_verify::VerifyLevel::FinalPass,
        "every" | "all" | "2" => scuttle_verify::VerifyLevel::EveryPass,
        other => return Err(anyhow!("unknown verify level '{other}'")),
    };

    let cert_str = args.certificate.as_deref().unwrap_or("json").to_string();

    let opts = FreespaceOptions {
        io_block: args.io_block,
        verify: verify_level,
        rounds: args.rounds.unwrap_or(1),
        max_file_size: args.max_file_mib * 1024 * 1024,
        on_progress: Some(std::sync::Arc::new(|bd: u64, bt: u64| {
            let pct = if bt > 0 { (bd as f64 / bt as f64) * 100.0 } else { 0.0 };
            eprint!("\r  freespace fill: {:>6.2}% ({:>10} / {:<10})   ",
                    pct, format_size(bd), format_size(bt));
        })),
        temp_dir: None,
    };

    eprintln!("scuttle v{} — freespace-only wipe on {}", env!("CARGO_PKG_VERSION"), args.device.display());
    eprintln!("  method:    {}", method.label);
    eprintln!("  rounds:    {}", opts.rounds);
    eprintln!("  verify:    {}", args.verify.as_deref().unwrap_or("none"));
    eprintln!("  cert:      {}", cert_str);
    eprintln!("  io_block:  {} bytes", opts.io_block);
    eprintln!("  max_file:  {} MiB", args.max_file_mib);
    eprintln!();

    let outcome = fs_run(&args.device, &method, hash.as_ref(), &opts)
        .context("running freespace-only wipe")?;

    eprintln!();
    eprintln!("result: {} ({:.2}s, {:.2} MB/s avg, {} bytes written)",
        outcome.audit.result,
        outcome.audit.duration_sec,
        outcome.audit.avg_bandwidth_mbps,
        outcome.audit.bytes_written);
    eprintln!("  filesystem:    {} ({})", outcome.fs.fs_type, outcome.fs.path);
    eprintln!("  free before:   {}", format_size(outcome.fs.free_bytes_before));
    if let Some(after) = outcome.fs.free_bytes_after {
        eprintln!("  free after:    {}", format_size(after));
    }

    // Certificate output.
    let basename = std::path::Path::new(&args.device).file_name()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_else(|| "freespace".into());
    let method_slug = method.label.to_lowercase().replace(' ', "-").replace('/', "-");
    let out_dir = args.out.as_ref().and_then(|p| p.parent().map(|x| x.to_path_buf()))
        .unwrap_or_else(|| PathBuf::from("."));
    let out_stem = args.out.as_ref().and_then(|p| p.file_stem().map(|x| PathBuf::from(x)))
        .map(|s| out_dir.join(s))
        .unwrap_or_else(|| out_dir.join(format!("{}.freespace-{}", basename, method_slug)));

    match cert_str.to_ascii_lowercase().as_str() {
        "none" => {
            eprintln!("scuttle: certificate output suppressed (--certificate none)");
        }
        "json" => {
            let path = format!("{}.json", out_stem.to_string_lossy());
            let json = outcome.audit.to_canonical_json().context("serializing audit record")?;
            std::fs::write(&path, json).context("writing audit certificate")?;
            eprintln!("audit certificate (JSON) written to: {}", path);
        }
        "pdf" => {
            let path = format!("{}.pdf", out_stem.to_string_lossy());
            scuttle_pdf::render_to_file(&outcome.audit, std::path::Path::new(&path))
                .context("rendering PDF certificate")?;
            eprintln!("audit certificate (PDF)  written to: {}", path);
        }
        "xml" => {
            let path = format!("{}.xml", out_stem.to_string_lossy());
            let xml = scuttle_audit::to_xml(&outcome.audit).context("rendering XML")?;
            std::fs::write(&path, xml)?;
            eprintln!("audit certificate (XML)  written to: {}", path);
        }
        "csv" => {
            let path = format!("{}.csv", out_stem.to_string_lossy());
            let csv = scuttle_audit::to_csv(&outcome.audit)?;
            std::fs::write(&path, csv)?;
            eprintln!("audit certificate (CSV)  written to: {}", path);
        }
        "html" => {
            let path = format!("{}.html", out_stem.to_string_lossy());
            let html = scuttle_audit::to_html(&outcome.audit)?;
            std::fs::write(&path, html)?;
            eprintln!("audit certificate (HTML) written to: {}", path);
        }
        "yaml" => {
            let path = format!("{}.yaml", out_stem.to_string_lossy());
            let yaml = scuttle_audit::to_yaml(&outcome.audit)?;
            std::fs::write(&path, yaml)?;
            eprintln!("audit certificate (YAML) written to: {}", path);
        }
        "both" => {
            let jpath = format!("{}.json", out_stem.to_string_lossy());
            let json = outcome.audit.to_canonical_json().context("serializing audit record")?;
            std::fs::write(&jpath, json).context("writing audit certificate JSON")?;
            eprintln!("audit certificate (JSON) written to: {}", jpath);
            let ppath = format!("{}.pdf", out_stem.to_string_lossy());
            scuttle_pdf::render_to_file(&outcome.audit, std::path::Path::new(&ppath))
                .context("rendering PDF certificate")?;
            eprintln!("audit certificate (PDF)  written to: {}", ppath);
        }
        "all" => {
            let jpath = format!("{}.json", out_stem.to_string_lossy());
            std::fs::write(&jpath, outcome.audit.to_canonical_json()?)?;
            eprintln!("audit certificate (JSON) written to: {}", jpath);
            let ppath = format!("{}.pdf", out_stem.to_string_lossy());
            scuttle_pdf::render_to_file(&outcome.audit, std::path::Path::new(&ppath))?;
            eprintln!("audit certificate (PDF)  written to: {}", ppath);
            let xpath = format!("{}.xml", out_stem.to_string_lossy());
            std::fs::write(&xpath, scuttle_audit::to_xml(&outcome.audit)?)?;
            eprintln!("audit certificate (XML)  written to: {}", xpath);
            let cpath = format!("{}.csv", out_stem.to_string_lossy());
            std::fs::write(&cpath, scuttle_audit::to_csv(&outcome.audit)?)?;
            eprintln!("audit certificate (CSV)  written to: {}", cpath);
            let hpath = format!("{}.html", out_stem.to_string_lossy());
            std::fs::write(&hpath, scuttle_audit::to_html(&outcome.audit)?)?;
            eprintln!("audit certificate (HTML) written to: {}", hpath);
            let ypath = format!("{}.yaml", out_stem.to_string_lossy());
            std::fs::write(&ypath, scuttle_audit::to_yaml(&outcome.audit)?)?;
            eprintln!("audit certificate (YAML) written to: {}", ypath);
        }
        other => return Err(anyhow!("unknown certificate format '{other}' (use none|json|pdf|xml|csv|html|yaml|both|all)")),
    }

    if !outcome.ok {
        std::process::exit(1);
    }
    Ok(())
}

fn cmd_benchmark(bytes: u64, block: usize) -> Result<()> {
    let pr = PrngRegistry::default();
    let hr = HashRegistry::default();
    eprintln!("Benchmarking {} PRNGs and {} hashes ({} bytes each, {} byte blocks)...",
        pr.list().len(), hr.list().len(), bytes, block);
    eprintln!();
    println!("=== PRNG benchmark ===");
    let prng_results = scuttle_benchmark::bench_all_prngs(&pr, bytes, block);
    println!("{}", scuttle_benchmark::format_leaderboard(&prng_results));
    println!("=== Hash benchmark ===");
    let hash_results = scuttle_benchmark::bench_all_hashes(&hr, bytes, block);
    println!("{}", scuttle_benchmark::format_leaderboard(&hash_results));
    if let Some(f) = scuttle_benchmark::fastest(&prng_results) {
        eprintln!("\nFastest PRNG: {} ({:.2} MB/s)", f.provider_name, f.throughput_mbps);
    }
    if let Some(f) = scuttle_benchmark::fastest(&hash_results) {
        eprintln!("Fastest hash: {} ({:.2} MB/s)", f.provider_name, f.throughput_mbps);
    }
    Ok(())
}

fn cmd_smart(device: &std::path::Path) -> Result<()> {
    match scuttle_smart::SmartData::read(device) {
        Ok(data) => {
            println!("SMART data for {}", device.display());
            println!("  Health:          {}", if data.health_ok() { "PASSED" } else { "FAILING" });
            if let Some(temp) = data.temperature_celsius() {
                println!("  Temperature:     {} °C", temp);
            }
            if let Some(wear) = data.wear_level_pct() {
                println!("  Wear Level:      {}%", wear);
            }
            if let Some(model) = &data.model_name {
                println!("  Model:           {}", model);
            }
            if let Some(serial) = &data.serial_number {
                println!("  Serial:          {}", serial);
            }
            if let Some(fw) = &data.firmware_version {
                println!("  Firmware:        {}", fw);
            }
            println!("  Error Count:     {}", data.error_count());
            if let Some(nvme) = &data.nvme_smart_health_information_log {
                println!("\n  NVMe Health Log:");
                if let Some(used) = nvme.percentage_used {
                    println!("    Used:          {:.1}%", used);
                }
                if let Some(hours) = nvme.power_on_hours {
                    println!("    Power-on Hrs:  {}", hours);
                }
                if let Some(cycles) = nvme.power_cycles {
                    println!("    Power Cycles:  {}", cycles);
                }
                if let Some(spare) = nvme.available_spare {
                    println!("    Avail Spare:   {}%", spare);
                }
            }
            Ok(())
        }
        Err(e) => Err(anyhow!("SMART error: {}", e)),
    }
}

fn cmd_tpm(action: Option<TpmAction>) -> Result<()> {
    match action {
        None | Some(TpmAction::Detect) => {
            match scuttle_tpm::detect_tpm() {
                Ok(true) => { println!("TPM 2.0: present"); Ok(()) }
                Ok(false) => { println!("TPM 2.0: not found"); Ok(()) }
                Err(e) => Err(anyhow!("TPM detect error: {}", e)),
            }
        }
        Some(TpmAction::List) => {
            let handles = scuttle_tpm::list_persistent().unwrap_or_default();
            if handles.is_empty() {
                println!("(no persistent TPM keys)");
            } else {
                println!("{:<20} {}", "HANDLE", "DESCRIPTION");
                for (h, d) in handles {
                    println!("{:<20} {}", h, d);
                }
            }
            Ok(())
        }
        Some(TpmAction::Pcrread { bank }) => {
            match scuttle_tpm::read_pcrs(&bank) {
                Ok(info) => {
                    println!("PCR bank: {}", info.bank);
                    for (idx, val) in &info.pcrs {
                        println!("  PCR {:>2}: {}", idx, val);
                    }
                    Ok(())
                }
                Err(e) => Err(anyhow!("PCR read error: {}", e)),
            }
        }
        Some(TpmAction::Erase { handle }) => {
            match scuttle_tpm::tpm_crypto_erase(handle.as_deref()) {
                Ok(r) => {
                    println!("TPM erase: {} ({})", r.operation, r.tool);
                    if r.success {
                        println!("  SUCCESS");
                    } else {
                        println!("  FAILED: {}", r.stderr);
                    }
                    Ok(())
                }
                Err(e) => Err(anyhow!("TPM erase error: {}", e)),
            }
        }
    }
}

fn cmd_batch(spec_path: &std::path::Path) -> Result<()> {
    let spec = scuttle_batch::BatchSpec::from_file(spec_path)
        .context("parsing batch spec")?;
    eprintln!("scuttle batch: mode={}, jobs={}", spec.mode, spec.jobs.len());
    let scheduler = spec.build_scheduler().context("building scheduler")?;
    let result = scheduler.run().context("running batch")?;
    eprintln!("\nbatch result: {} total, {} success, {} failed ({:.2}s)",
        result.total_jobs, result.successful, result.failed, result.total_duration_sec);
    for r in &result.results {
        let status = if r.success { "OK" } else { "FAIL" };
        eprintln!("  {} {} ({:.2}s)", status, r.device_path.display(), r.duration_sec);
        if let Some(err) = &r.error {
            eprintln!("    error: {}", err);
        }
    }
    if result.failed > 0 { std::process::exit(1); }
    Ok(())
}

fn cmd_serve(socket: &std::path::Path) -> Result<()> {
    scuttle_jsonapi::serve(socket).context("JSON API server error")
}

fn cmd_selftest() -> Result<()> {
    eprintln!("Running startup KAT self-tests...");
    let result = scuttle_security::run_startup_selftests();
    eprintln!("  PRNGs tested:  {} ({})", result.prngs_tested.len(), result.prngs_tested.join(", "));
    eprintln!("  Hashes tested: {} ({})", result.hashes_tested.len(), result.hashes_tested.join(", "));
    eprintln!("  Duration:      {:.4}s", result.duration_sec);
    if result.all_passed {
        println!("ALL SELF-TESTS PASSED");
        Ok(())
    } else {
        eprintln!("FAILURES:");
        for f in &result.failures {
            eprintln!("  {}", f);
        }
        std::process::exit(1);
    }
}

fn cmd_tui() -> Result<()> {
    scuttle_tui::run_tui().context("TUI error")
}

fn cmd_sbom() -> Result<()> {
    let sbom = scuttle_conformance::generate_sbom();
    let json = serde_json::to_string_pretty(&sbom)?;
    println!("{}", json);
    Ok(())
}

fn cmd_conformance() -> Result<()> {
    println!("{}", scuttle_conformance::API_STABILITY_DECLARATION);
    Ok(())
}

fn cmd_providers() -> Result<()> {
    let pr = PrngRegistry::default();
    println!("PRNG providers:");
    for n in pr.list() {
        println!("  {}", n);
    }
    println!();
    let hr = HashRegistry::default();
    println!("Hash providers:");
    for n in hr.list() {
        println!("  {}", n);
    }
    println!();
    println!("Methods: {}", all_names().join(", "));
    println!();
    println!("Legacy profiles: {}", scuttle_profiles::list().join(", "));
    Ok(())
}

fn arc_for_prng_name(name: &str) -> Result<Arc<dyn PrngProvider>> {
    Ok(match name.to_ascii_lowercase().as_str() {
        // v0.1 legacy PRNGs:
        "chacha20 (csprng)" | "chacha20" => Arc::new(scuttle_prng::ChaCha20Prng),
        "aes-256-ctr (csprng)" | "aes-256-ctr" | "aes_ctr_prng" | "aes-ctr" => Arc::new(scuttle_prng::AesCtrPrng),
        "isaac-64 (csprng)" | "isaac-64" | "isaac64" | "isaac" => Arc::new(scuttle_prng::Isaac64Prng),
        "mersenne twister" | "mersenne" | "twister" | "mt19937" => Arc::new(scuttle_prng::Mt19937Prng),
        "xoroshiro-256" | "xoroshiro256_prng" => Arc::new(scuttle_prng::Xoroshiro256Prng),
        "splitmix64" => Arc::new(scuttle_prng::SplitMix64Prng),
        "lagged fibonacci" | "add_lagg_fibonacci_prng" | "alfg" => Arc::new(scuttle_prng::AlfgPrng),
        // v0.3 modern PRNGs:
        "blake3-xof (csprng)" | "blake3-xof" | "blake3_xof" => Arc::new(scuttle_prng::Blake3XofPrng),
        "xchacha20 (csprng)" | "xchacha20" => Arc::new(scuttle_prng::XChaCha20Prng),
        "shake128 (csprng)" | "shake128" => Arc::new(scuttle_prng::Shake128Prng),
        "shake256 (csprng)" | "shake256" => Arc::new(scuttle_prng::Shake256Prng),
        "salsa20 (csprng)" | "salsa20" => Arc::new(scuttle_prng::Salsa20Prng),
        // Legacy aliases:
        "auto" => Arc::new(scuttle_prng::ChaCha20Prng),  // uses the fastest available CSPRNG
        "default" | "manual" => Arc::new(scuttle_prng::ChaCha20Prng),
        other => return Err(anyhow!("unknown PRNG name '{other}'")),
    })
}

fn print_legacy_help() {
    print!("\
Usage: nwipe [options] [device1] [device2] ...

Options:
  -V, --version            Prints the version number
  -v, --verbose            Prints more messages to the log
  -h, --help               Prints this help
      --force              Also allow wiping of mounted devices (use --i-know-this-destroys-data)
      --autonuke           Start wiping immediately (scuttle is always non-interactive)
      --autopoweroff       Power off system on completion (no-op in scuttle)
      --sync=NUM           Sync rate (no-op in scuttle; per-pass fdatasync is used)
      --verify=TYPE        off | last | all  (default: last)
      --directio           Force O_DIRECT 
      --cachedio           Force cached I/O (the default)
  -m, --method=METHOD      dod522022m|dod, dodshort|dod3pass, gutmann, ops2,
                           random|prng|stream, zero|quick, one, verify_zero,
                           verify_one, is5enh, bruce7, bmb
  -P, --PDFreportpath=PATH Path to write PDF reports to (or 'noPDF')
  -p, --prng=TYPE          mersenne|twister, isaac, isaac64, add_lagg_fibonacci_prng,
                           xoroshiro256_prng, splitmix64, aes_ctr_prng, chacha20
      --prng=auto          Auto-select fastest PRNG (no-op; v0.3 will benchmark)
      --prng=manual        Use built-in default PRNG (ChaCha20)
      --prng-benchmark     Run PRNG benchmark and exit (no-op)
  -q, --quiet              Anonymize serial numbers
  -r, --rounds=NUM         Number of times to repeat the method (default: 1)
      --noblank            Do NOT blank disk after wipe
      --nowait             Do NOT wait for a key before exiting (no-op)
      --nosignals          Do NOT allow signals to interrupt (no-op)
      --nogui              Do NOT show the GUI (scuttle has no GUI yet)
      --nousb              Do NOT show or wipe USB devices 
      --reverse            Reverse I/O direction 
      --scatter            Scattered I/O order 
      --no-retry-on-io-errors      
      --no-abort-on-block-errors   
      --pdftag             Add host-id tag to PDF 
      --pdfduplex          PDF duplex mode 
  -e, --exclude=DEVICES    Comma-separated list of devices to skip 
  -l, --logfile=FILE       Log file (scheduled for a future release; logs go to stderr)

scuttle v0.2 also adds:
      --profile=NAME       Use a named profile (see `scuttle profiles`)
      --certificate=FMT    none|json|pdf|both  (default: json)
      --i-know-this-destroys-data  Required to wipe real block devices
");
}

fn print_device(d: &NwipeDevice, indent: usize) {
    let pad = " ".repeat(indent);
    println!("{}=== Layer 1 — Device Descriptor ===", pad);
    println!("{}  path:        {}", pad, d.path);
    println!("{}  bus:         {}", pad, d.bus.as_str());
    println!("{}  model:       {}", pad, d.model);
    println!("{}  serial:      {}", pad, d.serial);
    println!("{}  wwn:         {}", pad, d.wwn);
    println!("{}  firmware:    {}", pad, d.firmware_rev);
    println!("{}  driver:      {}", pad, d.driver);
    println!("{}  size:        {} bytes ({})", pad, d.size_bytes, format_size(d.size_bytes));
    println!("{}  logical_bs:  {}", pad, d.logical_block_size);
    println!("{}  physical_bs: {}", pad, d.physical_block_size);
    println!("{}  rotational:  {}", pad, d.rotational);
    println!("{}  removable:   {}", pad, d.removable);
    println!("{}  smart_ok:    {:?}", pad, d.smart_health_ok);
    println!("{}  wear_pct:    {:?}", pad, d.wear_level_pct);
    println!("{}  ata_se:      {} (enhanced={})", pad, d.supports_ata_se, d.supports_ata_se_enhanced);
    println!("{}  nvme_sanitize: {} (format={})", pad, d.supports_nvme_sanitize, d.supports_nvme_format);
    println!("{}  scsi_sanitize: {}", pad, d.supports_scsi_sanitize);
    println!("{}  hpa_present: {}  dco_present: {}", pad, d.hpa_present, d.dco_present);
    println!("{}  sysfs:       {}", pad, d.sysfs_path);
}

fn truncate(s: &str, n: usize) -> String {
    if s.chars().count() <= n { s.to_string() }
    else { s.chars().take(n).collect::<String>() + "…" }
}
