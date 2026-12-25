//! Layer 13 - scuttle CLI
//!
//! Subcommands:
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
    /// Accepts the nwipe flags with their nwipe meaning.
    #[arg(long, global = true)]
    legacy: bool,

    /// Write log messages to FILE instead of stderr (legacy: -l/--logfile).
    #[arg(short = 'l', long, global = true)]
    logfile: Option<PathBuf>,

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
        /// Append the results to this JSONL file (one line per provider).
        #[arg(long)]
        history: Option<PathBuf>,
    },
    /// Generate an Ed25519 signing key: OUT (raw seed, mode 0600) and
    /// OUT.pub (raw public key, for verify-sig --ed25519-pub).
    Keygen {
        out: PathBuf,
    },
    /// Sign a certificate file (e.g. the JSON audit certificate). Writes
    /// `<file>.sig.json` next to it. Pick one key source.
    Sign {
        file: PathBuf,
        /// Ed25519 key: a file holding the raw 32-byte seed.
        #[arg(long, conflicts_with_all = ["gpg_key", "x509_cert"])]
        ed25519_key: Option<PathBuf>,
        /// OpenPGP: key ID/fingerprint/user ID for `gpg --local-user`
        /// ("default" uses gpg's default key).
        #[arg(long, conflicts_with = "x509_cert")]
        gpg_key: Option<String>,
        /// X.509: signer certificate (PEM); needs --x509-key.
        #[arg(long, requires = "x509_key")]
        x509_cert: Option<PathBuf>,
        /// X.509: private key (PEM) for --x509-cert.
        #[arg(long)]
        x509_key: Option<PathBuf>,
        /// GnuPG home directory.
        #[arg(long)]
        gpg_homedir: Option<PathBuf>,
    },
    /// Verify a `<file>.sig.json` signature against the file.
    VerifySig {
        file: PathBuf,
        /// Signature file (default: <file>.sig.json).
        #[arg(long)]
        sig: Option<PathBuf>,
        /// Ed25519 public key: a file holding the raw 32 bytes.
        #[arg(long)]
        ed25519_pub: Option<PathBuf>,
        /// X.509 trust anchor (PEM) the signer certificate must chain to.
        #[arg(long)]
        ca: Option<PathBuf>,
        /// GnuPG home directory holding the signer's public key.
        #[arg(long)]
        gpg_homedir: Option<PathBuf>,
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
        /// Required when any job targets a real block device.
        #[arg(long)]
        i_know_this_destroys_data: bool,
        /// Allow jobs on mounted devices.
        #[arg(long)]
        force: bool,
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
    /// Seal a new random 64-byte volume key in the TPM.
    Seal {
        /// SHA-256 PCRs to bind the key to, e.g. 0,7 (none if omitted).
        #[arg(long, value_delimiter = ',')]
        pcrs: Vec<u32>,
        /// Persistent handle (default: first free from 0x81010001).
        #[arg(long)]
        handle: Option<String>,
    },
    /// Write a sealed key to stdout (for cryptsetup --key-file=-).
    Unseal {
        #[arg(long)]
        handle: String,
        /// The PCRs the key was sealed with.
        #[arg(long, value_delimiter = ',')]
        pcrs: Vec<u32>,
    },
    /// Evict a TPM-sealed key: a crypto erase of data encrypted with it.
    Erase {
        #[arg(long)]
        handle: String,
        /// Required: the key cannot be recovered afterwards.
        #[arg(long)]
        i_know_this_destroys_data: bool,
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

    /// Sign the JSON certificate with this Ed25519 key (raw 32-byte seed file).
    #[arg(long, conflicts_with_all = ["sign_gpg_key", "sign_x509_cert"])]
    sign_ed25519_key: Option<PathBuf>,

    /// Sign the JSON certificate with gpg (key ID / fingerprint, or "default").
    #[arg(long, conflicts_with = "sign_x509_cert")]
    sign_gpg_key: Option<String>,

    /// Sign the JSON certificate as X.509 CMS with this certificate (PEM).
    #[arg(long, requires = "sign_x509_key")]
    sign_x509_cert: Option<PathBuf>,

    /// Private key (PEM) for --sign-x509-cert.
    #[arg(long)]
    sign_x509_key: Option<PathBuf>,

    // ----- Legacy-compatible flags -----
    // Accepted for command-line compatibility; each one is wired to the
    // matching behaviour below (see cmd_wipe).

    /// Legacy: --autonuke. Accepted: `scuttle wipe` never prompts.
    #[arg(long)]
    autonuke: bool,

    /// Power the system off after the wipe completes (legacy --autopoweroff).
    #[arg(long)]
    autopoweroff: bool,

    /// Allow wiping a device that is mounted or holds a mounted partition.
    #[arg(long)]
    force: bool,

    /// Legacy: --nogui. Accepted: `scuttle wipe` is text-only; the
    /// interactive interface is `scuttle tui`.
    #[arg(long)]
    nogui: bool,

    /// Refuse to wipe USB-attached devices.
    #[arg(long)]
    nousb: bool,

    /// Legacy: --nowait. Accepted: scuttle exits as soon as the wipe ends.
    #[arg(long)]
    nowait: bool,

    /// Do not install SIGINT/SIGTERM/SIGHUP handlers: the default signal
    /// action ends the process immediately, without an "aborted" certificate.
    #[arg(long)]
    nosignals: bool,

    /// Legacy: --quiet (anonymize serial numbers in output).
    #[arg(short = 'q', long)]
    quiet: bool,

    /// Legacy: --verbose (use -v instead).
    #[arg(long)]
    verbose_legacy: bool,

    /// fdatasync every NUM blocks (0 = once per pass, the default).
    #[arg(long)]
    sync: Option<u64>,

    /// Legacy: --PDFreportpath=PATH (directory for PDF reports, or `noPDF`).
    /// Only the long form is accepted: `-P` is not used by scuttle.
    #[arg(long = "PDFreportpath", alias = "pdfreportpath")]
    pdf_report_path: Option<PathBuf>,

    /// Comma-separated devices to refuse (by path or name, e.g. sda,/dev/sdb).
    #[arg(short = 'e', long)]
    exclude: Option<String>,

    /// Print a host identification tag on PDF certificates.
    #[arg(long)]
    pdftag: bool,

    /// Add a blank back page to PDF certificates for double-sided printing.
    #[arg(long)]
    pdfduplex: bool,

    /// Open the device with O_DIRECT (bypass the page cache).
    #[arg(long, conflicts_with = "cachedio")]
    directio: bool,

    /// Use cached (buffered) I/O, the default.
    #[arg(long)]
    cachedio: bool,

    /// Write and verify from the last block to the first.
    #[arg(long, conflicts_with = "scatter")]
    reverse: bool,

    /// Write and verify blocks in a seeded random order.
    #[arg(long)]
    scatter: bool,

    /// Do not retry a block whose read or write fails (default: 2 retries).
    #[arg(long)]
    no_retry_on_io_errors: bool,

    /// Keep going past blocks that fail after the retries; they are listed
    /// in the certificate and the result is "failure".
    #[arg(long)]
    no_abort_on_block_errors: bool,

    /// Benchmark the PRNGs and exit.
    #[arg(long)]
    prng_benchmark: bool,

    /// Seconds per PRNG for --prng-benchmark and --prng=auto (default 1.0
    /// and 0.25).
    #[arg(long)]
    prng_bench_seconds: Option<f64>,
}

fn method_value_parser(s: &str) -> Result<String, String> {
    // Accept both the scuttle names and the legacy aliases.
    let name = match s.to_ascii_lowercase().as_str() {
        // Scuttle names.
        "zero" | "one" | "random" | "dod" | "dodshort" | "gutmann"
        | "ops2" | "is5enh" | "schneier" | "bmb" => s.to_string(),
        // Legacy aliases (mapped to scuttle names).
        "dod522022m" => "dod".into(),
        "dod3pass"   => "dodshort".into(),
        "quick"      => "zero".into(),
        "prng" | "stream" => "random".into(),
        "bruce7"     => "schneier".into(),
        other => return Err(format!(
            "unknown method '{other}'; choices: zero, one, random, dod, dodshort, gutmann, ops2, is5enh, schneier, bmb (legacy aliases: dod522022m, dod3pass, quick, prng, stream, bruce7)"
        )),
    };
    Ok(name)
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
    let mut logger = env_logger::Builder::from_env(env_logger::Env::default().default_filter_or(level));
    if let Some(path) = &cli.logfile {
        let f = std::fs::OpenOptions::new().create(true).append(true).open(path)
            .with_context(|| format!("opening log file {}", path.display()))?;
        logger.target(env_logger::Target::Pipe(Box::new(f))).format_timestamp_secs();
    } else {
        logger.format_timestamp(None);
    }
    logger.init();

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
        Cmd::Benchmark { bytes, block, history } => cmd_benchmark(bytes, block, history.as_deref()),
        Cmd::Keygen { out } => {
            let (pub_path, fp) = scuttle_signing::write_ed25519_keypair(&out)
                .with_context(|| format!("writing {}", out.display()))?;
            println!("Ed25519 key written to {} (public key: {})", out.display(), pub_path.display());
            println!("fingerprint: {fp}");
            Ok(())
        }
        Cmd::Sign { file, ed25519_key, gpg_key, x509_cert, x509_key, gpg_homedir } =>
            cmd_sign(&file, ed25519_key, gpg_key, x509_cert, x509_key, gpg_homedir),
        Cmd::VerifySig { file, sig, ed25519_pub, ca, gpg_homedir } =>
            cmd_verify_sig(&file, sig, ed25519_pub, ca, gpg_homedir),
        Cmd::Smart { device } => cmd_smart(&device),
        Cmd::Tpm { action } => cmd_tpm(action),
        Cmd::Batch { spec, i_know_this_destroys_data, force } => cmd_batch(&spec, i_know_this_destroys_data, force),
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
    let mut dev = devs.iter().find(|d| std::path::Path::new(&d.path) == device)
        .ok_or_else(|| anyhow!("device not found in /sys/block enumeration: {}", device.display()))?
        .clone();
    let notes = scuttle_firmware::probe_capabilities(&mut dev);

    print_device(&dev, 0);
    for n in &notes {
        println!("  (probe) {n}");
    }
    let media = classify(&dev).context("classifying device media")?;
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

    if legacy {
        if args.autonuke { eprintln!("scuttle: --autonuke accepted (scuttle wipe never prompts)"); }
        if args.nogui    { eprintln!("scuttle: --nogui accepted (scuttle wipe is text-only; see `scuttle tui`)"); }
        if args.nowait   { eprintln!("scuttle: --nowait accepted (scuttle exits when the wipe ends)"); }
        if args.verbose_legacy { eprintln!("scuttle: --verbose is deprecated (use -v / -vv / -vvv)"); }
    }

    if args.prng_benchmark {
        return cmd_prng_benchmark(args.prng_bench_seconds.unwrap_or(1.0), args.io_block);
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
                Some(n) => arc_for_prng_name_timed(n, args.prng_bench_seconds)?,
                None => scuttle_prng::default_provider(),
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

    check_target_allowed(&args, &dev, is_block)?;
    let mut dev = dev;
    if is_block {
        for n in scuttle_firmware::probe_capabilities(&mut dev) {
            log::info!("capability probe: {n}");
        }
    }

    let media = classify(&dev).context("classifying device media")?;

    // Resolve PRNG (used for any PrngStream pass).
    let _prng_reg = PrngRegistry::default();
    let prng: Arc<dyn PrngProvider> = match &prng_name {
        Some(n) => arc_for_prng_name_timed(n, args.prng_bench_seconds)?,
        None => {
            // For modern profiles, try to use the first PRNG in the pool.
            if let Some(prof_name) = &args.profile {
                let p = profile_by_name(prof_name).ok();
                if let Some(p) = p {
                    if !p.prng_pool.is_empty() {
                        arc_for_prng_name_timed(&p.prng_pool[0], args.prng_bench_seconds).unwrap_or_else(|_| scuttle_prng::default_provider())
                    } else {
                        scuttle_prng::default_provider()
                    }
                } else {
                    scuttle_prng::default_provider()
                }
            } else {
                scuttle_prng::default_provider()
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

    // Profile constraints (modern profiles).
    let constraints = args.profile.as_deref()
        .and_then(|n| profile_by_name(n).ok())
        .filter(|p| p.is_modern)
        .map(|p| p.constraints);
    let mut abort_on_verify_failure = false;
    if let Some(c) = &constraints {
        let r = c.rounds_for(method_spec.passes.len(), rounds);
        if r != rounds {
            eprintln!("scuttle: profile needs at least {} passes; rounds {} -> {}",
                c.minimum_passes.unwrap_or(1), rounds, r);
            rounds = r;
        }
        abort_on_verify_failure = c.abort_on_verify_failure();
        if c.require_secure_erase_capable() && firmware_erase.is_none() {
            bail!("profile requires a firmware secure erase, and {} offers none that scuttle can run", dev.path);
        }
        if c.require_signed_certificate() && signer_from_args(&args)?.is_none() {
            bail!("profile requires a signed certificate: pass --sign-ed25519-key, --sign-gpg-key or --sign-x509-cert/--sign-x509-key");
        }
    }

    // Resolve hash.
    let _hash_reg = HashRegistry::default();
    let hash: Box<dyn HashProvider> = match args.hash.as_deref() {
        Some("sha-256") | Some("sha256") | None => Box::new(Sha256),
        Some("sha-512") | Some("sha512") => Box::new(Sha512),
        Some("blake3") => Box::new(Blake3),
        Some(other) => return Err(anyhow!("unknown hash '{other}'")),
    };
    if cfg!(feature = "fips") && !hash.fips_eligible() {
        bail!("{} is not FIPS-eligible; this is a FIPS build (use sha-256 or sha-512)", hash.name());
    }

    let verify_level = parse_verify(&verify_str)?;

    // Anonymize serials if --quiet.
    let dev_for_run: NwipeDevice = if args.quiet {
        let mut d = dev.clone();
        d.serial = if d.serial.is_empty() { "??????".into() } else { "XXXXXX".into() };
        d.wwn = String::new();
        d
    } else {
        dev
    };

    let cancel = signal_flag(args.nosignals)?;
    let opts = JobOptions {
        io_block: args.io_block,
        verify: verify_level,
        noblank,
        rounds,
        firmware_erase,
        on_progress: Some(progress_printer()),
        cancel,
        order: io_order(&args),
        direct_io: args.directio,
        sync_every: args.sync.unwrap_or(0),
        retries: if args.no_retry_on_io_errors { 0 } else { 2 },
        abort_on_block_error: !args.no_abort_on_block_errors,
        abort_on_verify_failure,
    };

    eprintln!("scuttle v{} — about to wipe {} with method '{}', rounds={}",
        env!("CARGO_PKG_VERSION"), dev_for_run.path, method_label_for_output, rounds);
    eprintln!("  size:      {}", format_size(dev_for_run.size_bytes));
    eprintln!("  media:     {} ({})", media.media_class, media.primary_nist_class().as_str());
    eprintln!("  prng:      {}", prng.name());
    eprintln!("  hash:      {}", hash.name());
    eprintln!("  verify:    {}", verify_str);
    eprintln!("  certificate: {}", cert_str);
    eprintln!("  io_block:  {} bytes ({} order, {} I/O)", args.io_block,
        opts.order.as_str(), if opts.direct_io { "direct" } else { "cached" });
    if opts.cancel.is_some() {
        eprintln!("  press Ctrl-C to stop after the current block (twice to exit at once)");
    }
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

    if outcome.aborted {
        eprintln!("scuttle: wipe interrupted; the device is only partly overwritten");
    }

    let basename = std::path::Path::new(&dev_for_run.path).file_name()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_else(|| "device".into());
    let method_slug = slug(&method_label_for_output);
    let out_stem = out_stem_for(&args, &format!("{basename}.{method_slug}"));
    let pdf_opts = pdf_options(&args, &outcome.audit);
    write_certificates(&outcome.audit, &out_stem, &cert_str, &pdf_opts)?;
    sign_certificate(&args, &outcome.audit, &out_stem, &cert_str)?;

    // Legacy --PDFreportpath: also write a PDF to that directory if specified.
    if let Some(p) = &args.pdf_report_path {
        if p.to_string_lossy() != "noPDF" && cert_str.to_ascii_lowercase() != "none" {
            let ppath = p.join(format!("{}.{}.pdf", basename, method_slug));
            scuttle_pdf::render_to_file_with(&outcome.audit, &pdf_opts, &ppath)
                .context("rendering legacy PDFreportpath PDF")?;
            eprintln!("legacy PDFreportpath PDF written to: {}", ppath.display());
        }
    }

    finish_job(outcome.ok, outcome.aborted, args.autopoweroff)
}

/// Free-space-only wipe: no block-device access; file-fill + delete.
fn cmd_wipe_freespace(args: WipeArgs, legacy: bool) -> Result<()> {
    use scuttle_freespace::{FreespaceOptions, run as fs_run};

    if !args.device.exists() {
        return Err(anyhow!("target path does not exist: {}", args.device.display()));
    }

    // Resolve method (default: zero).
    let method = if let Some(m) = &args.method {
        let prng = match &args.prng {
            Some(n) => arc_for_prng_name_timed(n, args.prng_bench_seconds)?,
            None => scuttle_prng::default_provider(),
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
    if cfg!(feature = "fips") && !hash.fips_eligible() {
        bail!("{} is not FIPS-eligible; this is a FIPS build (use sha-256 or sha-512)", hash.name());
    }

    let verify_level = parse_verify(args.verify.as_deref().unwrap_or("none"))?;
    if legacy && (args.reverse || args.scatter || args.directio) {
        eprintln!("scuttle: --reverse/--scatter/--directio apply to block devices; free-space mode writes files in order");
    }

    let cert_str = args.certificate.as_deref().unwrap_or("json").to_string();

    let opts = FreespaceOptions {
        io_block: args.io_block,
        verify: verify_level,
        rounds: args.rounds.unwrap_or(1),
        max_file_size: args.max_file_mib * 1024 * 1024,
        on_progress: Some(freespace_progress_printer()),
        temp_dir: None,
        max_total_bytes: None,
        cancel: signal_flag(args.nosignals)?,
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

    if outcome.aborted {
        eprintln!("scuttle: free-space wipe interrupted; its temp files were removed");
    }
    for p in &outcome.temp_paths {
        eprintln!("scuttle: could not delete temp file {}", p.display());
    }

    let basename = std::path::Path::new(&args.device).file_name()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_else(|| "freespace".into());
    let out_stem = out_stem_for(&args, &format!("{basename}.freespace-{}", slug(&method.label)));
    let pdf_opts = pdf_options(&args, &outcome.audit);
    write_certificates(&outcome.audit, &out_stem, &cert_str, &pdf_opts)?;
    sign_certificate(&args, &outcome.audit, &out_stem, &cert_str)?;

    finish_job(outcome.ok, outcome.aborted, args.autopoweroff)
}

// ---------------------------------------------------------------------------
// Wipe helpers

/// The signer chosen by the --sign-* options, if any.
fn signer_from_args(args: &WipeArgs) -> Result<Option<Box<dyn scuttle_signing::SignerBackend>>> {
    Ok(if let Some(k) = &args.sign_ed25519_key {
        Some(Box::new(scuttle_signing::Ed25519Signer::new(scuttle_signing::load_ed25519_key(k)?)))
    } else if let Some(k) = &args.sign_gpg_key {
        Some(Box::new(scuttle_signing::OpenPgpSigner {
            key: (k != "default").then(|| k.clone()),
            homedir: None,
        }))
    } else if let (Some(cert), Some(key)) = (&args.sign_x509_cert, &args.sign_x509_key) {
        Some(Box::new(scuttle_signing::X509Signer { cert: cert.clone(), key: key.clone() }))
    } else {
        None
    })
}

/// Sign the JSON certificate when a --sign-* option is given. The signature
/// covers the JSON file's bytes; it is written beside it as `.json.sig.json`.
/// If the chosen format has no JSON file, the JSON certificate is written too.
fn sign_certificate(
    args: &WipeArgs,
    audit: &scuttle_audit::AuditRecord,
    out_stem: &std::path::Path,
    cert_str: &str,
) -> Result<()> {
    let Some(signer) = signer_from_args(args)? else { return Ok(()) };
    let json_path = PathBuf::from(format!("{}.json", out_stem.to_string_lossy()));
    if !matches!(cert_str.to_ascii_lowercase().as_str(), "json" | "both" | "all") {
        std::fs::write(&json_path, audit.to_sorted_json()?)
            .context("writing JSON certificate for signing")?;
        eprintln!("audit certificate (JSON) written to: {} (needed for the signature)", json_path.display());
    }
    let payload = std::fs::read(&json_path)?;
    let sig = signer.sign_bytes(&payload).context("signing the certificate")?;
    let sig_path = sig_path_for(&json_path);
    std::fs::write(&sig_path, serde_json::to_string_pretty(&scuttle_signing::SignatureJson::from(&sig))?)?;
    eprintln!("{} signature ({}) written to: {}", sig.algorithm, sig.key_fingerprint, sig_path.display());
    Ok(())
}
// ---------------------------------------------------------------------------

fn parse_verify(s: &str) -> Result<VerifyLevel> {
    Ok(match s.to_ascii_lowercase().as_str() {
        "none" | "off" | "0" => VerifyLevel::None,
        "final" | "last" | "1" => VerifyLevel::FinalPass,
        "every" | "all" | "2" => VerifyLevel::EveryPass,
        "spot" | "spot5" | "3" => VerifyLevel::Spot5Pct,
        "entire" | "4" => VerifyLevel::EntireDevice,
        "statistical" | "full" | "5" => VerifyLevel::FullStatistical,
        other => bail!("unknown verify level '{other}' (none|final|every|spot|entire|statistical)"),
    })
}

fn io_order(args: &WipeArgs) -> scuttle_verify::IoOrder {
    if args.reverse {
        scuttle_verify::IoOrder::Reverse
    } else if args.scatter {
        scuttle_verify::IoOrder::Scatter
    } else {
        scuttle_verify::IoOrder::Forward
    }
}

/// Install the interrupt handlers unless --nosignals was given.
fn signal_flag(nosignals: bool) -> Result<Option<Arc<std::sync::atomic::AtomicBool>>> {
    if nosignals {
        return Ok(None);
    }
    Ok(Some(scuttle_core::signals::install().context("installing signal handlers")?))
}

/// Refuse targets excluded by --exclude / --nousb, and mounted devices
/// unless --force is given.
fn check_target_allowed(args: &WipeArgs, dev: &NwipeDevice, is_block: bool) -> Result<()> {
    let name = std::path::Path::new(&dev.path).file_name()
        .map(|s| s.to_string_lossy().to_string()).unwrap_or_default();
    if let Some(list) = &args.exclude {
        let target = std::fs::canonicalize(&dev.path).unwrap_or_else(|_| PathBuf::from(&dev.path));
        for item in list.split(',').map(str::trim).filter(|s| !s.is_empty()) {
            let item_path = if item.contains('/') { PathBuf::from(item) } else { PathBuf::from("/dev").join(item) };
            let item_canon = std::fs::canonicalize(&item_path).unwrap_or(item_path);
            if item_canon == target || item == name {
                bail!("{} is excluded by --exclude", dev.path);
            }
        }
    }
    if args.nousb && dev.bus == scuttle_devices::Bus::Usb {
        bail!("{} is a USB device and --nousb is set", dev.path);
    }
    if is_block && !args.force {
        if let Some(m) = scuttle_devices::in_use(&name) {
            bail!("{} is in use: {} is mounted on {} (unmount it, or pass --force)", dev.path, m.0, m.1);
        }
    }
    Ok(())
}

/// Progress line for block wipes, redrawn at most ten times a second.
fn progress_printer() -> scuttle_core::ProgressCb {
    let last = std::sync::Mutex::new(std::time::Instant::now() - std::time::Duration::from_secs(1));
    Arc::new(move |p: &scuttle_core::Progress| {
        let done = p.bytes_done == p.bytes_total;
        let mut l = last.lock().unwrap();
        if !done && l.elapsed() < std::time::Duration::from_millis(100) {
            return;
        }
        *l = std::time::Instant::now();
        let pct = if p.bytes_total > 0 { p.bytes_done as f64 / p.bytes_total as f64 * 100.0 } else { 100.0 };
        eprint!("\r  pass {}/{} {:<6}: {:>6.2}% ({:>10} / {:<10})   ",
            p.pass_index, p.pass_total, p.phase.as_str(), pct,
            format_size(p.bytes_done), format_size(p.bytes_total));
        if done {
            eprintln!();
        }
    })
}

fn freespace_progress_printer() -> scuttle_freespace::FsProgressCb {
    let last = std::sync::Mutex::new(std::time::Instant::now() - std::time::Duration::from_secs(1));
    Arc::new(move |pi: usize, pt: usize, bd: u64, bt: u64| {
        let mut l = last.lock().unwrap();
        if l.elapsed() < std::time::Duration::from_millis(100) {
            return;
        }
        *l = std::time::Instant::now();
        let pct = if bt > 0 { bd as f64 / bt as f64 * 100.0 } else { 100.0 };
        eprint!("\r  pass {pi}/{pt} freespace: {pct:>6.2}% ({:>10} / {:<10})   ",
            format_size(bd), format_size(bt));
    })
}

fn slug(label: &str) -> String {
    label.to_lowercase().replace([' ', '/'], "-")
}

fn out_stem_for(args: &WipeArgs, default_name: &str) -> PathBuf {
    let out_dir = args.out.as_ref().and_then(|p| p.parent().map(|x| x.to_path_buf()))
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| PathBuf::from("."));
    args.out.as_ref().and_then(|p| p.file_stem().map(PathBuf::from))
        .map(|s| out_dir.join(s))
        .unwrap_or_else(|| out_dir.join(default_name))
}

fn pdf_options(args: &WipeArgs, audit: &scuttle_audit::AuditRecord) -> scuttle_pdf::PdfOptions {
    scuttle_pdf::PdfOptions {
        host_tag: if args.pdftag { scuttle_pdf::host_tag(audit) } else { None },
        duplex: args.pdfduplex,
    }
}

/// Write the audit certificate(s) in the requested format(s).
fn write_certificates(
    audit: &scuttle_audit::AuditRecord,
    out_stem: &std::path::Path,
    cert_str: &str,
    pdf_opts: &scuttle_pdf::PdfOptions,
) -> Result<()> {
    let fmt = cert_str.to_ascii_lowercase();
    let formats: &[&str] = match fmt.as_str() {
        "none" => {
            eprintln!("scuttle: certificate output suppressed (--certificate none)");
            return Ok(());
        }
        "both" => &["json", "pdf"],
        "all" => &["json", "pdf", "xml", "csv", "html", "yaml"],
        "json" => &["json"],
        "pdf" => &["pdf"],
        "xml" => &["xml"],
        "csv" => &["csv"],
        "html" => &["html"],
        "yaml" => &["yaml"],
        other => bail!("unknown certificate format '{other}' (use none|json|pdf|xml|csv|html|yaml|both|all)"),
    };
    for f in formats {
        let path = PathBuf::from(format!("{}.{f}", out_stem.to_string_lossy()));
        match *f {
            "pdf" => scuttle_pdf::render_to_file_with(audit, pdf_opts, &path)
                .context("rendering PDF certificate")?,
            "json" => std::fs::write(&path, audit.to_sorted_json().context("serializing audit record")?)
                .context("writing JSON certificate")?,
            "xml" => std::fs::write(&path, scuttle_audit::to_xml(audit)?)?,
            "csv" => std::fs::write(&path, scuttle_audit::to_csv(audit)?)?,
            "html" => std::fs::write(&path, scuttle_audit::to_html(audit)?)?,
            "yaml" => std::fs::write(&path, scuttle_audit::to_yaml(audit)?)?,
            _ => unreachable!(),
        }
        eprintln!("audit certificate ({:<4}) written to: {}", f.to_uppercase(), path.display());
    }
    Ok(())
}

/// Exit status: 0 success, 1 failure, 130 interrupted. Powers off after a
/// completed (not interrupted) job when --autopoweroff is set.
fn finish_job(ok: bool, aborted: bool, autopoweroff: bool) -> Result<()> {
    if aborted {
        std::process::exit(130);
    }
    if autopoweroff {
        eprintln!("scuttle: --autopoweroff: powering off");
        let status = std::process::Command::new("poweroff").status()
            .or_else(|_| std::process::Command::new("shutdown").args(["-P", "now"]).status());
        match status {
            Ok(s) if s.success() => {}
            Ok(s) => eprintln!("scuttle: poweroff exited with {s}"),
            Err(e) => eprintln!("scuttle: could not run poweroff: {e}"),
        }
    }
    if !ok {
        std::process::exit(1);
    }
    Ok(())
}

fn cmd_prng_benchmark(seconds: f64, block: usize) -> Result<()> {
    let pr = PrngRegistry::default();
    eprintln!("Benchmarking {} PRNGs for {seconds:.2}s each ({block} byte blocks)...", pr.list().len());
    let results = scuttle_benchmark::bench_prngs_for(&pr, seconds, block, false);
    println!("{}", scuttle_benchmark::format_leaderboard(&results));
    let csprng = scuttle_benchmark::bench_prngs_for(&pr, (seconds / 4.0).max(0.05), block, true);
    if let Some(f) = scuttle_benchmark::fastest(&csprng) {
        eprintln!("--prng=auto would pick: {} ({:.2} MB/s)", f.provider_name, f.throughput_mbps);
    }
    Ok(())
}

fn cmd_benchmark(bytes: u64, block: usize, history: Option<&std::path::Path>) -> Result<()> {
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
    if let Some(path) = history {
        let all: Vec<_> = prng_results.iter().chain(hash_results.iter()).cloned().collect();
        scuttle_benchmark::append_history(path, &all)
            .with_context(|| format!("appending to {}", path.display()))?;
        eprintln!("results appended to {}", path.display());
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
        Some(TpmAction::Seal { pcrs, handle }) => {
            let k = scuttle_tpm::seal_key(&pcrs, handle.as_deref())
                .map_err(|e| anyhow!("TPM seal error: {}", e))?;
            println!("sealed a {}-byte key at {}", scuttle_tpm::KEY_BYTES, k.handle);
            if k.pcr_selection.is_empty() {
                println!("  not bound to PCRs");
            } else {
                println!("  bound to {}", k.pcr_selection);
            }
            Ok(())
        }
        Some(TpmAction::Unseal { handle, pcrs }) => {
            use std::io::Write as _;
            let mut key = scuttle_tpm::unseal_key(&handle, &pcrs)
                .map_err(|e| anyhow!("TPM unseal error: {}", e))?;
            let r = std::io::stdout().lock().write_all(&key);
            key.iter_mut().for_each(|b| *b = 0);
            r?;
            Ok(())
        }
        Some(TpmAction::Erase { handle, i_know_this_destroys_data }) => {
            if !i_know_this_destroys_data {
                bail!("erasing a TPM key destroys any data encrypted with it; pass --i-know-this-destroys-data");
            }
            let r = scuttle_tpm::tpm_crypto_erase(&handle).map_err(|e| anyhow!("TPM erase error: {}", e))?;
            println!("TPM erase: {} ({})", r.operation, r.tool);
            if r.success {
                println!("  SUCCESS");
                Ok(())
            } else {
                Err(anyhow!("TPM erase failed: {} {}", r.stderr, r.notes.join("; ")))
            }
        }
    }
}

fn cmd_batch(spec_path: &std::path::Path, i_know: bool, force: bool) -> Result<()> {
    let spec = scuttle_batch::BatchSpec::from_file(spec_path)
        .context("parsing batch spec")?;
    for job in &spec.jobs {
        let p = std::path::Path::new(&job.device);
        if !p.exists() {
            bail!("batch job device does not exist: {}", job.device);
        }
        if is_block_device(p) {
            if !i_know {
                bail!("refusing to wipe block device {} without --i-know-this-destroys-data", job.device);
            }
            let name = p.file_name().map(|s| s.to_string_lossy().to_string()).unwrap_or_default();
            if let (false, Some(m)) = (force, scuttle_devices::in_use(&name)) {
                bail!("{} is in use: {} is mounted on {} (unmount it, or pass --force)", job.device, m.0, m.1);
            }
        }
    }
    let cert = spec.certificate.clone().unwrap_or_else(|| "json".into());
    let out_dir = PathBuf::from(spec.out_dir.clone().unwrap_or_else(|| ".".into()));
    if cert != "none" {
        std::fs::create_dir_all(&out_dir)
            .with_context(|| format!("creating {}", out_dir.display()))?;
    }
    eprintln!("scuttle batch: mode={}, jobs={}", spec.mode, spec.jobs.len());
    let cancel = signal_flag(false)?;
    let scheduler = spec.build_scheduler_with_cancel(cancel).context("building scheduler")?;
    let result = scheduler.run().context("running batch")?;
    eprintln!("\nbatch result: {} total, {} success, {} failed ({:.2}s)",
        result.total_jobs, result.successful, result.failed, result.total_duration_sec);
    let mut aborted = false;
    for r in &result.results {
        let status = match r.audit.as_ref().map(|a| a.result.as_str()) {
            Some("aborted") => { aborted = true; "ABORTED" }
            _ if r.success => "OK",
            _ => "FAIL",
        };
        eprintln!("  {} {} ({:.2}s)", status, r.device_path.display(), r.duration_sec);
        if let Some(err) = &r.error {
            eprintln!("    error: {}", err);
        }
        if let Some(audit) = &r.audit {
            let base = r.device_path.file_name()
                .map(|s| s.to_string_lossy().to_string()).unwrap_or_else(|| "device".into());
            let stem = out_dir.join(format!("{base}.{}", slug(&audit.method_label)));
            write_certificates(audit, &stem, &cert, &scuttle_pdf::PdfOptions::default())?;
        }
    }
    if aborted || scuttle_core::signals::interrupted() { std::process::exit(130); }
    if result.failed > 0 { std::process::exit(1); }
    Ok(())
}

fn sig_path_for(file: &std::path::Path) -> PathBuf {
    PathBuf::from(format!("{}.sig.json", file.display()))
}

fn cmd_sign(
    file: &std::path::Path,
    ed25519_key: Option<PathBuf>,
    gpg_key: Option<String>,
    x509_cert: Option<PathBuf>,
    x509_key: Option<PathBuf>,
    gpg_homedir: Option<PathBuf>,
) -> Result<()> {
    use scuttle_signing::SignerBackend;
    let payload = std::fs::read(file).with_context(|| format!("reading {}", file.display()))?;
    let signer: Box<dyn SignerBackend> = if let Some(k) = ed25519_key {
        Box::new(scuttle_signing::Ed25519Signer::new(scuttle_signing::load_ed25519_key(&k)?))
    } else if let Some(k) = gpg_key {
        Box::new(scuttle_signing::OpenPgpSigner {
            key: (k != "default").then_some(k),
            homedir: gpg_homedir,
        })
    } else if let (Some(cert), Some(key)) = (x509_cert, x509_key) {
        Box::new(scuttle_signing::X509Signer { cert, key })
    } else {
        bail!("choose a key: --ed25519-key, --gpg-key or --x509-cert with --x509-key");
    };
    let sig = signer.sign_bytes(&payload)?;
    let out = sig_path_for(file);
    std::fs::write(&out, serde_json::to_string_pretty(&scuttle_signing::SignatureJson::from(&sig))?)?;
    eprintln!("{} signature ({}) written to: {}", sig.algorithm, sig.key_fingerprint, out.display());
    Ok(())
}

fn cmd_verify_sig(
    file: &std::path::Path,
    sig: Option<PathBuf>,
    ed25519_pub: Option<PathBuf>,
    ca: Option<PathBuf>,
    gpg_homedir: Option<PathBuf>,
) -> Result<()> {
    let payload = std::fs::read(file).with_context(|| format!("reading {}", file.display()))?;
    let sig_path = sig.unwrap_or_else(|| sig_path_for(file));
    let sj: scuttle_signing::SignatureJson = serde_json::from_slice(&std::fs::read(&sig_path)
        .with_context(|| format!("reading {}", sig_path.display()))?)?;
    let s = scuttle_signing::SignatureResult::from(&sj);
    let ok = match s.algorithm.as_str() {
        "ed25519" => {
            let p = ed25519_pub.ok_or_else(|| anyhow!("ed25519 signature: pass --ed25519-pub"))?;
            let vk = scuttle_signing::load_ed25519_public(&p)?;
            scuttle_signing::verify_ed25519_bytes(&payload, &s, &vk)?
        }
        "openpgp" => {
            match scuttle_signing::verify_openpgp_bytes(&payload, &s, gpg_homedir.as_deref())? {
                Some(fp) => { eprintln!("good OpenPGP signature by {fp}"); true }
                None => false,
            }
        }
        "x509-cms" => {
            let ca = ca.ok_or_else(|| anyhow!("X.509 signature: pass --ca"))?;
            scuttle_signing::verify_x509_bytes(&payload, &s, &ca)?
        }
        other => bail!("unknown signature algorithm '{other}'"),
    };
    if ok {
        println!("signature OK ({}, key {})", s.algorithm, s.key_fingerprint);
        Ok(())
    } else {
        println!("signature INVALID for {}", file.display());
        std::process::exit(1);
    }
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

/// Benchmark the CSPRNGs for `seconds` each and return the fastest.
fn fastest_csprng(seconds: f64) -> Result<Arc<dyn PrngProvider>> {
    let results = scuttle_benchmark::bench_prngs_for(&PrngRegistry::default(), seconds, 1 << 20, true);
    let best = scuttle_benchmark::fastest(&results)
        .ok_or_else(|| anyhow!("--prng=auto: no CSPRNG passed its self-test"))?;
    eprintln!("scuttle: --prng=auto picked {} ({:.0} MB/s)", best.provider_name, best.throughput_mbps);
    arc_for_prng_name(&best.provider_name)
}

/// Like `arc_for_prng_name`, with a benchmark time for `auto`.
fn arc_for_prng_name_timed(name: &str, auto_seconds: Option<f64>) -> Result<Arc<dyn PrngProvider>> {
    if name.eq_ignore_ascii_case("auto") {
        return fastest_csprng(auto_seconds.unwrap_or(0.25));
    }
    arc_for_prng_name(name)
}

fn arc_for_prng_name(name: &str) -> Result<Arc<dyn PrngProvider>> {
    if name.eq_ignore_ascii_case("auto") {
        return fastest_csprng(0.25);
    }
    scuttle_prng::arc_by_name(name).ok_or_else(|| anyhow!("unknown PRNG name '{name}'"))
}

fn print_legacy_help() {
    print!("\
Usage: nwipe [options] [device1] [device2] ...

Options:
  -V, --version            Prints the version number
  -v, --verbose            Prints more messages to the log
  -h, --help               Prints this help
      --force              Allow wiping a device that is mounted or has mounted partitions
      --autonuke           Accepted (scuttle wipe never prompts)
      --autopoweroff       Power off the system when the wipe completes
      --sync=NUM           fdatasync every NUM blocks (default: once per pass)
      --verify=TYPE        off | last | all | spot | entire | statistical  (default: last)
      --directio           Use O_DIRECT (bypass the page cache)
      --cachedio           Use cached I/O (the default)
  -m, --method=METHOD      dod522022m|dod, dodshort|dod3pass, gutmann, ops2,
                           random|prng|stream, zero|quick, one, verify_zero,
                           verify_one, is5enh, bruce7, bmb
      --PDFreportpath=PATH Directory to write PDF reports to (or 'noPDF')
  -p, --prng=TYPE          mersenne|twister, isaac, isaac64, add_lagg_fibonacci_prng,
                           xoroshiro256_prng, splitmix64, aes_ctr_prng, chacha20
      --prng=auto          Benchmark the CSPRNGs and use the fastest
      --prng=manual        Use the built-in default PRNG (ChaCha20)
      --prng-benchmark     Benchmark the PRNGs and exit
      --prng-bench-seconds=N  Seconds per PRNG for the benchmark / auto
  -q, --quiet              Anonymize serial numbers
  -r, --rounds=NUM         Number of times to repeat the method (default: 1)
      --noblank            Do NOT blank disk after wipe
      --nowait             Accepted (scuttle exits when the wipe ends)
      --nosignals          Do NOT catch Ctrl-C/SIGTERM (no \"aborted\" certificate)
      --nogui              Accepted (the interactive interface is `scuttle tui`)
      --nousb              Refuse to wipe USB devices
      --reverse            Write and verify from the last block to the first
      --scatter            Write and verify blocks in a seeded random order
      --no-retry-on-io-errors      Do not retry failing blocks (default: 2 retries)
      --no-abort-on-block-errors   Record failing blocks and continue
      --pdftag             Print a host identification tag on the PDF
      --pdfduplex          Add a blank back page for double-sided printing
  -e, --exclude=DEVICES    Comma-separated list of devices to refuse
  -l, --logfile=FILE       Write log messages to FILE

Ctrl-C stops the wipe after the current block and writes an \"aborted\"
certificate (exit status 130); a second Ctrl-C exits at once.

scuttle also adds:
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
