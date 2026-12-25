//! Layer 13 — Classic terminal-style TUI.
//!
//! A re-imagining of the classic terminal-based disk sanitization interface
//! ncurses interface, rebuilt on `ratatui` + `crossterm` and wired into every
//! feature the Scuttle framework provides:
//!
//!   * 10 wipe methods (zero, one, random, DoD 5220.22-M, DoD Short, Gutmann,
//!     RCMP TSSIT OPS-II, HMG IS5 Enhanced, Schneier 7-Pass, BMB21-2019).
//!   * 12 PRNG providers (ChaCha20, AES-256-CTR, ISAAC-64, Mersenne Twister,
//!     XORoshiro-256, SplitMix64, Lagged Fibonacci, BLAKE3-XOF, XChaCha20,
//!     SHAKE128, SHAKE256, Salsa20).
//!   * 20 profiles (9 legacy + 11 modern, policy-driven).
//!   * 4 hash providers (SHA-256, SHA-512, BLAKE2b-512, BLAKE3-256).
//!   * 3 verification levels (none, final pass, every pass).
//!   * 9 certificate formats (none, JSON, PDF, XML, CSV, HTML, YAML, both,
//!     all) plus optional PDFreportpath output.
//!   * Free-space-only mode (filesystem fill, user data untouched).
//!   * Modern profile policy engine (intent-driven WipePlan resolution).
//!   * Firmware erase (ATA Secure Erase, NVMe Sanitize, SCSI Sanitize, TRIM).
//!   * Round count, noblank, IO block size, quiet/anonymize serials.
//!   * Live progress with throughput, ETA, per-pass status.
//!   * Result screen with certificate paths and audit summary.
//!
//! Author: Jeremy Anderson — dcos.net
//!
//! Layout (classic terminal look):
//!
//! ```text
//!  ┌──────────────────────────────────────────────────────────────────────────┐
//!  │                                                                          │
//!  │                      Scuttle  —  Secure Disk Sanitization                  │
//!  │                  (scuttle v1.1.0  •  dcos.net  •  J.Anderson)            │
//!  │                                                                          │
//!  └──────────────────────────────────────────────────────────────────────────┘
//!
//!    Options:   [ ] Power off on completion
//!               [ ] Wipe when idle
//!               [X] Round verification
//!               [X] Final verification
//!               [ ] Beep on completion
//!               [ ] Anonymize serials (--quiet)
//!               [ ] Skip final zero-blank pass (--noblank)
//!               [ ] Free-space-only mode (file fill; user data untouched)
//!               [X] I know this destroys data
//!
//!    Method:    [ DoD 5220.22-M                          ▼ ]
//!    PRNG:      [ ChaCha20 (CSPRNG)                       ▼ ]
//!    Profile:   [ (none — use Method + PRNG directly)    ▼ ]
//!    Verify:    [ Final pass                              ▼ ]
//!    Cert:      [ JSON                                    ▼ ]
//!    Rounds:    [ 1 ]            IO block: [ 4096 KiB ]
//!
//!    Devices:
//!      [X]  /dev/sda   500.00 GiB  SATA    ST3500630AS    _______________________
//!      [ ]  /dev/sdb    32.00 GiB  USB     USB Flash       _______________________
//!      [ ]  /dev/nvme0n1  1.00 TiB  NVMe   Samsung 980 Pro _______________________
//!
//!    Commands:  (space) select   (enter) start   (m) method   (p) prng
//!               (r) profile      (v) verify     (c) cert      (o) options
//!               (s) start        (R) refresh    (?) help      (q) quit
//! ```

use std::io::{self, Stdout, Write};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crossterm::{
    event::{self, Event, KeyCode, KeyEvent, KeyModifiers, MouseEvent, MouseEventKind,
            EnableMouseCapture, DisableMouseCapture},
    execute,
    terminal::{disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen},
};
use ratatui::{
    backend::CrosstermBackend,
    layout::{Alignment, Constraint, Direction, Layout, Rect},
    style::{Color, Modifier, Style},
    text::{Line, Span},
    widgets::{Block, Borders, List, ListItem, ListState, Paragraph, Wrap, Clear},
    Frame, Terminal,
};
use thiserror::Error;

use scuttle_audit::AuditRecord;
use scuttle_devices::{format_size, NwipeDevice};
use scuttle_hash::{Blake2b, Blake3, HashProvider, Sha256, Sha512};
use scuttle_media::classify as classify_media;
use scuttle_methods::{by_name as method_by_name, MethodSpec};
use scuttle_prng::{PrngProvider, PrngRegistry};
use scuttle_profiles::{by_name as profile_by_name, list as list_profiles, ResolvedProfile};
use scuttle_verify::VerifyLevel;

// ---------------------------------------------------------------------------
// Module constants
// ---------------------------------------------------------------------------

/// Author credit shown in the banner.
const AUTHOR: &str = "Jeremy Anderson";

/// Project website shown in the banner.
const WEBSITE: &str = "dcos.net";

/// Application banner title.
const BANNER_TITLE: &str = "Scuttle   —   Secure Disk Sanitization";

/// The 10 legacy wipe methods, presented in their standard order.
const METHODS: &[&str] = &[
    "Fill With Zeros",
    "Fill With Ones",
    "PRNG Stream",
    "DoD 5220.22-M",
    "DoD Short",
    "Gutmann Wipe",
    "RCMP TSSIT OPS-II",
    "HMG IS5 Enhanced",
    "Bruce Schneier 7-Pass",
    "BMB21-2019",
];

/// Map a UI method index (into `METHODS`) to the scuttle method key.
const METHOD_KEYS: &[&str] = &[
    "zero", "one", "random", "dod", "dodshort", "gutmann",
    "ops2", "is5enh", "schneier", "bmb",
];

/// The 12 PRNG providers, presented in registry insertion order.
fn prng_names() -> Vec<&'static str> {
    let r = PrngRegistry::default();
    r.list()
}

/// The 4 hash providers.
const HASHES: &[&str] = &["SHA-256", "SHA-512", "BLAKE2b-512", "BLAKE3-256"];

/// The 3 verification levels.
const VERIFY_LEVELS: &[&str] = &["None", "Final pass", "Every pass"];

/// Map a verify-level UI index into the scuttle string.
const VERIFY_KEYS: &[&str] = &["none", "final", "every"];

/// The 9 certificate format choices.
const CERT_FORMATS: &[&str] = &[
    "None", "JSON", "PDF", "XML", "CSV", "HTML", "YAML", "Both (JSON+PDF)", "All (6 formats)",
];

/// Map a certificate-format UI index into the scuttle string.
const CERT_KEYS: &[&str] = &["none", "json", "pdf", "xml", "csv", "html", "yaml", "both", "all"];

// ---------------------------------------------------------------------------
// Error type
// ---------------------------------------------------------------------------

#[derive(Debug, Error)]
pub enum TuiError {
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
    #[error("terminal error: {0}")]
    Terminal(String),
}

// ---------------------------------------------------------------------------
// Options model — toggleable checkboxes in the Options section
// ---------------------------------------------------------------------------

/// A single toggleable option shown as `[ ]` / `[X]` in the Options section.
#[derive(Clone, Debug)]
struct OptionToggle {
    key: &'static str,
    label: &'static str,
    on: bool,
    /// A short help line shown in the status bar when this row is highlighted.
    help: &'static str,
}

impl OptionToggle {
    fn new(key: &'static str, label: &'static str, help: &'static str, on: bool) -> Self {
        Self { key, label, help, on }
    }
    fn toggle(&mut self) { self.on = !self.on; }
}

// ---------------------------------------------------------------------------
// Focus / screen state machine
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Focus {
    Options,
    Method,
    Prng,
    Hash,
    Profile,
    Verify,
    Cert,
    Rounds,
    IoBlock,
    Devices,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Screen {
    Main,
    Help,
    Confirm,
    Wiping,
    Result,
}

// ---------------------------------------------------------------------------
// Live job-progress state — shared between the worker thread and the UI thread
// ---------------------------------------------------------------------------

#[derive(Clone, Default, Debug)]
struct JobProgress {
    /// Human-readable label for the current pass (e.g. "pass 3/7 — DoD 5220.22-M").
    pass_label: String,
    pass_index: usize,
    pass_total: usize,
    bytes_done: u64,
    bytes_total: u64,
    started_at: Option<Instant>,
    /// Most-recently observed throughput in MiB/s.
    throughput_mbps: f64,
    finished: bool,
    success: bool,
    error: Option<String>,
    /// Paths of certificates written to disk (for the Result screen).
    cert_paths: Vec<String>,
    /// A short human-readable summary line ("success — 142.3 MiB/s, 12.4s").
    summary: String,
    /// Final audit result string ("success" / "failure").
    result: String,
    /// Final bytes written.
    bytes_written: u64,
    /// Final duration in seconds.
    duration_sec: f64,
    /// Final average bandwidth in MiB/s.
    avg_bandwidth_mbps: f64,
    /// "write" or "verify" while a block wipe runs; "fill"/"verify" for free space.
    phase: &'static str,
    /// When the current pass/phase began (for the throughput figure).
    phase_started: Option<Instant>,
    /// The job stopped on Ctrl-C or a signal.
    aborted: bool,
}

// ---------------------------------------------------------------------------
// TUI struct
// ---------------------------------------------------------------------------

pub struct Tui {
    devices: Vec<NwipeDevice>,
    selected: Vec<bool>,
    options: Vec<OptionToggle>,
    method_idx: usize,
    prng_idx: usize,
    hash_idx: usize,
    profile_idx: usize,        // 0 = "(none)"
    verify_idx: usize,
    cert_idx: usize,
    rounds: u32,
    io_block_kib: u32,
    focus: Focus,
    /// Cursor row inside the currently focused section (Options, Devices, dropdowns).
    cursor: usize,
    screen: Screen,
    status_msg: String,
    should_quit: bool,
    /// Raised by Ctrl-C (or SIGINT/SIGTERM/SIGHUP) to stop the running wipe.
    cancel: Arc<AtomicBool>,
    /// Power off after leaving the TUI (the "poweroff" option, after a
    /// completed wipe).
    poweroff_on_exit: bool,
    /// Set when the operator has acknowledged the data-destroy confirmation modal.
    confirmed: bool,
    /// Shared progress handle — read by the UI thread, written by the worker.
    progress: Arc<Mutex<JobProgress>>,
    /// Cached PRNG names (so we don't rebuild the registry every redraw).
    prng_list: Vec<&'static str>,
    /// Cached profile names (with a leading "(none)" sentinel).
    profile_list: Vec<String>,
}

impl Tui {
    pub fn new() -> Result<Self, TuiError> {
        enable_raw_mode()?;
        let mut stdout = io::stdout();
        execute!(stdout, EnterAlternateScreen, EnableMouseCapture)?;

        let devices = scuttle_devices::enumerate().unwrap_or_default();
        let selected = vec![false; devices.len()];

        // Options — sensible defaults:
        //   round verification ON, final verification ON, beep OFF, etc.
        // The "i_know_this_destroys_data" flag defaults OFF — the operator
        // must explicitly opt in before a wipe will start (same gate as the CLI).
        let options = vec![
            OptionToggle::new("poweroff",   "Power off on completion",
                "Power off the system after a completed wipe, once the TUI exits (legacy --autopoweroff)", false),
            OptionToggle::new("round",      "Round verification",
                "Verify every pass (equivalent to --verify every)", true),
            OptionToggle::new("final",      "Final verification",
                "Verify the final pass (equivalent to --verify final; auto-disabled if Round is on)",
                true),
            OptionToggle::new("beep",       "Beep on completion",
                "Emit a terminal bell when the wipe finishes", false),
            OptionToggle::new("quiet",      "Anonymize serials (--quiet)",
                "Replace serial numbers with XXXXXX in the audit certificate", false),
            OptionToggle::new("noblank",    "Skip final zero-blank pass (--noblank)",
                "Do NOT blank the device with zeros after the wipe passes", false),
            OptionToggle::new("freespace",  "Free-space-only mode (--freespace-only)",
                "File-fill mode: overwrite filesystem free space, never touch the block device",
                false),
            OptionToggle::new("i_know",     "I know this destroys data (--i-know-this-destroys-data)",
                "REQUIRED to wipe a real block device. Without this, scuttle refuses to start.",
                false),
        ];

        let prng_list = prng_names();
        let mut profile_list: Vec<String> = Vec::with_capacity(21);
        profile_list.push("(none — use Method + PRNG directly)".into());
        for n in list_profiles() { profile_list.push(n.into()); }

        Ok(Self {
            devices,
            selected,
            options,
            method_idx: 3,           // DoD 5220.22-M (upstream default)
            prng_idx: 0,             // ChaCha20 (CSPRNG)
            hash_idx: 0,             // SHA-256
            profile_idx: 0,          // (none)
            verify_idx: 1,           // Final pass
            cert_idx: 1,             // JSON
            rounds: 1,
            io_block_kib: 4096,      // 4 MiB
            focus: Focus::Devices,
            cursor: 0,
            screen: Screen::Main,
            status_msg: format!("scuttle v{} — author: {} — {}",
                env!("CARGO_PKG_VERSION"), AUTHOR, WEBSITE),
            should_quit: false,
            cancel: scuttle_core::signals::install()
                .unwrap_or_else(|_| Arc::new(AtomicBool::new(false))),
            poweroff_on_exit: false,
            confirmed: false,
            progress: Arc::new(Mutex::new(JobProgress::default())),
            prng_list,
            profile_list,
        })
    }

    /// Drive the event loop using an externally-owned terminal. The terminal
    /// is owned by `run_tui()` (not by `Tui`) so that the draw closure can
    /// borrow `&Tui` without conflicting with `&mut terminal`.
    pub fn run(&mut self, terminal: &mut Terminal<CrosstermBackend<Stdout>>) -> Result<(), TuiError> {
        while !self.should_quit {
            let progress = self.progress.clone();
            terminal.draw(|f| {
                draw(f, self, &progress);
            })?;

            // Poll for input. On the Wiping screen we poll more frequently so
            // the progress bar updates feel responsive.
            let poll_ms = if self.screen == Screen::Wiping { 50 } else { 100 };
            if event::poll(Duration::from_millis(poll_ms))? {
                match event::read()? {
                    Event::Key(k) => self.handle_key(k),
                    Event::Mouse(m) => self.handle_mouse(m),
                    Event::Resize(_, _) => { /* ratatui will redraw on next loop */ }
                    _ => {}
                }
            }

            // A signal that arrives while no wipe runs ends the TUI.
            if self.screen != Screen::Wiping && self.cancel.load(Ordering::Relaxed) {
                self.should_quit = true;
            }

            // If we're on the Wiping screen, check whether the worker has finished.
            if self.screen == Screen::Wiping {
                let (done, success, aborted) = {
                    let p = self.progress.lock().unwrap();
                    (p.finished, p.success, p.aborted)
                };
                if done {
                    self.screen = Screen::Result;
                    self.cancel.store(false, Ordering::Relaxed);
                    if success && self.option_on("beep") {
                        print!("\x07");
                        let _ = io::stdout().flush();
                    }
                    if success && !aborted && self.option_on("poweroff") {
                        self.poweroff_on_exit = true;
                        self.should_quit = true;
                    }
                }
            }
        }
        Ok(())
    }

    // -----------------------------------------------------------------------
    // Key handling
    // -----------------------------------------------------------------------

    fn handle_key(&mut self, key: KeyEvent) {
        let ctrl_c = key.code == KeyCode::Char('c') && key.modifiers.contains(KeyModifiers::CONTROL);
        if self.screen == Screen::Wiping {
            // Ctrl-C stops the wipe at the next block; the worker then writes
            // an "aborted" certificate. Other keys are ignored mid-wipe.
            if ctrl_c {
                self.cancel.store(true, Ordering::Relaxed);
                self.status_msg = "Interrupt requested: stopping after the current block...".into();
            }
            return;
        }
        if ctrl_c {
            self.should_quit = true;
            return;
        }

        if self.screen == Screen::Help {
            match key.code {
                KeyCode::Esc | KeyCode::Char('?') | KeyCode::Char('q') | KeyCode::Enter => {
                    self.screen = Screen::Main;
                }
                _ => {}
            }
            return;
        }

        if self.screen == Screen::Confirm {
            match key.code {
                KeyCode::Char('y') | KeyCode::Char('Y') | KeyCode::Enter => {
                    self.confirmed = true;
                    self.start_wipe();
                }
                KeyCode::Char('n') | KeyCode::Char('N') | KeyCode::Esc => {
                    self.screen = Screen::Main;
                    self.status_msg = "Wipe cancelled.".into();
                }
                _ => {}
            }
            return;
        }

        if self.screen == Screen::Result {
            match key.code {
                KeyCode::Enter | KeyCode::Char('q') | KeyCode::Char(' ') | KeyCode::Esc => {
                    self.screen = Screen::Main;
                    self.status_msg = "Returned to main screen.".into();
                }
                _ => {}
            }
            return;
        }

        // Main screen
        debug_assert_eq!(self.screen, Screen::Main);
        match key.code {
            KeyCode::Char('q') => self.should_quit = true,
            KeyCode::Char('?') => self.screen = Screen::Help,
            KeyCode::Char('R') => self.refresh_devices(),

            // Jump-to-section shortcuts
            KeyCode::Char('m') => { self.focus = Focus::Method; self.cursor = self.method_idx; }
            KeyCode::Char('p') => { self.focus = Focus::Prng; self.cursor = self.prng_idx; }
            KeyCode::Char('h') => { self.focus = Focus::Hash; self.cursor = self.hash_idx; }
            KeyCode::Char('r') => { self.focus = Focus::Profile; self.cursor = self.profile_idx; }
            KeyCode::Char('v') => { self.focus = Focus::Verify; self.cursor = self.verify_idx; }
            KeyCode::Char('c') => { self.focus = Focus::Cert; self.cursor = self.cert_idx; }
            KeyCode::Char('o') => { self.focus = Focus::Options; self.cursor = 0; }
            KeyCode::Char('d') => { self.focus = Focus::Devices; self.cursor = 0; }

            // Tab / Shift-Tab cycles through sections
            KeyCode::Tab => self.focus_next(),
            KeyCode::BackTab => self.focus_prev(),

            // Start wipe
            KeyCode::Char('s') | KeyCode::Char('S') => self.request_start(),
            KeyCode::Enter => {
                if self.focus == Focus::Devices {
                    self.request_start();
                } else {
                    // Enter on a dropdown-like focus opens inline selection (cycle)
                    self.cycle_current(1);
                }
            }

            // Arrow navigation
            KeyCode::Up | KeyCode::Char('k')    => self.move_cursor(-1),
            KeyCode::Down | KeyCode::Char('j')  => self.move_cursor(1),
            KeyCode::Left if matches!(self.focus,
                Focus::Method | Focus::Prng | Focus::Hash | Focus::Profile |
                Focus::Verify | Focus::Cert) => self.cycle_current(-1),
            KeyCode::Right | KeyCode::Char('l') if matches!(self.focus,
                Focus::Method | Focus::Prng | Focus::Hash | Focus::Profile |
                Focus::Verify | Focus::Cert) => self.cycle_current(1),

            // Space toggles
            KeyCode::Char(' ') => self.handle_space(),

            // Number keys: when focused on Rounds / IO block, accept digit input
            KeyCode::Char(c @ '0'..='9') if self.focus == Focus::Rounds => {
                self.rounds = self.rounds.saturating_mul(10).saturating_add(c as u32 - '0' as u32);
                if self.rounds > 999 { self.rounds = 999; }
            }
            KeyCode::Char(c @ '0'..='9') if self.focus == Focus::IoBlock => {
                self.io_block_kib = self.io_block_kib.saturating_mul(10)
                    .saturating_add(c as u32 - '0' as u32);
                if self.io_block_kib > 1_048_576 { self.io_block_kib = 1_048_576; }
            }
            KeyCode::Backspace if self.focus == Focus::Rounds => { self.rounds /= 10; }
            KeyCode::Backspace if self.focus == Focus::IoBlock => { self.io_block_kib /= 10; }

            _ => {}
        }
    }

    fn handle_mouse(&mut self, m: MouseEvent) {
        // Click-to-select for the device list. We approximate by row; the
        // layout helper computes the device-list rect on every redraw.
        if matches!(m.kind, MouseEventKind::Down(_)) {
            // Toggle a device if the click landed in the device list area.
            if let Some(idx) = self.device_index_at(m.row, m.column) {
                self.focus = Focus::Devices;
                self.cursor = idx;
                self.selected[idx] = !self.selected[idx];
            }
        }
    }

    /// Mouse hit-test: returns the index of the device whose row contains (row, col).
    /// Conservative: returns None if the click is outside the device list.
    fn device_index_at(&self, _row: u16, _col: u16) -> Option<usize> {
        // Without per-frame rect tracking we can't reliably hit-test.
        // Mouse support is best-effort: clicks anywhere toggle the focused device.
        if self.focus == Focus::Devices && !self.devices.is_empty() {
            Some(self.cursor.min(self.devices.len() - 1))
        } else {
            None
        }
    }

    fn focus_next(&mut self) {
        self.focus = match self.focus {
            Focus::Options  => Focus::Method,
            Focus::Method   => Focus::Prng,
            Focus::Prng     => Focus::Hash,
            Focus::Hash     => Focus::Profile,
            Focus::Profile  => Focus::Verify,
            Focus::Verify   => Focus::Cert,
            Focus::Cert     => Focus::Rounds,
            Focus::Rounds   => Focus::IoBlock,
            Focus::IoBlock  => Focus::Devices,
            Focus::Devices  => Focus::Options,
        };
        self.sync_cursor();
    }

    fn focus_prev(&mut self) {
        self.focus = match self.focus {
            Focus::Options  => Focus::Devices,
            Focus::Method   => Focus::Options,
            Focus::Prng     => Focus::Method,
            Focus::Hash     => Focus::Prng,
            Focus::Profile  => Focus::Hash,
            Focus::Verify   => Focus::Profile,
            Focus::Cert     => Focus::Verify,
            Focus::Rounds   => Focus::Cert,
            Focus::IoBlock  => Focus::Rounds,
            Focus::Devices  => Focus::IoBlock,
        };
        self.sync_cursor();
    }

    fn sync_cursor(&mut self) {
        self.cursor = match self.focus {
            Focus::Options  => 0,
            Focus::Method   => self.method_idx,
            Focus::Prng     => self.prng_idx,
            Focus::Hash     => self.hash_idx,
            Focus::Profile  => self.profile_idx,
            Focus::Verify   => self.verify_idx,
            Focus::Cert     => self.cert_idx,
            Focus::Rounds   => 0,
            Focus::IoBlock  => 0,
            Focus::Devices  => self.cursor.min(self.devices.len().saturating_sub(1)),
        };
    }

    fn move_cursor(&mut self, delta: i32) {
        match self.focus {
            Focus::Options => {
                let n = self.options.len() as i32;
                if n > 0 {
                    let mut c = self.cursor as i32 + delta;
                    if c < 0 { c = n - 1; }
                    if c >= n { c = 0; }
                    self.cursor = c as usize;
                }
            }
            Focus::Devices => {
                let n = self.devices.len() as i32;
                if n > 0 {
                    let mut c = self.cursor as i32 + delta;
                    if c < 0 { c = n - 1; }
                    if c >= n { c = 0; }
                    self.cursor = c as usize;
                }
            }
            Focus::Method  => { self.cycle_method(delta); }
            Focus::Prng    => { self.cycle_prng(delta); }
            Focus::Hash    => { self.cycle_hash(delta); }
            Focus::Profile => { self.cycle_profile(delta); }
            Focus::Verify  => { self.cycle_verify(delta); }
            Focus::Cert    => { self.cycle_cert(delta); }
            Focus::Rounds => {
                let n = self.rounds as i32 + delta;
                self.rounds = (n.max(1) as u32).min(999);
            }
            Focus::IoBlock => {
                // Step in powers-of-two so a single arrow press is meaningful.
                let v = if delta > 0 {
                    self.io_block_kib.saturating_mul(2)
                } else {
                    self.io_block_kib / 2
                };
                self.io_block_kib = v.max(1).min(1_048_576);
            }
        }
    }

    fn cycle_current(&mut self, delta: i32) {
        match self.focus {
            Focus::Method  => self.cycle_method(delta),
            Focus::Prng    => self.cycle_prng(delta),
            Focus::Hash    => self.cycle_hash(delta),
            Focus::Profile => self.cycle_profile(delta),
            Focus::Verify  => self.cycle_verify(delta),
            Focus::Cert    => self.cycle_cert(delta),
            Focus::Options => self.handle_space(),
            Focus::Devices => self.handle_space(),
            _ => {}
        }
    }

    fn cycle_method(&mut self, d: i32) {
        let n = METHODS.len() as i32;
        let mut i = self.method_idx as i32 + d;
        if i < 0 { i = n - 1; }
        if i >= n { i = 0; }
        self.method_idx = i as usize;
        self.cursor = self.method_idx;
        // Switching to a non-(none) method does NOT clear the profile; the
        // operator may have selected a profile for context. The wipe logic
        // resolves priority (profile wins if set, else method).
    }
    fn cycle_prng(&mut self, d: i32) {
        let n = self.prng_list.len() as i32;
        if n == 0 { return; }
        let mut i = self.prng_idx as i32 + d;
        if i < 0 { i = n - 1; }
        if i >= n { i = 0; }
        self.prng_idx = i as usize;
        self.cursor = self.prng_idx;
    }
    fn cycle_hash(&mut self, d: i32) {
        let n = HASHES.len() as i32;
        let mut i = self.hash_idx as i32 + d;
        if i < 0 { i = n - 1; }
        if i >= n { i = 0; }
        self.hash_idx = i as usize;
        self.cursor = self.hash_idx;
    }
    fn cycle_profile(&mut self, d: i32) {
        let n = self.profile_list.len() as i32;
        let mut i = self.profile_idx as i32 + d;
        if i < 0 { i = n - 1; }
        if i >= n { i = 0; }
        self.profile_idx = i as usize;
        self.cursor = self.profile_idx;
        // Auto-sync: when a profile is selected, pull its rounds / verify /
        // certificate / noblank defaults into the TUI's own selectors so the
        // operator sees exactly what will run. When the profile is set back
        // to "(none)", we leave the current values in place (the operator
        // may have tuned them manually).
        self.sync_from_profile();
    }

    /// Pull rounds / verify / cert / noblank from the selected profile into
    /// the TUI's own selector state. Called automatically by `cycle_profile`
    /// whenever the profile changes. Also keeps the Options checkboxes
    /// (Round / Final verification) consistent with the resolved verify level.
    fn sync_from_profile(&mut self) {
        if self.profile_idx == 0 {
            // "(none)" — nothing to sync.
            return;
        }
        let prof_name = &self.profile_list[self.profile_idx];
        match profile_by_name(prof_name) {
            Ok(p) => {
                // Rounds.
                self.rounds = p.rounds.max(1);

                // Verify level.
                self.verify_idx = match p.verify.as_str() {
                    "none" => 0,
                    "every" => 2,
                    _ => 1, // "final" is the default
                };
                // Keep Options checkboxes in sync.
                match self.verify_idx {
                    0 => { self.set_option("round", false); self.set_option("final", false); }
                    1 => { self.set_option("round", false); self.set_option("final", true); }
                    _ => { self.set_option("round", true);  self.set_option("final", true); }
                }

                // Certificate format. Profiles use the subset
                // none|json|pdf|both; map to our wider 9-entry list.
                self.cert_idx = match p.certificate.as_str() {
                    "none" => 0,
                    "json" => 1,
                    "pdf"  => 2,
                    "both" => 7,
                    _ => 1, // default JSON
                };

                // Noblank.
                self.set_option("noblank", p.noblank);

                self.status_msg = format!(
                    "Synced to profile '{}': rounds={}, verify={}, cert={}, noblank={}",
                    p.name, self.rounds,
                    VERIFY_LEVELS[self.verify_idx],
                    CERT_FORMATS[self.cert_idx],
                    p.noblank,
                );
            }
            Err(e) => {
                self.status_msg = format!("Profile sync failed: {e}");
            }
        }
    }
    fn cycle_verify(&mut self, d: i32) {
        let n = VERIFY_LEVELS.len() as i32;
        let mut i = self.verify_idx as i32 + d;
        if i < 0 { i = n - 1; }
        if i >= n { i = 0; }
        self.verify_idx = i as usize;
        self.cursor = self.verify_idx;
        // Reflect verify choice in the Options checkboxes for visual consistency.
        if self.verify_idx == 2 { // every
            self.set_option("round", true);
            self.set_option("final", true);
        } else if self.verify_idx == 1 { // final
            self.set_option("round", false);
            self.set_option("final", true);
        } else { // none
            self.set_option("round", false);
            self.set_option("final", false);
        }
    }
    fn cycle_cert(&mut self, d: i32) {
        let n = CERT_FORMATS.len() as i32;
        let mut i = self.cert_idx as i32 + d;
        if i < 0 { i = n - 1; }
        if i >= n { i = 0; }
        self.cert_idx = i as usize;
        self.cursor = self.cert_idx;
    }

    fn set_option(&mut self, key: &str, on: bool) {
        for o in &mut self.options {
            if o.key == key { o.on = on; }
        }
    }
    fn option_on(&self, key: &str) -> bool {
        self.options.iter().find(|o| o.key == key).map(|o| o.on).unwrap_or(false)
    }

    fn handle_space(&mut self) {
        match self.focus {
            Focus::Options => {
                if self.cursor < self.options.len() {
                    self.options[self.cursor].toggle();
                    // Keep verify checkboxes consistent with the verify dropdown
                    // (Round checkbox ON means verify=every).
                    let round_on = self.option_on("round");
                    let final_on = self.option_on("final");
                    if round_on { self.verify_idx = 2; }
                    else if final_on { self.verify_idx = 1; }
                    else { self.verify_idx = 0; }
                }
            }
            Focus::Devices => {
                if self.cursor < self.devices.len() {
                    self.selected[self.cursor] = !self.selected[self.cursor];
                }
            }
            Focus::Method  => self.cycle_method(1),
            Focus::Prng    => self.cycle_prng(1),
            Focus::Hash    => self.cycle_hash(1),
            Focus::Profile => self.cycle_profile(1),
            Focus::Verify  => self.cycle_verify(1),
            Focus::Cert    => self.cycle_cert(1),
            _ => {}
        }
    }

    fn refresh_devices(&mut self) {
        match scuttle_devices::enumerate() {
            Ok(devs) => {
                let n = devs.len();
                // Preserve selections where paths match.
                let mut new_sel = vec![false; n];
                for (i, d) in devs.iter().enumerate() {
                    if let Some(j) = self.devices.iter().position(|x| x.path == d.path) {
                        new_sel[i] = self.selected[j];
                    }
                }
                self.devices = devs;
                self.selected = new_sel;
                if self.cursor >= self.devices.len() && !self.devices.is_empty() {
                    self.cursor = self.devices.len() - 1;
                }
                self.status_msg = format!("Refreshed: {} device(s).", self.devices.len());
            }
            Err(e) => {
                self.status_msg = format!("Refresh failed: {e}");
            }
        }
    }

    // -----------------------------------------------------------------------
    // Wipe execution
    // -----------------------------------------------------------------------

    fn request_start(&mut self) {
        let selected_paths: Vec<&NwipeDevice> = self.devices.iter()
            .zip(self.selected.iter())
            .filter_map(|(d, s)| if *s { Some(d) } else { None })
            .collect();
        if selected_paths.is_empty() {
            self.status_msg = "No devices selected — press Space on a device row first.".into();
            return;
        }
        if !self.option_on("i_know") {
            self.status_msg = "Refusing: --i-know-this-destroys-data is required. Toggle it in Options.".into();
            return;
        }
        // For real block devices (not loop files), require the safety flag.
        // The flag IS that toggle, so the check above is sufficient.
        self.screen = Screen::Confirm;
        self.status_msg = "Confirm: this will destroy data on the selected device(s).".into();
    }

    fn start_wipe(&mut self) {
        // Collect the targets (cloned so we own them on the worker thread).
        let targets: Vec<NwipeDevice> = self.devices.iter()
            .zip(self.selected.iter())
            .filter_map(|(d, s)| if *s { Some(d.clone()) } else { None })
            .collect();
        if targets.is_empty() {
            self.screen = Screen::Main;
            return;
        }

        // Resolve the configuration the worker needs.
        let method_key = METHOD_KEYS[self.method_idx];
        let prng_name = self.prng_list.get(self.prng_idx).cloned().unwrap_or("ChaCha20 (CSPRNG)");
        let profile_name = if self.profile_idx == 0 {
            None
        } else {
            Some(self.profile_list[self.profile_idx].clone())
        };
        let verify_str = VERIFY_KEYS[self.verify_idx].to_string();
        let cert_str = CERT_KEYS[self.cert_idx].to_string();
        let noblank = self.option_on("noblank");
        let quiet = self.option_on("quiet");
        let freespace_only = self.option_on("freespace");
        let rounds = self.rounds.max(1);
        let io_block = (self.io_block_kib as usize) * 1024;
        let hash_idx = self.hash_idx;

        // Reset the shared progress handle.
        {
            let mut p = self.progress.lock().unwrap();
            *p = JobProgress::default();
            p.started_at = Some(Instant::now());
            p.pass_total = estimate_pass_total(method_key, profile_name.as_deref(), rounds);
            p.pass_index = 0;
            p.bytes_total = targets.iter().map(|d| d.size_bytes).sum();
            p.pass_label = format!("starting — {} target(s), {} total bytes",
                targets.len(), format_size(p.bytes_total));
        }

        self.screen = Screen::Wiping;
        self.status_msg = "Wiping... press Ctrl-C to stop after the current block.".into();
        self.cancel.store(false, Ordering::Relaxed);

        let progress = self.progress.clone();
        let cancel = self.cancel.clone();
        std::thread::spawn(move || {
            run_wipe_job_on_thread(
                targets, method_key, prng_name, profile_name,
                verify_str, cert_str, noblank, quiet, freespace_only,
                rounds, io_block, hash_idx, progress, cancel,
            );
        });
    }
}

impl Drop for Tui {
    fn drop(&mut self) {
        // The terminal is owned by `run_tui()`, not by `Tui`. We only need
        // to restore the terminal modes here.
        let _ = disable_raw_mode();
        let mut stdout = io::stdout();
        let _ = execute!(stdout, LeaveAlternateScreen, DisableMouseCapture);
        let _ = execute!(stdout, crossterm::cursor::Show);
    }
}

/// Public entry point — invoked by `scuttle tui`.
pub fn run_tui() -> Result<(), TuiError> {
    let mut tui = Tui::new()?;
    let backend = CrosstermBackend::new(io::stdout());
    let mut terminal = Terminal::new(backend).map_err(|e| TuiError::Terminal(e.to_string()))?;
    tui.run(&mut terminal)?;
    let poweroff = tui.poweroff_on_exit;
    // Dropping the Tui restores the terminal before anything else prints.
    drop(tui);
    if poweroff {
        eprintln!("scuttle: wipe complete; powering off");
        let status = std::process::Command::new("poweroff").status()
            .or_else(|_| std::process::Command::new("shutdown").args(["-P", "now"]).status());
        match status {
            Ok(s) if s.success() => {}
            Ok(s) => eprintln!("scuttle: poweroff exited with {s}"),
            Err(e) => eprintln!("scuttle: could not run poweroff: {e}"),
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Drawing — top-level dispatch
// ---------------------------------------------------------------------------

fn draw(f: &mut Frame, tui: &Tui, progress: &Arc<Mutex<JobProgress>>) {
    match tui.screen {
        Screen::Main    => draw_main(f, tui),
        Screen::Help    => draw_help(f, tui),
        Screen::Confirm => { draw_main(f, tui); draw_confirm(f, tui); }
        Screen::Wiping  => { draw_main(f, tui); draw_wiping(f, progress); }
        Screen::Result  => { draw_main(f, tui); draw_result(f, progress, tui); }
    }
}

// ---------------------------------------------------------------------------
// Main screen layout
// ---------------------------------------------------------------------------

fn draw_main(f: &mut Frame, tui: &Tui) {
    let area = f.area();

    // Compute a vertical layout:
    //   banner (5) | spacing (1) | options (7) | spacing (1) |
    //   selectors (9) | spacing (1) | devices (min 5) | spacing (1) |
    //   commands (3) | status (1)
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(5),   // banner
            Constraint::Length(1),   // gap
            Constraint::Length(7),   // options block (2 cols × 5 rows + border)
            Constraint::Length(1),   // gap
            Constraint::Length(9),   // selectors (7 rows + border)
            Constraint::Length(1),   // gap
            Constraint::Min(5),      // devices
            Constraint::Length(1),   // gap
            Constraint::Length(3),   // commands
            Constraint::Length(1),   // status
        ])
        .split(area);

    draw_banner(f, chunks[0]);
    draw_options(f, chunks[2], tui);
    draw_selectors(f, chunks[4], tui);
    draw_devices(f, chunks[6], tui);
    draw_commands(f, chunks[8], tui);
    draw_status(f, chunks[9], tui);
}

fn draw_banner(f: &mut Frame, area: Rect) {
    // The classic double-bordered banner with centered title.
    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(Style::default().fg(Color::Cyan))
        .title_alignment(Alignment::Center);
    let inner = block.inner(area);
    f.render_widget(block, area);

    // Build the banner content. Three lines: title, subtitle, author/site.
    let v = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(1),
            Constraint::Length(1),
            Constraint::Length(1),
        ])
        .split(inner);

    let title = Span::styled(
        BANNER_TITLE,
        Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD),
    );
    let subtitle = Span::styled(
        format!("scuttle v{} — next-generation data sanitization framework",
            env!("CARGO_PKG_VERSION")),
        Style::default().fg(Color::White),
    );
    let author = Span::styled(
        format!("author: {}    •    {}", AUTHOR, WEBSITE),
        Style::default().fg(Color::DarkGray),
    );
    f.render_widget(Paragraph::new(Line::from(title)).alignment(Alignment::Center), v[0]);
    f.render_widget(Paragraph::new(Line::from(subtitle)).alignment(Alignment::Center), v[1]);
    f.render_widget(Paragraph::new(Line::from(author)).alignment(Alignment::Center), v[2]);
}

fn draw_options(f: &mut Frame, area: Rect, tui: &Tui) {
    let title = "  Options  ";
    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(Style::default().fg(if tui.focus == Focus::Options {
            Color::Yellow
        } else { Color::DarkGray }))
        .title(Span::styled(title, Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD)));

    let inner = block.inner(area);
    f.render_widget(block, area);

    // Two columns of options for compactness on narrow terminals.
    let half = options_count_halves(tui.options.len());
    let col_chunks = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(50), Constraint::Percentage(50)])
        .split(inner);

    let render_col = |f: &mut Frame, area: Rect, opts: &[OptionToggle], offset: usize, focus: Focus, cursor: usize| {
        let lines: Vec<Line> = opts.iter().enumerate().map(|(i, o)| {
            let abs = offset + i;
            let is_cursor = focus == Focus::Options && abs == cursor;
            let check = if o.on { "[X]" } else { "[ ]" };
            let check_style = if o.on {
                Style::default().fg(Color::Green).add_modifier(Modifier::BOLD)
            } else {
                Style::default().fg(Color::DarkGray)
            };
            let label_style = if is_cursor {
                Style::default().fg(Color::Black).bg(Color::Yellow).add_modifier(Modifier::BOLD)
            } else {
                Style::default().fg(Color::White)
            };
            Line::from(vec![
                Span::raw("  "),
                Span::styled(format!("{} ", check), check_style),
                Span::styled(o.label.to_string(), label_style),
            ])
        }).collect();
        let p = Paragraph::new(lines).wrap(Wrap { trim: true });
        f.render_widget(p, area);
    };

    let (l, r) = tui.options.split_at(half);
    render_col(f, col_chunks[0], l, 0, tui.focus, tui.cursor);
    render_col(f, col_chunks[1], r, half, tui.focus, tui.cursor);
}

fn options_count_halves(n: usize) -> usize {
    // Ceiling division so the left column gets the extra row when n is odd.
    (n + 1) / 2
}

fn draw_selectors(f: &mut Frame, area: Rect, tui: &Tui) {
    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(Style::default().fg(Color::DarkGray))
        .title(Span::styled("  Method / PRNG / Profile / Verify / Cert  ",
            Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD)));
    let inner = block.inner(area);
    f.render_widget(block, area);

    // 7 rows: Method, PRNG, Hash, Profile, Verify, Cert, Rounds+IOBlock.
    let rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(1),
            Constraint::Length(1),
            Constraint::Length(1),
            Constraint::Length(1),
            Constraint::Length(1),
            Constraint::Length(1),
            Constraint::Length(1),
        ])
        .split(inner);

    draw_selector_row(f, rows[0], "Method", METHODS[tui.method_idx], tui.focus == Focus::Method, tui.cursor == tui.method_idx);
    draw_selector_row(f, rows[1], "PRNG",   tui.prng_list.get(tui.prng_idx).copied().unwrap_or("?"),
        tui.focus == Focus::Prng, tui.cursor == tui.prng_idx);
    draw_selector_row(f, rows[2], "Hash",   HASHES[tui.hash_idx],
        tui.focus == Focus::Hash, tui.cursor == tui.hash_idx);
    draw_selector_row(f, rows[3], "Profile", tui.profile_list.get(tui.profile_idx).map(|s| s.as_str()).unwrap_or("?"),
        tui.focus == Focus::Profile, tui.cursor == tui.profile_idx);
    draw_selector_row(f, rows[4], "Verify", VERIFY_LEVELS[tui.verify_idx],
        tui.focus == Focus::Verify, tui.cursor == tui.verify_idx);
    draw_selector_row(f, rows[5], "Cert",   CERT_FORMATS[tui.cert_idx],
        tui.focus == Focus::Cert, tui.cursor == tui.cert_idx);

    // Combined Rounds + IO block row.
    let h = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(50), Constraint::Percentage(50)])
        .split(rows[6]);
    draw_value_row(f, h[0], "Rounds", &tui.rounds.to_string(),
        tui.focus == Focus::Rounds, tui.cursor == 0);
    draw_value_row(f, h[1], "IO block", &format!("{} KiB", tui.io_block_kib),
        tui.focus == Focus::IoBlock, tui.cursor == 0);
}

fn draw_selector_row(f: &mut Frame, area: Rect, label: &str, value: &str, focused: bool, _cursor: bool) {
    let bracket_open  = "  [ ";
    let bracket_close = " ]  ◄ ►";
    let label_span = Span::styled(format!("  {:<10}", label),
        Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD));
    let val_style = if focused {
        Style::default().fg(Color::Black).bg(Color::Yellow).add_modifier(Modifier::BOLD)
    } else {
        Style::default().fg(Color::White)
    };
    let val_span = Span::styled(value.to_string(), val_style);
    let hint_span = Span::styled(
        if focused { bracket_close.to_string() } else { String::new() },
        Style::default().fg(Color::DarkGray),
    );
    let open_span = Span::raw(bracket_open);
    let line = Line::from(vec![label_span, open_span, val_span, Span::raw(" "), hint_span]);
    f.render_widget(Paragraph::new(line), area);
}

fn draw_value_row(f: &mut Frame, area: Rect, label: &str, value: &str, focused: bool, _cursor: bool) {
    let label_span = Span::styled(format!("  {:<10}", label),
        Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD));
    let val_style = if focused {
        Style::default().fg(Color::Black).bg(Color::Yellow).add_modifier(Modifier::BOLD)
    } else {
        Style::default().fg(Color::White)
    };
    let val_span = Span::styled(format!("[ {} ]", value), val_style);
    let line = Line::from(vec![label_span, val_span]);
    f.render_widget(Paragraph::new(line), area);
}

fn draw_devices(f: &mut Frame, area: Rect, tui: &Tui) {
    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(Style::default().fg(if tui.focus == Focus::Devices {
            Color::Yellow
        } else { Color::DarkGray }))
        .title(Span::styled(format!("  Devices ({} shown, {} selected)  ",
            tui.devices.len(),
            tui.selected.iter().filter(|s| **s).count()),
            Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD)));
    let inner = block.inner(area);
    f.render_widget(block, area);

    if tui.devices.is_empty() {
        let msg = "No block devices found. Press 'R' to refresh.";
        f.render_widget(
            Paragraph::new(msg)
                .style(Style::default().fg(Color::Red).add_modifier(Modifier::BOLD))
                .alignment(Alignment::Center),
            inner,
        );
        return;
    }

    // Build list items with the classic terminal layout:
    //   [X]  /dev/sda   500.00 GiB  SATA    ST3500630AS    SERIAL
    let items: Vec<ListItem> = tui.devices.iter().enumerate().map(|(i, d)| {
        let check = if tui.selected[i] { "[X]" } else { "[ ]" };
        let check_style = if tui.selected[i] {
            Style::default().fg(Color::Green).add_modifier(Modifier::BOLD)
        } else { Style::default().fg(Color::DarkGray) };
        let model = if d.model.is_empty() { "(unknown model)" } else { d.model.as_str() };
        let serial = if d.serial.is_empty() { "(no serial)" } else { d.serial.as_str() };
        let line = Line::from(vec![
            Span::raw(" "),
            Span::styled(format!("{} ", check), check_style),
            Span::styled(format!("{:<14}", d.path), Style::default().fg(Color::White)),
            Span::styled(format!("{:>10}  ", format_size(d.size_bytes)),
                Style::default().fg(Color::Yellow)),
            Span::styled(format!("{:<8}  ", d.bus.as_str()),
                Style::default().fg(Color::Cyan)),
            Span::styled(format!("{:<24}", truncate(model, 24)),
                Style::default().fg(Color::White)),
            Span::styled(truncate(serial, 20), Style::default().fg(Color::DarkGray)),
        ]);
        ListItem::new(line)
    }).collect();

    let list = List::new(items)
        .style(Style::default().fg(Color::White))
        .highlight_style(Style::default().fg(Color::Black).bg(Color::Yellow).add_modifier(Modifier::BOLD))
        .highlight_symbol("> ");

    // Use ListState to drive the highlight cursor.
    let mut state = ListState::default();
    if tui.devices.is_empty() {
        state.select(None);
    } else {
        state.select(Some(tui.cursor.min(tui.devices.len() - 1)));
    }
    f.render_stateful_widget(list, inner, &mut state);
}

fn draw_commands(f: &mut Frame, area: Rect, tui: &Tui) {
    let lines = vec![
        Line::from(vec![
            Span::styled("  Commands:  ", Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD)),
            Span::raw("(space) select    (enter) start    (m) method    (p) prng    (h) hash    (r) profile"),
        ]),
        Line::from(vec![
            Span::raw("             "),
            Span::raw("(v) verify    (c) cert    (o) options    (d) devices    (s) start    (R) refresh    (?) help    (q) quit"),
        ]),
    ];
    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(Style::default().fg(Color::DarkGray));
    let p = Paragraph::new(lines).block(block);
    f.render_widget(p, area);

    // Suppress unused-warning for tui while still letting callers pass it for future expansion.
    let _ = tui;
}

fn draw_status(f: &mut Frame, area: Rect, tui: &Tui) {
    let style = Style::default().fg(Color::Black).bg(Color::Cyan).add_modifier(Modifier::BOLD);
    // On the Options list the highlighted option's help line is shown
    // after the status message.
    let help = if tui.screen == Screen::Main && tui.focus == Focus::Options {
        tui.options.get(tui.cursor).map(|o| o.help).unwrap_or("")
    } else { "" };
    let text = if help.is_empty() {
        format!(" {} ", tui.status_msg)
    } else {
        format!(" {}  |  {} ", tui.status_msg, help)
    };
    let line = Line::from(vec![Span::styled(text, style)]);
    f.render_widget(Paragraph::new(line), area);
}

// ---------------------------------------------------------------------------
// Modal screens
// ---------------------------------------------------------------------------

fn draw_help(f: &mut Frame, tui: &Tui) {
    // Dim the background first.
    f.render_widget(Clear, f.area());
    let area = centered_rect(80, 80, f.area());
    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(Style::default().fg(Color::Yellow))
        .title(Span::styled("  scuttle TUI — Help  ",
            Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD)));
    let inner = block.inner(area);
    f.render_widget(block, area);

    let lines = vec![
        Line::from(vec![
            Span::styled("scuttle v", Style::default().fg(Color::Cyan)),
            Span::raw(env!("CARGO_PKG_VERSION")),
            Span::raw("  —  "),
            Span::styled("author: ", Style::default().fg(Color::DarkGray)),
            Span::raw(AUTHOR),
            Span::raw("  —  "),
            Span::styled(WEBSITE, Style::default().fg(Color::Cyan).add_modifier(Modifier::UNDERLINED)),
        ]),
        Line::raw(""),
        Line::styled("Navigation", Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD)),
        Line::raw("  Tab / Shift-Tab    Cycle focus between sections"),
        Line::raw("  ↑ ↓  or  k j      Move cursor up/down within a section"),
        Line::raw("  ← →  or  h l      Cycle value in a dropdown (Method, PRNG, …)"),
        Line::raw("  Space             Toggle checkbox / cycle dropdown / select device"),
        Line::raw("  Enter             Start wipe (when on Devices) or apply dropdown"),
        Line::raw(""),
        Line::styled("Shortcuts", Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD)),
        Line::raw("  m p h r v c       Jump to Method / PRNG / Hash / Profile / Verify / Cert"),
        Line::raw("  o d               Jump to Options / Devices"),
        Line::raw("  s                 Start the wipe (asks for confirmation)"),
        Line::raw("  R                 Refresh the device list"),
        Line::raw("  ?                 Show this help screen"),
        Line::raw("  q                 Quit scuttle"),
        Line::raw(""),
        Line::styled("Feature coverage", Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD)),
        Line::raw(format!("  Methods:   {} (zero, one, random, DoD, Gutmann, RCMP, HMG, Schneier, BMB, …)", METHODS.len())),
        Line::raw(format!("  PRNGs:      {} (ChaCha20, AES-256-CTR, ISAAC-64, BLAKE3-XOF, SHAKE128/256, Salsa20, …)",
            tui.prng_list.len())),
        Line::raw(format!("  Hashes:     {} (SHA-256, SHA-512, BLAKE2b-512, BLAKE3-256)", HASHES.len())),
        Line::raw(format!("  Profiles:   {} (9 legacy + 11 modern, policy-driven)", tui.profile_list.len() - 1)),
        Line::raw(format!("  Verify:     {} (none / final / every)", VERIFY_LEVELS.len())),
        Line::raw(format!("  Certs:      {} (JSON, PDF, XML, CSV, HTML, YAML, both, all)", CERT_FORMATS.len())),
        Line::raw("  Modes:      block-device wipe, free-space-only (file fill), firmware erase"),
        Line::raw(""),
        Line::styled("Safety", Style::default().fg(Color::Red).add_modifier(Modifier::BOLD)),
        Line::raw("  Wiping a real block device REQUIRES the 'I know this destroys"),
        Line::raw("  data' option to be checked. Without it, scuttle refuses to start."),
        Line::raw(""),
        Line::styled("Press ? / Esc / Enter / q to return.",
            Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD)),
    ];
    f.render_widget(Paragraph::new(lines).wrap(Wrap { trim: true }), inner);
}

fn draw_confirm(f: &mut Frame, tui: &Tui) {
    let area = centered_rect(70, 40, f.area());
    f.render_widget(Clear, area);
    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(Style::default().fg(Color::Red).add_modifier(Modifier::BOLD))
        .title(Span::styled("  ⚠  Confirm Data Destruction  ⚠  ",
            Style::default().fg(Color::Red).add_modifier(Modifier::BOLD)));
    let inner = block.inner(area);
    f.render_widget(block, area);

    let mut lines: Vec<Line> = Vec::new();
    lines.push(Line::styled("You are about to PERMANENTLY DESTROY data on:",
        Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD)));
    lines.push(Line::raw(""));
    for (d, s) in tui.devices.iter().zip(tui.selected.iter()) {
        if *s {
            lines.push(Line::from(vec![
                Span::raw("    • "),
                Span::styled(format!("{:<14}", d.path), Style::default().fg(Color::White).add_modifier(Modifier::BOLD)),
                Span::raw(format!("  {}  {}", format_size(d.size_bytes), d.bus.as_str())),
            ]));
        }
    }
    lines.push(Line::raw(""));
    lines.push(Line::from(vec![
        Span::raw("    Method:    "),
        Span::styled(METHODS[tui.method_idx], Style::default().fg(Color::Cyan)),
    ]));
    if tui.profile_idx > 0 {
        lines.push(Line::from(vec![
            Span::raw("    Profile:   "),
            Span::styled(tui.profile_list[tui.profile_idx].clone(),
                Style::default().fg(Color::Cyan)),
        ]));
    }
    lines.push(Line::from(vec![
        Span::raw("    PRNG:      "),
        Span::styled(tui.prng_list.get(tui.prng_idx).copied().unwrap_or("?"),
            Style::default().fg(Color::Cyan)),
    ]));
    lines.push(Line::from(vec![
        Span::raw("    Verify:    "),
        Span::styled(VERIFY_LEVELS[tui.verify_idx], Style::default().fg(Color::Cyan)),
    ]));
    lines.push(Line::from(vec![
        Span::raw("    Rounds:    "),
        Span::styled(tui.rounds.to_string(), Style::default().fg(Color::Cyan)),
    ]));
    if tui.option_on("freespace") {
        lines.push(Line::styled("    Mode:      Free-space-only (user data untouched)",
            Style::default().fg(Color::Green)));
    }
    lines.push(Line::raw(""));
    lines.push(Line::styled("This cannot be undone. Continue?",
        Style::default().fg(Color::Red).add_modifier(Modifier::BOLD)));
    lines.push(Line::raw(""));
    lines.push(Line::from(vec![
        Span::raw("    "),
        Span::styled("[Y]", Style::default().fg(Color::Green).add_modifier(Modifier::BOLD)),
        Span::raw(" es, start the wipe     "),
        Span::styled("[N]", Style::default().fg(Color::Red).add_modifier(Modifier::BOLD)),
        Span::raw(" o, cancel"),
    ]));
    f.render_widget(Paragraph::new(lines).wrap(Wrap { trim: true }), inner);
}

fn draw_wiping(f: &mut Frame, progress: &Arc<Mutex<JobProgress>>) {
    let area = centered_rect(80, 50, f.area());
    f.render_widget(Clear, area);
    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(Style::default().fg(Color::Yellow))
        .title(Span::styled("  Wiping in progress  ",
            Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD)));
    let inner = block.inner(area);
    f.render_widget(block, area);

    let p = progress.lock().unwrap().clone();

    let pct = if p.bytes_total > 0 {
        (p.bytes_done as f64 / p.bytes_total as f64) * 100.0
    } else { 0.0 };
    let bar_width = inner.width.saturating_sub(2) as usize;
    let filled = ((pct / 100.0) * bar_width as f64).round() as usize;
    let filled = filled.min(bar_width);
    let bar: String = "=".repeat(filled) + &" ".repeat(bar_width - filled);

    let elapsed = p.started_at.map(|t| t.elapsed().as_secs_f64()).unwrap_or(0.0);
    let eta = if p.throughput_mbps > 0.0 && p.bytes_total > p.bytes_done {
        let remaining_bytes = p.bytes_total - p.bytes_done;
        (remaining_bytes as f64) / (p.throughput_mbps * 1024.0 * 1024.0)
    } else { 0.0 };

    let lines = vec![
        Line::raw(""),
        Line::from(vec![
            Span::raw("  Pass:    "),
            Span::styled(format!("{} / {}  ({})", p.pass_index, p.pass_total, p.phase),
                Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD)),
        ]),
        Line::from(vec![
            Span::raw("  Label:   "),
            Span::styled(p.pass_label.clone(), Style::default().fg(Color::White)),
        ]),
        Line::raw(""),
        Line::from(vec![
            Span::raw("  ["),
            Span::styled(bar.clone(), Style::default().fg(Color::Green).add_modifier(Modifier::BOLD)),
            Span::raw("]"),
        ]),
        Line::from(vec![
            Span::raw("  "),
            Span::styled(format!("{:>6.2}%", pct),
                Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD)),
            Span::raw(format!("   ({:>10} / {:<10})",
                format_size(p.bytes_done), format_size(p.bytes_total))),
        ]),
        Line::raw(""),
        Line::from(vec![
            Span::raw("  Throughput:  "),
            Span::styled(format!("{:>7.2} MiB/s", p.throughput_mbps),
                Style::default().fg(Color::Cyan)),
        ]),
        Line::from(vec![
            Span::raw("  Elapsed:     "),
            Span::styled(format!("{:>6.1}s", elapsed), Style::default().fg(Color::Cyan)),
        ]),
        Line::from(vec![
            Span::raw("  ETA:         "),
            Span::styled(format!("{:>6.1}s", eta), Style::default().fg(Color::Cyan)),
        ]),
        Line::raw(""),
        Line::styled(if p.aborted || p.pass_label.starts_with("stopping") {
                "  Stopping after the current block...".to_string()
            } else {
                "  Press Ctrl-C to stop after the current block (an \"aborted\" certificate is written).".to_string()
            },
            Style::default().fg(Color::DarkGray)),
    ];
    f.render_widget(Paragraph::new(lines), inner);
}

fn draw_result(f: &mut Frame, progress: &Arc<Mutex<JobProgress>>, tui: &Tui) {
    let area = centered_rect(80, 70, f.area());
    f.render_widget(Clear, area);
    let p = progress.lock().unwrap().clone();
    let (title, title_color) = if p.aborted {
        ("  Wipe Interrupted  ", Color::Yellow)
    } else if p.success {
        ("  ✓  Wipe Complete  ", Color::Green)
    } else if p.error.is_some() {
        ("  ✗  Wipe Failed  ", Color::Red)
    } else {
        ("  Wipe Result  ", Color::Yellow)
    };
    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(Style::default().fg(title_color).add_modifier(Modifier::BOLD))
        .title(Span::styled(title, Style::default().fg(title_color).add_modifier(Modifier::BOLD)));
    let inner = block.inner(area);
    f.render_widget(block, area);

    let mut lines: Vec<Line> = Vec::new();
    lines.push(Line::from(vec![
        Span::raw("  Result:        "),
        Span::styled(p.result.clone(),
            Style::default().fg(if p.success { Color::Green } else { Color::Red }).add_modifier(Modifier::BOLD)),
    ]));
    lines.push(Line::raw(""));
    if !p.summary.is_empty() {
        lines.push(Line::from(vec![
            Span::raw("  Summary:       "),
            Span::raw(p.summary.clone()),
        ]));
    }
    lines.push(Line::from(vec![
        Span::raw("  Bytes written: "),
        Span::styled(format!("{} ({})", p.bytes_written, format_size(p.bytes_written)),
            Style::default().fg(Color::Cyan)),
    ]));
    lines.push(Line::from(vec![
        Span::raw("  Duration:      "),
        Span::styled(format!("{:.2}s", p.duration_sec), Style::default().fg(Color::Cyan)),
    ]));
    lines.push(Line::from(vec![
        Span::raw("  Avg throughput:"),
        Span::styled(format!("{:.2} MiB/s", p.avg_bandwidth_mbps), Style::default().fg(Color::Cyan)),
    ]));
    if let Some(err) = &p.error {
        lines.push(Line::raw(""));
        lines.push(Line::from(vec![
            Span::raw("  Error: "),
            Span::styled(err.clone(), Style::default().fg(Color::Red).add_modifier(Modifier::BOLD)),
        ]));
    }
    if !p.cert_paths.is_empty() {
        lines.push(Line::raw(""));
        lines.push(Line::styled("  Audit certificates written:",
            Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD)));
        for c in &p.cert_paths {
            lines.push(Line::from(vec![
                Span::raw("    • "),
                Span::styled(c.clone(), Style::default().fg(Color::Cyan)),
            ]));
        }
    }
    lines.push(Line::raw(""));
    lines.push(Line::styled("  Press Enter / Esc / q to return to the main screen.",
        Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD)));

    f.render_widget(Paragraph::new(lines).wrap(Wrap { trim: true }), inner);

    let _ = tui;
}

// ---------------------------------------------------------------------------
// Layout helpers
// ---------------------------------------------------------------------------

fn centered_rect(percent_x: u16, percent_y: u16, area: Rect) -> Rect {
    let pop_w = area.width.saturating_mul(percent_x) / 100;
    let pop_h = area.height.saturating_mul(percent_y) / 100;
    let x = area.x + (area.width.saturating_sub(pop_w)) / 2;
    let y = area.y + (area.height.saturating_sub(pop_h)) / 2;
    Rect { x, y, width: pop_w, height: pop_h }
}

fn truncate(s: &str, n: usize) -> String {
    if s.chars().count() <= n { s.to_string() }
    else { s.chars().take(n).collect::<String>() + "…" }
}

// ---------------------------------------------------------------------------
// Wipe execution (runs on the worker thread)
// ---------------------------------------------------------------------------

fn estimate_pass_total(method_key: &str, profile_name: Option<&str>, rounds: u32) -> usize {
    // Estimate the pass count for the progress bar's denominator.
    let base = if let Some(prof_name) = profile_name {
        // Try to resolve the profile and read its method's pass count.
        if let Ok(p) = profile_by_name(prof_name) {
            if let Some(m) = &p.method {
                m.pass_count()
            } else {
                // Modern profile: policy engine will decide; estimate 3 as a
                // reasonable default for HDD/SSD intents.
                3
            }
        } else { 1 }
    } else {
        // Legacy method estimate.
        match method_key {
            "zero" | "one" | "random" => 1,
            "dod" => 7,
            "dodshort" => 3,
            "gutmann" => 35,
            "ops2" => 7,
            "is5enh" => 3,
            "schneier" => 7,
            "bmb" => 2,
            _ => 1,
        }
    };
    (base * rounds as usize).max(1)
}

#[allow(clippy::too_many_arguments)]
fn run_wipe_job_on_thread(
    targets: Vec<NwipeDevice>,
    method_key: &str,
    prng_name: &str,
    profile_name: Option<String>,
    verify_str: String,
    cert_str: String,
    noblank: bool,
    quiet: bool,
    freespace_only: bool,
    rounds: u32,
    io_block: usize,
    hash_idx: usize,
    progress: Arc<Mutex<JobProgress>>,
    cancel: Arc<AtomicBool>,
) {
    // Build the PRNG Arc<dyn PrngProvider> from the UI name.
    let prng: Arc<dyn PrngProvider> = arc_for_prng_name(prng_name)
        .unwrap_or_else(|_| scuttle_prng::default_provider());

    // Build the hash.
    let hash: Box<dyn HashProvider> = match hash_idx {
        0 => Box::new(Sha256),
        1 => Box::new(Sha512),
        2 => Box::new(Blake2b),
        3 => Box::new(Blake3),
        _ => Box::new(Sha256),
    };

    let verify_level = match verify_str.as_str() {
        "none"  => VerifyLevel::None,
        "final" => VerifyLevel::FinalPass,
        "every" => VerifyLevel::EveryPass,
        _ => VerifyLevel::FinalPass,
    };

    // The progress callback, called by the engines after every block.
    let progress_cb = progress.clone();
    let on_progress: Arc<dyn Fn(usize, usize, &'static str, u64, u64) + Send + Sync> =
        Arc::new(move |pi, pt, phase, bd, bt| {
            let mut p = progress_cb.lock().unwrap();
            if p.pass_index != pi || p.phase != phase || p.phase_started.is_none() {
                p.phase_started = Some(Instant::now());
            }
            p.pass_index = pi;
            p.pass_total = pt;
            p.phase = phase;
            p.bytes_done = bd;
            p.bytes_total = bt;
            if p.started_at.is_none() { p.started_at = Some(Instant::now()); }
            let elapsed = p.phase_started.map(|t| t.elapsed().as_secs_f64()).unwrap_or(0.0);
            if elapsed > 0.0 {
                p.throughput_mbps = (bd as f64 / (1024.0 * 1024.0)) / elapsed;
            }
            p.pass_label = format!("pass {pi}/{pt} {phase}");
        });

    // Iterate over each selected target sequentially.
    let mut all_ok = true;
    let mut last_audit: Option<AuditRecord> = None;
    let mut last_error: Option<String> = None;
    let mut cert_paths: Vec<String> = Vec::new();

    for dev in &targets {
        // Update the progress label to mention the device.
        {
            let mut p = progress.lock().unwrap();
            p.pass_label = format!("{} — preparing", dev.path);
        }

        let result: Result<(AuditRecord, Vec<String>), String> = if freespace_only {
            run_freespace(dev, &method_key.to_string(), &profile_name,
                prng.clone(), hash.as_ref(), verify_level, rounds, io_block,
                &cert_str, on_progress.clone(), cancel.clone())
        } else {
            run_block_wipe(dev, &method_key.to_string(), &profile_name,
                prng.clone(), hash.as_ref(), verify_level, rounds, io_block,
                noblank, quiet, &cert_str, on_progress.clone(), cancel.clone())
        };

        match result {
            Ok((audit, paths)) => {
                let stop = audit.result == "aborted";
                if audit.result != "success" { all_ok = false; }
                last_audit = Some(audit);
                cert_paths.extend(paths);
                if stop {
                    // Do not start the next target after an interrupt.
                    break;
                }
            }
            Err(e) => {
                all_ok = false;
                last_error = Some(e);
                break;
            }
        }
    }

    // Build the final summary.
    let mut summary = String::new();
    let mut avg_bw = 0.0;
    let mut duration = 0.0;
    let mut bytes_written = 0u64;
    let mut result_str = if all_ok { "success" } else { "failure" }.to_string();
    if let Some(a) = &last_audit {
        summary.push_str(&format!("{} ({:.2}s, {:.2} MiB/s avg, {} bytes written)",
            a.result, a.duration_sec, a.avg_bandwidth_mbps,
            format_size(a.bytes_written)));
        avg_bw = a.avg_bandwidth_mbps;
        duration = a.duration_sec;
        bytes_written = a.bytes_written;
        result_str = a.result.clone();
    } else if let Some(e) = &last_error {
        summary.push_str(e);
    }

    // Finalize the shared progress.
    {
        let mut p = progress.lock().unwrap();
        p.aborted = result_str == "aborted";
        p.finished = true;
        p.success = all_ok;
        p.error = last_error;
        p.cert_paths = cert_paths;
        p.summary = summary;
        p.result = result_str;
        p.bytes_written = bytes_written;
        p.duration_sec = duration;
        p.avg_bandwidth_mbps = avg_bw;
    }
}

#[allow(clippy::too_many_arguments)]
fn run_block_wipe(
    dev: &NwipeDevice,
    method_key: &str,
    profile_name: &Option<String>,
    prng: Arc<dyn PrngProvider>,
    hash: &dyn HashProvider,
    verify_level: VerifyLevel,
    rounds: u32,
    io_block: usize,
    noblank: bool,
    quiet: bool,
    cert_str: &str,
    on_progress: Arc<dyn Fn(usize, usize, &'static str, u64, u64) + Send + Sync>,
    cancel: Arc<AtomicBool>,
) -> Result<(AuditRecord, Vec<String>), String> {
    let path = PathBuf::from(&dev.path);

    // Build the device descriptor — anonymize serials if --quiet.
    let dev_for_run: NwipeDevice = if quiet {
        let mut d = dev.clone();
        d.serial = if d.serial.is_empty() { "??????".into() } else { "XXXXXX".into() };
        d.wwn = String::new();
        d
    } else {
        dev.clone()
    };

    // Ask the drive what it supports, so the policy engine can pick a
    // firmware erase where one is available.
    let mut dev_for_run = dev_for_run;
    if dev.bus != scuttle_devices::Bus::Loop {
        for n in scuttle_firmware::probe_capabilities(&mut dev_for_run) {
            log::info!("capability probe: {n}");
        }
    }
    let media = classify_media(&dev_for_run).map_err(|e| format!("media classify error: {e}"))?;

    // Resolve the MethodSpec: profile wins if set; else method+prng.
    let (method_spec, mut eff_rounds, mut eff_verify, mut eff_cert, mut eff_noblank, firmware_erase):
        (MethodSpec, u32, VerifyLevel, String, bool, Option<scuttle_media::PurgeMethod>) = if let Some(prof_name) = profile_name {
        let p: ResolvedProfile = profile_by_name(prof_name).map_err(|e| format!("profile error: {e}"))?;
        if p.is_modern {
            // Modern profile: defer to the policy engine.
            let intent = scuttle_policy::OperatorIntent::from_str(prof_name)
                .unwrap_or(scuttle_policy::OperatorIntent::Custom);
            let reg = scuttle_policy::PolicyRegistry::default();
            let plan = reg.plan(&dev_for_run, &media, intent, prng.clone())
                .map_err(|e| format!("policy error: {e}"))?;
            (plan.method, plan.rounds,
             match plan.verify.as_str() {
                 "none" => VerifyLevel::None,
                 "every" => VerifyLevel::EveryPass,
                 _ => VerifyLevel::FinalPass,
             },
             plan.certificate.clone(), plan.noblank, plan.firmware_erase)
        } else {
            // Legacy profile: use its method directly.
            let m = p.method.clone().ok_or_else(|| format!("legacy profile {} has no method", prof_name))?;
            let v = match p.verify.as_str() {
                "none" => VerifyLevel::None,
                "every" => VerifyLevel::EveryPass,
                _ => VerifyLevel::FinalPass,
            };
            (m, p.rounds, v, p.certificate.clone(), p.noblank, None)
        }
    } else {
        // Direct method + PRNG.
        let spec = method_by_name(method_key, prng.clone())
            .ok_or_else(|| format!("unknown method '{method_key}'"))?;
        (spec, 1, verify_level, cert_str.to_string(), noblank, None)
    };

    // Apply UI overrides.
    if rounds > 1 { eff_rounds = rounds; }
    if matches!(verify_level, VerifyLevel::EveryPass) { eff_verify = VerifyLevel::EveryPass; }
    if noblank { eff_noblank = true; }
    if !cert_str.is_empty() && cert_str != "json" {
        // Heuristic: if the operator picked a non-default cert, honor it.
        eff_cert = cert_str.to_string();
    }

    // Profile constraints (modern profiles).
    let mut abort_on_verify_failure = false;
    if let Some(p) = profile_name.as_deref().and_then(|n| profile_by_name(n).ok()).filter(|p| p.is_modern) {
        let c = &p.constraints;
        eff_rounds = c.rounds_for(method_spec.passes.len(), eff_rounds);
        abort_on_verify_failure = c.abort_on_verify_failure();
        if c.require_secure_erase_capable() && firmware_erase.is_none() {
            return Err(format!("profile '{}' requires a firmware secure erase; {} offers none", p.name, dev.path));
        }
        if c.require_signed_certificate() {
            return Err(format!(
                "profile '{}' requires a signed certificate; run it from the command line with a key: \
                 scuttle wipe {} --profile {} --sign-ed25519-key|--sign-gpg-key|--sign-x509-cert ...",
                p.name, dev.path, profile_name.as_deref().unwrap_or("")));
        }
    }

    let opts = scuttle_core::JobOptions {
        io_block,
        verify: eff_verify,
        noblank: eff_noblank,
        rounds: eff_rounds,
        abort_on_verify_failure,
        on_progress: Some(Arc::new(move |p: &scuttle_core::Progress| {
            on_progress(p.pass_index, p.pass_total, p.phase.as_str(), p.bytes_done, p.bytes_total)
        })),
        firmware_erase,
        cancel: Some(cancel),
        ..Default::default()
    };

    let _prng_reg = PrngRegistry::default();
    let outcome = scuttle_core::run(&path, &dev_for_run, &media, &method_spec,
                                    hash, &_prng_reg, &opts)
        .map_err(|e| format!("wipe error: {e}"))?;

    // Write certificates for this device.
    let paths = write_certificates(&outcome.audit, &dev_for_run.path,
        &method_spec.label.to_lowercase().replace(' ', "-").replace('/', "-"),
        &eff_cert);

    Ok((outcome.audit, paths))
}

#[allow(clippy::too_many_arguments)]
fn run_freespace(
    dev: &NwipeDevice,
    method_key: &str,
    profile_name: &Option<String>,
    prng: Arc<dyn PrngProvider>,
    hash: &dyn HashProvider,
    verify_level: VerifyLevel,
    rounds: u32,
    io_block: usize,
    cert_str: &str,
    on_progress: Arc<dyn Fn(usize, usize, &'static str, u64, u64) + Send + Sync>,
    cancel: Arc<AtomicBool>,
) -> Result<(AuditRecord, Vec<String>), String> {
    use scuttle_freespace::{FreespaceOptions, run as fs_run};

    // Resolve method (default: zero).
    let method = if let Some(prof_name) = profile_name {
        let p = profile_by_name(prof_name).map_err(|e| format!("profile error: {e}"))?;
        p.method.clone().ok_or_else(|| format!("modern profile {} cannot be used with --freespace-only", prof_name))?
    } else {
        method_by_name(method_key, prng).ok_or_else(|| format!("unknown method '{method_key}'"))?
    };

    let opts = FreespaceOptions {
        io_block,
        verify: verify_level,
        rounds: rounds.max(1),
        max_file_size: 1024 * 1024 * 1024, // 1 GiB
        on_progress: Some(Arc::new(move |pi, pt, bd, bt| on_progress(pi, pt, "fill", bd, bt))),
        temp_dir: None,
        max_total_bytes: None,
        cancel: Some(cancel),
    };

    let path = PathBuf::from(&dev.path);
    let outcome = fs_run(&path, &method, hash, &opts)
        .map_err(|e| format!("freespace wipe error: {e}"))?;

    let eff_cert = if cert_str.is_empty() { "json" } else { cert_str };
    let paths = write_certificates(&outcome.audit, &dev.path,
        &format!("freespace-{}", method.label.to_lowercase().replace(' ', "-").replace('/', "-")),
        eff_cert);

    Ok((outcome.audit, paths))
}

/// Write audit certificate(s) for the given audit record to disk.
/// Returns the list of paths written.
fn write_certificates(audit: &AuditRecord, dev_path: &str, method_slug: &str, cert_str: &str) -> Vec<String> {
    let basename = std::path::Path::new(dev_path).file_name()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_else(|| "device".into());
    let stem = format!("{}.{}", basename, method_slug);
    let mut paths = Vec::new();

    let write_json = |paths: &mut Vec<String>| -> Result<(), String> {
        let path = format!("{}.json", stem);
        let json = audit.to_sorted_json().map_err(|e| e.to_string())?;
        std::fs::write(&path, json).map_err(|e| e.to_string())?;
        paths.push(path);
        Ok(())
    };
    let write_pdf = |paths: &mut Vec<String>| -> Result<(), String> {
        let path = format!("{}.pdf", stem);
        scuttle_pdf::render_to_file(audit, std::path::Path::new(&path))
            .map_err(|e| e.to_string())?;
        paths.push(path);
        Ok(())
    };
    let write_xml = |paths: &mut Vec<String>| -> Result<(), String> {
        let path = format!("{}.xml", stem);
        let xml = scuttle_audit::to_xml(audit).map_err(|e| e.to_string())?;
        std::fs::write(&path, xml).map_err(|e| e.to_string())?;
        paths.push(path);
        Ok(())
    };
    let write_csv = |paths: &mut Vec<String>| -> Result<(), String> {
        let path = format!("{}.csv", stem);
        let csv = scuttle_audit::to_csv(audit).map_err(|e| e.to_string())?;
        std::fs::write(&path, csv).map_err(|e| e.to_string())?;
        paths.push(path);
        Ok(())
    };
    let write_html = |paths: &mut Vec<String>| -> Result<(), String> {
        let path = format!("{}.html", stem);
        let html = scuttle_audit::to_html(audit).map_err(|e| e.to_string())?;
        std::fs::write(&path, html).map_err(|e| e.to_string())?;
        paths.push(path);
        Ok(())
    };
    let write_yaml = |paths: &mut Vec<String>| -> Result<(), String> {
        let path = format!("{}.yaml", stem);
        let yaml = scuttle_audit::to_yaml(audit).map_err(|e| e.to_string())?;
        std::fs::write(&path, yaml).map_err(|e| e.to_string())?;
        paths.push(path);
        Ok(())
    };

    let _ = match cert_str.to_ascii_lowercase().as_str() {
        "none" => Ok(()),
        "json" => write_json(&mut paths),
        "pdf"  => write_pdf(&mut paths),
        "xml"  => write_xml(&mut paths),
        "csv"  => write_csv(&mut paths),
        "html" => write_html(&mut paths),
        "yaml" => write_yaml(&mut paths),
        "both" => { let _ = write_json(&mut paths); write_pdf(&mut paths) },
        "all"  => {
            let _ = write_json(&mut paths);
            let _ = write_pdf(&mut paths);
            let _ = write_xml(&mut paths);
            let _ = write_csv(&mut paths);
            let _ = write_html(&mut paths);
            write_yaml(&mut paths)
        },
        _ => write_json(&mut paths),
    };
    paths
}

/// Build an `Arc<dyn PrngProvider>` from a UI-displayed PRNG name.
fn arc_for_prng_name(name: &str) -> Result<Arc<dyn PrngProvider>, String> {
    scuttle_prng::arc_by_name(name).ok_or_else(|| format!("unknown PRNG name '{name}'"))
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn methods_and_keys_match() {
        assert_eq!(METHODS.len(), METHOD_KEYS.len());
        for (m, k) in METHODS.iter().zip(METHOD_KEYS.iter()) {
            // Each key must resolve via the methods crate.
            let prng: Arc<dyn PrngProvider> = Arc::new(scuttle_prng::ChaCha20Prng);
            assert!(method_by_name(k, prng).is_some(), "method key {k} ({m}) should resolve");
        }
    }

    #[test]
    fn cert_keys_match_formats() {
        assert_eq!(CERT_FORMATS.len(), CERT_KEYS.len());
    }

    #[test]
    fn verify_keys_match_levels() {
        assert_eq!(VERIFY_LEVELS.len(), VERIFY_KEYS.len());
        assert_eq!(VERIFY_KEYS[0], "none");
        assert_eq!(VERIFY_KEYS[1], "final");
        assert_eq!(VERIFY_KEYS[2], "every");
    }

    #[test]
    fn estimate_pass_total_known_methods() {
        assert_eq!(estimate_pass_total("zero", None, 1), 1);
        assert_eq!(estimate_pass_total("dod", None, 1), 7);
        assert_eq!(estimate_pass_total("gutmann", None, 1), 35);
        assert_eq!(estimate_pass_total("dod", None, 3), 21);
    }

    #[test]
    fn arc_for_prng_name_resolves_known() {
        assert!(arc_for_prng_name("ChaCha20 (CSPRNG)").is_ok());
        assert!(arc_for_prng_name("Mersenne Twister").is_ok());
        assert!(arc_for_prng_name("BLAKE3-XOF (CSPRNG)").is_ok());
        assert!(arc_for_prng_name("nonexistent").is_err());
    }

    #[test]
    fn author_and_website_constants() {
        assert_eq!(AUTHOR, "Jeremy Anderson");
        assert_eq!(WEBSITE, "dcos.net");
    }

    #[test]
    fn banner_title_is_scuttle() {
        assert!(BANNER_TITLE.contains("Scuttle"));
        assert!(!BANNER_TITLE.contains("DBAN"));
    }

    #[test]
    fn profile_sync_mapping_is_correct() {
        // Verify that the cert/verify index mappings used by sync_from_profile
        // match the CERT_FORMATS / VERIFY_LEVELS tables.
        assert_eq!(CERT_FORMATS[0], "None");     // none
        assert_eq!(CERT_FORMATS[1], "JSON");     // json
        assert_eq!(CERT_FORMATS[2], "PDF");      // pdf
        assert_eq!(CERT_FORMATS[7], "Both (JSON+PDF)"); // both
        assert_eq!(VERIFY_LEVELS[0], "None");       // none
        assert_eq!(VERIFY_LEVELS[1], "Final pass"); // final
        assert_eq!(VERIFY_LEVELS[2], "Every pass"); // every
    }

    #[test]
    fn paranoid_profile_syncs_to_expected_values() {
        // Paranoid: verify=every, cert=both, and at least 3 passes in total
        // (enforced at plan time through constraints.minimum_passes).
        let p = profile_by_name("paranoid").expect("paranoid profile should exist");
        assert_eq!(p.verify, "every");
        assert_eq!(p.certificate, "both");
        assert!(p.constraints.minimum_passes.unwrap_or(1) >= 3);
        assert_eq!(p.constraints.rounds_for(1, p.rounds), 3);
    }

    #[test]
    fn legacy_zero_profile_syncs_to_expected_values() {
        let p = profile_by_name("legacy_zero").expect("legacy_zero profile should exist");
        assert_eq!(p.verify, "final");
        assert_eq!(p.certificate, "json");
        assert_eq!(p.rounds, 1);
        assert!(!p.noblank);
    }
}
