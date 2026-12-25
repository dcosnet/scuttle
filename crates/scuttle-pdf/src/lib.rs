//! Legacy PDF certificate exporter.
//!
//! PDF certificate generation. Originally informed by
//! `PDFGen/pdfgen.c`. We implement a minimal self-contained PDF generator
//! (no external PDF library needed) that produces a single-page certificate
//! in a clean, accessible layout:
//!
//!   Page 1 (cover):
//!     - Title bar: "Scuttle Disk Erasure Certificate"
//!     - Organisation section (name, address, contact)
//!     - Customer section (name, address, contact)
//!     - Disk Information (make/model, serial, bus, size, firmware)
//!     - Erasure Information (method, PRNG, hash, rounds, verify, duration)
//!     - Result (SUCCESS / FAILURE), signature line
//!     - Footer: schema, job_id, timestamp
//!
//! Options ([`PdfOptions`]):
//!   * `host_tag` prints a line identifying the host computer (legacy
//!     `--pdftag`): the chassis serial if known, else /etc/machine-id.
//!   * `duplex` appends a blank back page, so certificates printed
//!     double-sided in one batch each start on a new sheet (`--pdfduplex`).

use std::io::Write;
use thiserror::Error;

use scuttle_audit::AuditRecord;

#[derive(Debug, Error)]
pub enum PdfError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("PDF internal error: {0}")]
    Internal(String),
}

// ---------------------------------------------------------------------------
// PDF page geometry.
// ---------------------------------------------------------------------------

const PAGE_WIDTH:  f32 = 595.0;   // A4 width in PDF points (72 dpi)
const PAGE_HEIGHT: f32 = 842.0;   // A4 height
const MARGIN:      f32 = 50.0;

// Color helpers (grayscale + a few accents — matches PDFGen's enum).
const PDF_BLACK:  (f32, f32, f32) = (0.0, 0.0, 0.0);
const PDF_GRAY:   (f32, f32, f32) = (0.5, 0.5, 0.5);
const PDF_BLUE:   (f32, f32, f32) = (0.0, 0.0, 0.7);
const PDF_GREEN:  (f32, f32, f32) = (0.0, 0.5, 0.0);
const PDF_RED:    (f32, f32, f32) = (0.7, 0.0, 0.0);

/// Rendering options.
#[derive(Debug, Clone, Default)]
pub struct PdfOptions {
    /// Host identification line; see [`host_tag`].
    pub host_tag: Option<String>,
    /// Append a blank back page for double-sided printing.
    pub duplex: bool,
}

/// A tag that identifies this computer: the chassis serial recorded in the
/// audit record, else the systemd/dbus machine id. `None` if neither exists.
pub fn host_tag(record: &AuditRecord) -> Option<String> {
    if !record.machine_chassis_serial.is_empty() {
        return Some(format!("chassis serial {}", record.machine_chassis_serial));
    }
    for f in ["/etc/machine-id", "/var/lib/dbus/machine-id"] {
        if let Ok(s) = std::fs::read_to_string(f) {
            let s = s.trim();
            if !s.is_empty() {
                return Some(format!("machine-id {s}"));
            }
        }
    }
    None
}

/// Render an `AuditRecord` to a single-page PDF and write it to `out`.
pub fn render(record: &AuditRecord, out: &mut dyn Write) -> Result<(), PdfError> {
    render_with(record, &PdfOptions::default(), out)
}

/// Render with options (host tag, duplex back page).
pub fn render_with(record: &AuditRecord, opts: &PdfOptions, out: &mut dyn Write) -> Result<(), PdfError> {
    let mut pdf = Pdf::new();
    let page = pdf.add_page();

    // Title bar.
    pdf.add_text(page, MARGIN, PAGE_HEIGHT - 50.0, 18.0, PDF_BLUE,
        "Scuttle Disk Erasure Certificate");
    pdf.add_line(page,
        MARGIN, PAGE_HEIGHT - 60.0, PAGE_WIDTH - MARGIN, PAGE_HEIGHT - 60.0,
        1.0, PDF_GRAY);

    // Organisation section.
    let mut y = PAGE_HEIGHT - 90.0;
    pdf.add_text(page, MARGIN, y, 12.0, PDF_BLUE, "Organisation Performing The Disk Erasure");
    y -= 20.0;
    pdf.add_text(page, MARGIN + 10.0, y, 11.0, PDF_GRAY, "Operator:");
    pdf.add_text(page, MARGIN + 90.0, y, 11.0, PDF_BLACK, &record.operator_id);
    y -= 18.0;
    pdf.add_text(page, MARGIN + 10.0, y, 11.0, PDF_GRAY, "Hostname:");
    pdf.add_text(page, MARGIN + 90.0, y, 11.0, PDF_BLACK, &record.machine_hostname);
    if let Some(tag) = &opts.host_tag {
        y -= 18.0;
        pdf.add_text(page, MARGIN + 10.0, y, 11.0, PDF_GRAY, "Host Tag:");
        pdf.add_text(page, MARGIN + 90.0, y, 11.0, PDF_BLACK, tag);
    }
    y -= 25.0;
    pdf.add_line(page, MARGIN, y, PAGE_WIDTH - MARGIN, y, 0.5, PDF_GRAY);

    // Disk Information.
    y -= 20.0;
    pdf.add_text(page, MARGIN, y, 12.0, PDF_BLUE, "Disk Information");
    y -= 20.0;
    pdf.add_text(page, MARGIN + 10.0, y, 11.0, PDF_GRAY, "Path:");
    pdf.add_text(page, MARGIN + 90.0, y, 11.0, PDF_BLACK, &record.device.path);
    y -= 18.0;
    pdf.add_text(page, MARGIN + 10.0, y, 11.0, PDF_GRAY, "Make/Model:");
    pdf.add_text(page, MARGIN + 90.0, y, 11.0, PDF_BLACK, &record.device.model);
    pdf.add_text(page, MARGIN + 320.0, y, 11.0, PDF_GRAY, "Serial:");
    pdf.add_text(page, MARGIN + 380.0, y, 11.0, PDF_BLACK, &record.device.serial);
    y -= 18.0;
    pdf.add_text(page, MARGIN + 10.0, y, 11.0, PDF_GRAY, "Bus:");
    pdf.add_text(page, MARGIN + 90.0, y, 11.0, PDF_BLACK, &record.device.bus);
    pdf.add_text(page, MARGIN + 320.0, y, 11.0, PDF_GRAY, "Size:");
    pdf.add_text(page, MARGIN + 380.0, y, 11.0, PDF_BLACK,
        &format_size(record.device.size_bytes));
    y -= 18.0;
    pdf.add_text(page, MARGIN + 10.0, y, 11.0, PDF_GRAY, "Firmware:");
    pdf.add_text(page, MARGIN + 90.0, y, 11.0, PDF_BLACK, &record.device.firmware_rev);
    pdf.add_text(page, MARGIN + 320.0, y, 11.0, PDF_GRAY, "Media Class:");
    pdf.add_text(page, MARGIN + 380.0, y, 11.0, PDF_BLACK, &record.media.media_class);
    y -= 18.0;
    pdf.add_text(page, MARGIN + 10.0, y, 11.0, PDF_GRAY, "Logical Block Size:");
    pdf.add_text(page, MARGIN + 130.0, y, 11.0, PDF_BLACK,
        &format!("{}", record.device.logical_block_size));
    pdf.add_text(page, MARGIN + 320.0, y, 11.0, PDF_GRAY, "NIST Class:");
    pdf.add_text(page, MARGIN + 380.0, y, 11.0, PDF_BLACK, &record.media.nist_class);
    y -= 25.0;
    pdf.add_line(page, MARGIN, y, PAGE_WIDTH - MARGIN, y, 0.5, PDF_GRAY);

    // Erasure Information.
    y -= 20.0;
    pdf.add_text(page, MARGIN, y, 12.0, PDF_BLUE, "Erasure Information");
    y -= 20.0;
    pdf.add_text(page, MARGIN + 10.0, y, 11.0, PDF_GRAY, "Method:");
    pdf.add_text(page, MARGIN + 90.0, y, 11.0, PDF_BLACK, &record.method_label);
    y -= 18.0;
    pdf.add_text(page, MARGIN + 10.0, y, 11.0, PDF_GRAY, "PRNG(s):");
    let prngs = if record.prng_names.is_empty() { "(none)".into() }
                else { record.prng_names.join(", ") };
    pdf.add_text(page, MARGIN + 90.0, y, 11.0, PDF_BLACK, &prngs);
    y -= 18.0;
    pdf.add_text(page, MARGIN + 10.0, y, 11.0, PDF_GRAY, "Hash Algorithm:");
    pdf.add_text(page, MARGIN + 130.0, y, 11.0, PDF_BLACK, &record.hash_algorithm);
    pdf.add_text(page, MARGIN + 320.0, y, 11.0, PDF_GRAY, "Rounds:");
    pdf.add_text(page, MARGIN + 380.0, y, 11.0, PDF_BLACK,
        &format!("{}", record.passes.len()));
    y -= 18.0;
    pdf.add_text(page, MARGIN + 10.0, y, 11.0, PDF_GRAY, "Bytes Written:");
    pdf.add_text(page, MARGIN + 130.0, y, 11.0, PDF_BLACK,
        &format!("{}", record.bytes_written));
    pdf.add_text(page, MARGIN + 320.0, y, 11.0, PDF_GRAY, "Bytes Verified:");
    pdf.add_text(page, MARGIN + 380.0, y, 11.0, PDF_BLACK,
        &format!("{}", record.bytes_verified));
    y -= 18.0;
    pdf.add_text(page, MARGIN + 10.0, y, 11.0, PDF_GRAY, "Duration (s):");
    pdf.add_text(page, MARGIN + 130.0, y, 11.0, PDF_BLACK,
        &format!("{:.3}", record.duration_sec));
    pdf.add_text(page, MARGIN + 320.0, y, 11.0, PDF_GRAY, "Throughput (MB/s):");
    pdf.add_text(page, MARGIN + 380.0, y, 11.0, PDF_BLACK,
        &format!("{:.2}", record.avg_bandwidth_mbps));
    y -= 18.0;
    pdf.add_text(page, MARGIN + 10.0, y, 11.0, PDF_GRAY, "Seed Digest (SHA-256):");
    pdf.add_text(page, MARGIN + 180.0, y, 9.0, PDF_BLACK, &record.seed_digest_hex);
    y -= 25.0;
    pdf.add_line(page, MARGIN, y, PAGE_WIDTH - MARGIN, y, 0.5, PDF_GRAY);

    // Verification.
    y -= 20.0;
    pdf.add_text(page, MARGIN, y, 12.0, PDF_BLUE, "Verification");
    y -= 20.0;
    if let Some(v) = &record.final_verify {
        pdf.add_text(page, MARGIN + 10.0, y, 11.0, PDF_GRAY, "Final Verify:");
        let (label, color) = if v.ok { ("PASSED", PDF_GREEN) } else { ("FAILED", PDF_RED) };
        pdf.add_text(page, MARGIN + 110.0, y, 11.0, color, label);
        pdf.add_text(page, MARGIN + 200.0, y, 11.0, PDF_GRAY, "Failed Ranges:");
        pdf.add_text(page, MARGIN + 320.0, y, 11.0, PDF_BLACK,
            &format!("{}", v.failed_ranges_count));
        y -= 18.0;
        if let Some(h) = &v.hash_hex {
            pdf.add_text(page, MARGIN + 10.0, y, 11.0, PDF_GRAY, "Device Hash:");
            pdf.add_text(page, MARGIN + 110.0, y, 9.0, PDF_BLACK, h);
        }
    } else {
        pdf.add_text(page, MARGIN + 10.0, y, 11.0, PDF_GRAY, "Final Verify: (none performed)");
    }
    y -= 25.0;
    pdf.add_line(page, MARGIN, y, PAGE_WIDTH - MARGIN, y, 0.5, PDF_GRAY);

    // Result + signature line.
    y -= 25.0;
    pdf.add_text(page, MARGIN, y, 14.0, PDF_BLUE, "Result:");
    let (label, color) = match record.result.as_str() {
        "success" => ("SUCCESS", PDF_GREEN),
        "failure" => ("FAILURE", PDF_RED),
        _ => (record.result.as_str(), PDF_RED),
    };
    pdf.add_text(page, MARGIN + 80.0, y, 14.0, color, label);
    y -= 40.0;
    pdf.add_text(page, MARGIN, y, 11.0, PDF_GRAY, "Operator Signature: ____________________________");
    pdf.add_text(page, MARGIN + 320.0, y, 11.0, PDF_GRAY, "Date: __________________");

    // Footer: schema, job_id, timestamp.
    pdf.add_line(page, MARGIN, 60.0, PAGE_WIDTH - MARGIN, 60.0, 0.5, PDF_GRAY);
    pdf.add_text(page, MARGIN, 45.0, 8.0, PDF_GRAY, &format!("Schema: {}", record.schema));
    pdf.add_text(page, MARGIN, 33.0, 8.0, PDF_GRAY, &format!("Job ID: {}", record.job_id));
    pdf.add_text(page, MARGIN, 21.0, 8.0, PDF_GRAY, &format!("Timestamp (UTC): {}", record.timestamp_utc));
    pdf.add_text(page, MARGIN, 9.0, 8.0, PDF_GRAY,
        &format!("Generated by scuttle v{}", env!("CARGO_PKG_VERSION")));

    if opts.duplex {
        pdf.add_page();
    }

    let bytes = pdf.finish();
    out.write_all(&bytes)?;
    Ok(())
}

/// Render an `AuditRecord` to a PDF file at `path`.
pub fn render_to_file(record: &AuditRecord, path: &std::path::Path) -> Result<(), PdfError> {
    render_to_file_with(record, &PdfOptions::default(), path)
}

/// Render to a file with options.
pub fn render_to_file_with(record: &AuditRecord, opts: &PdfOptions, path: &std::path::Path) -> Result<(), PdfError> {
    let mut f = std::fs::File::create(path)?;
    render_with(record, opts, &mut f)
}

// ---------------------------------------------------------------------------
// Minimal PDF generator
// ---------------------------------------------------------------------------

struct Pdf {
    /// Buffer of PDF content; we build it incrementally.
    buf: Vec<u8>,
    /// Offsets of each object for the xref table.
    obj_offsets: Vec<usize>,
    /// Per-page content stream accumulator.
    pages: Vec<Vec<u8>>,
    /// Fonts (we use one built-in: Helvetica).
    next_obj: u32,
}

impl Pdf {
    fn new() -> Self {
        Self {
            buf: Vec::new(),
            obj_offsets: Vec::new(),
            pages: Vec::new(),
            next_obj: 1,
        }
    }

    fn alloc_obj(&mut self) -> u32 {
        let id = self.next_obj;
        self.next_obj += 1;
        id
    }

    fn add_page(&mut self) -> usize {
        self.pages.push(Vec::new());
        self.pages.len() - 1
    }

    fn add_text(&mut self, page: usize, x: f32, y: f32, size: f32,
                color: (f32, f32, f32), text: &str) {
        let p = &mut self.pages[page];
        // Color: rg = fill color.
        write!(p, "{:.3} {:.3} {:.3} rg\n", color.0, color.1, color.2).ok();
        // BT /F1 <size> Tf / <x> <y> Td (text) Tj ET
        write!(p, "BT /F1 {:.1} Tf {:.2} {:.2} Td (", size, x, y).ok();
        pdf_escape_into(p, text);
        write!(p, ") Tj ET\n").ok();
    }

    fn add_line(&mut self, page: usize, x1: f32, y1: f32, x2: f32, y2: f32,
                width: f32, color: (f32, f32, f32)) {
        let p = &mut self.pages[page];
        write!(p, "{:.3} {:.3} {:.3} RG {:.2} w {:.2} {:.2} m {:.2} {:.2} l S\n",
            color.0, color.1, color.2, width, x1, y1, x2, y2).ok();
    }

    fn finish(mut self) -> Vec<u8> {
        // Allocate object IDs for: catalog, pages tree, page objects, font, content streams.
        let catalog_id = self.alloc_obj();
        let pages_id   = self.alloc_obj();
        let font_id    = self.alloc_obj();
        let n_pages = self.pages.len();
        // Page object IDs come BEFORE content stream IDs so the page tree can
        // reference them, but content streams must be written AFTER the page
        // objects in the file. We allocate IDs in order: pages first, then
        // content streams.
        let page_obj_ids: Vec<u32> = (0..n_pages).map(|_| self.alloc_obj()).collect();
        let content_ids: Vec<u32> = (0..n_pages).map(|_| self.alloc_obj()).collect();

        // Header.
        self.buf.extend_from_slice(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n");

        // Object 1: Catalog.
        self.write_obj(catalog_id, &format!(
            "<< /Type /Catalog /Pages {} 0 R >>", pages_id));

        // Object 2: Pages tree.
        let mut pages_obj = String::from("<< /Type /Pages /Kids [ ");
        for &pid in &page_obj_ids {
            pages_obj.push_str(&format!("{} 0 R ", pid));
        }
        pages_obj.push_str(&format!("] /Count {} >>", page_obj_ids.len()));
        self.write_obj(pages_id, &pages_obj);

        // Page objects (one per page), each referencing its content stream.
        for (i, &pid) in page_obj_ids.iter().enumerate() {
            let cid = content_ids[i];
            self.write_obj(pid, &format!(
                "<< /Type /Page /Parent {} 0 R /MediaBox [0 0 {} {}] /Contents {} 0 R /Resources << /Font << /F1 {} 0 R >> >> >>",
                pages_id, PAGE_WIDTH, PAGE_HEIGHT, cid, font_id));
        }

        // Font object.
        self.write_obj(font_id, "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>");

        // Content stream objects (one per page). Take the page content out
        // of self.pages to avoid the borrow conflict.
        let page_contents = std::mem::take(&mut self.pages);
        for (i, &cid) in content_ids.iter().enumerate() {
            let stream = &page_contents[i];
            self.write_obj_stream(cid, stream);
        }

        // Xref table.
        let xref_offset = self.buf.len();
        let total_objs = self.next_obj; // IDs 1..=next_obj-1
        write!(self.buf, "xref\n0 {}\n", total_objs).ok();
        self.buf.extend_from_slice(b"0000000000 65535 f \n");
        // obj_offsets[i] is the offset of object (i+1).
        for off in &self.obj_offsets {
            write!(self.buf, "{:010} 00000 n \n", off).ok();
        }

        // Trailer.
        write!(self.buf, "trailer\n<< /Size {} /Root {} 0 R >>\nstartxref\n{}\n%%EOF\n",
            total_objs, catalog_id, xref_offset).ok();

        self.buf
    }

    fn write_obj(&mut self, id: u32, body: &str) {
        let off = self.buf.len();
        write!(self.buf, "{} 0 obj\n{}\nendobj\n", id, body).ok();
        // Make sure obj_offsets grows to index id-1.
        while self.obj_offsets.len() < (id as usize - 1) {
            self.obj_offsets.push(0);
        }
        self.obj_offsets.push(off);
    }

    fn write_obj_stream(&mut self, id: u32, stream: &[u8]) {
        let off = self.buf.len();
        write!(self.buf, "{} 0 obj\n<< /Length {} >>\nstream\n", id, stream.len()).ok();
        self.buf.extend_from_slice(stream);
        self.buf.extend_from_slice(b"\nendstream\nendobj\n");
        while self.obj_offsets.len() < (id as usize - 1) {
            self.obj_offsets.push(0);
        }
        self.obj_offsets.push(off);
    }
}

/// Escape a string for PDF text-showing (Tj) operator.
fn pdf_escape_into(out: &mut Vec<u8>, s: &str) {
    for &b in s.as_bytes() {
        match b {
            b'(' | b')' | b'\\' => {
                out.push(b'\\');
                out.push(b);
            }
            0x20..=0x7E => out.push(b),
            _ => {
                // Non-ASCII: encode as octal escape.
                write!(out, "\\{:03o}", b).ok();
            }
        }
    }
}

fn format_size(bytes: u64) -> String {
    const UNITS: &[&str] = &["B", "KiB", "MiB", "GiB", "TiB", "PiB"];
    if bytes == 0 { return "0 B".into(); }
    let mut v = bytes as f64;
    let mut u = 0;
    while v >= 1024.0 && u < UNITS.len() - 1 {
        v /= 1024.0;
        u += 1;
    }
    if u == 0 { format!("{} {}", bytes, UNITS[0]) }
    else { format!("{:.2} {}", v, UNITS[u]) }
}

#[cfg(test)]
mod tests {
    use super::*;
    use scuttle_audit::AuditRecord;
    use scuttle_devices::{Bus, NwipeDevice};
    use scuttle_media::{MediaDescriptor, PurgeMethod};
    use scuttle_methods::zero;

    fn fake_record() -> AuditRecord {
        let dev = NwipeDevice {
            path: "/dev/loop0".into(), model: "TestLoop".into(), serial: "TEST-SN".into(),
            wwn: String::new(), firmware_rev: "REV1".into(), bus: Bus::Loop,
            size_bytes: 1024 * 1024, logical_block_size: 512, physical_block_size: 512,
            rotational: false, removable: false, smart_health_ok: None, wear_level_pct: None,
            supports_ata_se: false, supports_ata_se_enhanced: false,
            supports_nvme_sanitize: false, supports_nvme_format: false,
            supports_scsi_sanitize: false, hpa_present: false, dco_present: false,
            media_class: "virtual".into(), sysfs_path: String::new(), driver: String::new(),
        };
        let media = MediaDescriptor {
            media_class: "virtual".into(), media_subclass: "virtual".into(),
            recommends_clear: true, recommends_purge: false, recommends_destroy: false,
            purge_method: PurgeMethod::None,
            overwrite_recommended_after_purge: false,
            rationale: "test".into(),
        };
        let method = zero();
        let mut r = AuditRecord::new(&dev, &media, &method, "SHA-256",
            vec!["ChaCha20 (CSPRNG)".into()],
            "deadbeef".repeat(8));
        r.result = "success".into();
        r.duration_sec = 1.234;
        r.avg_bandwidth_mbps = 100.5;
        r.bytes_written = 1048576;
        r.bytes_verified = 1048576;
        r.final_verify = Some(scuttle_audit::VerifyResultJson {
            level: "final_pass".into(), pass: -1, ok: true,
            failed_ranges_count: 0,
            hash_hex: Some("ab".repeat(32)),
            stats: None,
        });
        r
    }

    #[test]
    fn render_produces_valid_pdf() {
        let r = fake_record();
        let mut buf = Vec::new();
        render(&r, &mut buf).unwrap();
        // Header check (binary-safe): "%PDF-"
        assert_eq!(&buf[..5], b"%PDF-", "PDF must start with %PDF- header");
        // Trailer check: "%%EOF\n"
        assert_eq!(&buf[buf.len() - 6..], b"%%EOF\n", "PDF must end with %%EOF marker");
        // Sanity check that some text content is in the PDF. The PDF body is
        // mostly ASCII but contains binary in the comment line, so we search
        // byte-wise instead of as UTF-8.
        assert!(buf.windows(b"Scuttle Disk Erasure Certificate".len())
            .any(|w| w == b"Scuttle Disk Erasure Certificate"));
        assert!(buf.windows(b"TestLoop".len()).any(|w| w == b"TestLoop"));
        assert!(buf.windows(b"SUCCESS".len()).any(|w| w == b"SUCCESS"));
    }

    #[test]
    fn render_to_file_writes_file() {
        let r = fake_record();
        let path = std::env::temp_dir().join(format!("scuttle-pdf-test-{}.pdf",
            uuid::Uuid::new_v4()));
        render_to_file(&r, &path).unwrap();
        let bytes = std::fs::read(&path).unwrap();
        assert!(bytes.len() > 1000, "PDF should be at least 1 KiB");
        assert_eq!(&bytes[..5], b"%PDF-");
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn duplex_adds_a_blank_page_and_tag_is_printed() {
        let r = fake_record();
        let mut one = Vec::new();
        render(&r, &mut one).unwrap();
        let mut two = Vec::new();
        let opts = PdfOptions { host_tag: Some("machine-id abc123".into()), duplex: true };
        render_with(&r, &opts, &mut two).unwrap();
        let one = String::from_utf8_lossy(&one);
        let two = String::from_utf8_lossy(&two);
        assert!(one.contains("/Count 1"));
        assert!(two.contains("/Count 2"));
        assert!(two.contains("machine-id abc123"));
    }

    #[test]
    fn pdf_escape_handles_special_chars() {
        let mut out = Vec::new();
        pdf_escape_into(&mut out, "Hello (world) \\ test");
        assert_eq!(std::str::from_utf8(&out).unwrap(), "Hello \\(world\\) \\\\ test");
    }
}
