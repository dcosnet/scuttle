//! Layer 1 - Device Discovery Engine
//!
//! Enumerate every block device the kernel can address, classify it, and
//! surface a uniform `NwipeDevice` descriptor to the rest of the framework.
//! See `docs/MANIFEST.md` §5 Layer 1.
//!
//! Linux sysfs + /dev walking. NVMe, eMMC, SD, USB, SATA, SAS, loop, md,
//! dm, virtio and pmem are detected by bus. Enumeration only reads sysfs;
//! the drive queries (SMART, wear level, HPA/DCO, secure-erase / sanitize
//! support) need root and talk to the drive, so they are left at "unknown /
//! unsupported" here and filled in by `scuttle_firmware::probe_capabilities`.

use std::fs;
use std::path::Path;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum DeviceError {
    #[error("I/O error scanning {path}: {source}")]
    Io { path: String, #[source] source: std::io::Error },
    #[error("sysfs entry missing for {0}")]
    MissingSysfs(String),
    #[error("not a block device: {0}")]
    NotBlock(String),
}

/// Device bus type.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Bus {
    Sata, Sas, Usb, Nvme, Mmc, Sd, Ufs, Pmem, Loop, Md, Dm, Virtio, Virtual, Unknown,
}

impl Bus {
    pub fn as_str(&self) -> &'static str {
        match self {
            Bus::Sata => "sata", Bus::Sas => "sas", Bus::Usb => "usb",
            Bus::Nvme => "nvme", Bus::Mmc => "mmc", Bus::Sd => "sd",
            Bus::Ufs => "ufs", Bus::Pmem => "pmem", Bus::Loop => "loop",
            Bus::Md => "md", Bus::Dm => "dm", Bus::Virtio => "virtio",
            Bus::Virtual => "virtual", Bus::Unknown => "unknown",
        }
    }
}

/// Uniform device descriptor — Layer 1's public output.
/// Device descriptor struct.
#[derive(Debug, Clone)]
pub struct NwipeDevice {
    pub path: String,                   // /dev/sda, /dev/nvme0n1, ...
    pub model: String,
    pub serial: String,
    pub wwn: String,
    pub firmware_rev: String,
    pub bus: Bus,
    pub size_bytes: u64,
    pub logical_block_size: u32,
    pub physical_block_size: u32,
    pub rotational: bool,               // true = HDD (spinning)
    pub removable: bool,
    pub smart_health_ok: Option<bool>,  // None = unknown
    pub wear_level_pct: Option<i32>,    // SSD remaining life; None = N/A
    pub supports_ata_se: bool,
    pub supports_ata_se_enhanced: bool,
    pub supports_nvme_sanitize: bool,
    pub supports_nvme_format: bool,
    pub supports_scsi_sanitize: bool,
    pub hpa_present: bool,
    pub dco_present: bool,
    pub media_class: String,            // filled in by Layer 2; here as forward-decl
    pub sysfs_path: String,
    pub driver: String,
}

impl NwipeDevice {
    pub fn short_label(&self) -> String {
        let size = format_size(self.size_bytes);
        let model = if self.model.is_empty() { "(unknown model)".to_string() } else { self.model.clone() };
        let serial = if self.serial.is_empty() { "(no serial)".to_string() } else { self.serial.clone() };
        format!("{} {} [{}] {} {}", self.path, model, self.bus.as_str(), size, serial)
    }
}

/// Format a byte count in human-readable form (binary units).
pub fn format_size(bytes: u64) -> String {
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

/// Enumerate all block devices visible to the kernel.
///
/// Strategy:
///   1. Walk `/sys/block/`.
///   2. For each entry, read its `/sys/block/<name>` attributes.
///   3. Skip partitions (we want whole disks).
///   4. Skip read-only devices (CD/DVD — out of scope).
pub fn enumerate() -> Result<Vec<NwipeDevice>, DeviceError> {
    let mut out = Vec::new();
    let entries = fs::read_dir("/sys/block").map_err(|e| DeviceError::Io {
        path: "/sys/block".into(), source: e,
    })?;
    for ent in entries {
        let ent = ent.map_err(|e| DeviceError::Io {
            path: "/sys/block".into(), source: e,
        })?;
        let name = ent.file_name().to_string_lossy().to_string();
        let dev_path = format!("/dev/{}", name);

        // Skip partitions (they contain '/' or are children of /sys/block/<disk>/<part>).
        // /sys/block only contains whole disks, so we're good.

        let sysfs = format!("/sys/block/{}", name);
        let dev = read_device(&name, &dev_path, &sysfs)?;
        out.push(dev);
    }
    // Sort by path for deterministic output.
    out.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(out)
}

fn read_device(name: &str, dev_path: &str, sysfs: &str) -> Result<NwipeDevice, DeviceError> {
    let read_attr = |attr: &str| -> String {
        let p = format!("{}/device/{}", sysfs, attr);
        fs::read_to_string(&p).unwrap_or_else(|_| {
            // Some attrs sit at /sys/block/<name>/<attr>, not under device/.
            let p2 = format!("{}/{}", sysfs, attr);
            fs::read_to_string(&p2).unwrap_or_default().trim().to_string()
        }).trim().to_string()
    };

    let model = read_attr("model");
    let serial = read_attr("serial");
    let firmware_rev = {
        let f = read_attr("firmware_rev");
        if f.is_empty() { read_attr("rev") } else { f }
    };
    let wwn = read_attr("wwid");
    let driver = read_attr("driver").split('\n').next().unwrap_or("").to_string();

    // size: /sys/block/<name>/size is in 512-byte sectors (per kernel docs).
    let size_sectors: u64 = read_attr("size")
        .parse()
        .unwrap_or(0);
    let size_bytes = size_sectors * 512;

    // Block sizes.
    let logical_block_size: u32 = fs::read_to_string(format!("{}/queue/logical_block_size", sysfs))
        .ok().and_then(|s| s.trim().parse().ok()).unwrap_or(512);
    let physical_block_size: u32 = fs::read_to_string(format!("{}/queue/physical_block_size", sysfs))
        .ok().and_then(|s| s.trim().parse().ok()).unwrap_or(512);
    let rotational: bool = fs::read_to_string(format!("{}/queue/rotational", sysfs))
        .ok().and_then(|s| s.trim().parse::<u32>().ok().map(|v| v == 1))
        .unwrap_or(false);
    let removable: bool = fs::read_to_string(format!("{}/removable", sysfs))
        .ok().and_then(|s| s.trim().parse::<u32>().ok().map(|v| v == 1))
        .unwrap_or(false);
    let read_only: bool = fs::read_to_string(format!("{}/ro", sysfs))
        .ok().and_then(|s| s.trim().parse::<u32>().ok().map(|v| v == 1))
        .unwrap_or(false);
    if read_only { /* we still surface it, but downstream should refuse to wipe */ }

    let bus = classify_bus(name, sysfs);

    Ok(NwipeDevice {
        path: dev_path.to_string(),
        model,
        serial,
        wwn,
        firmware_rev,
        bus,
        size_bytes,
        logical_block_size,
        physical_block_size,
        rotational,
        removable,
        smart_health_ok: None,   // probe_capabilities
        wear_level_pct: None,   // probe_capabilities
        supports_ata_se: false,   // probe_capabilities
        supports_ata_se_enhanced: false,   // probe_capabilities
        supports_nvme_sanitize: false,   // probe_capabilities
        supports_nvme_format: false,   // probe_capabilities
        supports_scsi_sanitize: false,   // probe_capabilities
        hpa_present: false,   // probe_capabilities
        dco_present: false,   // probe_capabilities
        media_class: String::new(),        // filled by Layer 2
        sysfs_path: sysfs.to_string(),
        driver,
    })
}

fn classify_bus(name: &str, sysfs: &str) -> Bus {
    // NVMe: /sys/block/nvme0n1 and /sys/block/nvme*/device points to a PCIe endpoint.
    if name.starts_with("nvme") { return Bus::Nvme; }
    if name.starts_with("mmcblk") { return Bus::Mmc; }
    if name.starts_with("sd") || name.starts_with("sg") {
        // Could be SATA, SAS, or USB. Look at /sys/block/<name>/device/transport
        // or the link target under /sys/devices.
        if let Ok(link) = fs::read_link(format!("{}/device", sysfs)) {
            let s = link.to_string_lossy().to_string();
            if s.contains("usb") { return Bus::Usb; }
            if s.contains("ata") { return Bus::Sata; }
            if s.contains("scsi") || s.contains("sas") || s.contains("isci") { return Bus::Sas; }
            if s.contains("virtio") { return Bus::Virtio; }
        }
        return Bus::Sata; // default for sd*
    }
    if name.starts_with("pmem") { return Bus::Pmem; }
    if name.starts_with("loop") { return Bus::Loop; }
    if name.starts_with("md") { return Bus::Md; }
    if name.starts_with("dm-") { return Bus::Dm; }
    if name.starts_with("vd") { return Bus::Virtio; }
    if name.starts_with("sr") { return Bus::Usb; } // CD-ROM via USB or SATA; either way read-only
    if name.starts_with("rbd") || name.starts_with("nbd") { return Bus::Virtual; }
    Bus::Unknown
}

/// Convenience: open a block device read/write with O_DIRECT optional.
/// Returns the raw fd; caller is responsible for closing.
pub fn open_device_raw(path: &Path, direct: bool) -> std::io::Result<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true).write(true);
    if direct {
        #[cfg(target_os = "linux")]
        opts.custom_flags(libc::O_DIRECT);
    }
    opts.open(path)
}

/// True iff the path is a block device (used by CLI argument validation).
pub fn is_block_device(path: &Path) -> bool {
    use std::os::unix::fs::FileTypeExt;
    fs::metadata(path).map(|m| m.file_type().is_block_device()).unwrap_or(false)
}

/// Describe a wipe target: the `/sys/block` descriptor of a block device,
/// or a synthetic loopback descriptor for a regular file (tests, images).
pub fn describe(path: &Path) -> Result<NwipeDevice, DeviceError> {
    if is_block_device(path) {
        let canon = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
        return enumerate()?
            .into_iter()
            .find(|d| Path::new(&d.path) == path || Path::new(&d.path) == canon)
            .ok_or_else(|| DeviceError::MissingSysfs(path.display().to_string()));
    }
    let meta = fs::metadata(path).map_err(|e| DeviceError::Io { path: path.display().to_string(), source: e })?;
    if !meta.is_file() {
        return Err(DeviceError::NotBlock(path.display().to_string()));
    }
    Ok(NwipeDevice {
        path: path.to_string_lossy().to_string(),
        model: "LoopbackFile".into(), serial: String::new(), wwn: String::new(),
        firmware_rev: String::new(), bus: Bus::Loop,
        size_bytes: meta.len(), logical_block_size: 512, physical_block_size: 512,
        rotational: false, removable: false,
        smart_health_ok: None, wear_level_pct: None,
        supports_ata_se: false, supports_ata_se_enhanced: false,
        supports_nvme_sanitize: false, supports_nvme_format: false,
        supports_scsi_sanitize: false,
        hpa_present: false, dco_present: false,
        media_class: String::new(), sysfs_path: String::new(),
        driver: String::new(),
    })
}

/// If the block device `dev_name` (e.g. "sda") or one of its partitions is
/// mounted or used as swap, return `(source, mount point)`.
pub fn in_use(dev_name: &str) -> Option<(String, String)> {
    if dev_name.is_empty() {
        return None;
    }
    let mut names = vec![dev_name.to_string()];
    if let Ok(rd) = fs::read_dir(format!("/sys/class/block/{dev_name}")) {
        for e in rd.flatten() {
            let n = e.file_name().to_string_lossy().to_string();
            if n.starts_with(dev_name) && e.path().join("partition").exists() {
                names.push(n);
            }
        }
    }
    // Device-mapper / md holders (LVM, LUKS, RAID) also count as in use.
    for n in names.clone() {
        if let Ok(rd) = fs::read_dir(format!("/sys/class/block/{n}/holders")) {
            if let Some(h) = rd.flatten().next() {
                return Some((format!("/dev/{n}"), format!("held by {}", h.file_name().to_string_lossy())));
            }
        }
    }
    let base = |src: &str| -> Option<String> {
        fs::canonicalize(src).ok()
            .and_then(|p| p.file_name().map(|s| s.to_string_lossy().to_string()))
    };
    let mounts = fs::read_to_string("/proc/self/mounts").unwrap_or_default();
    for line in mounts.lines() {
        let mut it = line.split_whitespace();
        let (Some(src), Some(dst)) = (it.next(), it.next()) else { continue };
        if base(src).map(|n| names.contains(&n)).unwrap_or(false) {
            return Some((src.to_string(), dst.to_string()));
        }
    }
    let swaps = fs::read_to_string("/proc/swaps").unwrap_or_default();
    for line in swaps.lines().skip(1) {
        if let Some(src) = line.split_whitespace().next() {
            if base(src).map(|n| names.contains(&n)).unwrap_or(false) {
                return Some((src.to_string(), "swap".into()));
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn describe_regular_file_is_loopback() {
        let p = std::env::temp_dir().join(format!("scuttle-describe-{}", std::process::id()));
        fs::write(&p, vec![0u8; 4096]).unwrap();
        let d = describe(&p).unwrap();
        assert_eq!(d.bus, Bus::Loop);
        assert_eq!(d.size_bytes, 4096);
        fs::remove_file(&p).ok();
    }

    #[test]
    fn in_use_ignores_unknown_device() {
        assert!(in_use("scuttle-no-such-device").is_none());
        assert!(in_use("").is_none());
    }

    #[test]
    fn format_size_known_values() {
        assert_eq!(format_size(0), "0 B");
        assert_eq!(format_size(512), "512 B");
        assert_eq!(format_size(1024), "1.00 KiB");
        assert_eq!(format_size(1024 * 1024 * 1024), "1.00 GiB");
        assert_eq!(format_size(1024u64 * 1024 * 1024 * 1024), "1.00 TiB");
    }

    #[test]
    fn classify_bus_known_prefixes() {
        assert_eq!(classify_bus("nvme0n1", "/sys/block/nvme0n1"), Bus::Nvme);
        assert_eq!(classify_bus("mmcblk0", "/sys/block/mmcblk0"), Bus::Mmc);
        assert_eq!(classify_bus("loop0", "/sys/block/loop0"), Bus::Loop);
        assert_eq!(classify_bus("md0", "/sys/block/md0"), Bus::Md);
        assert_eq!(classify_bus("dm-0", "/sys/block/dm-0"), Bus::Dm);
        assert_eq!(classify_bus("pmem0", "/sys/block/pmem0"), Bus::Pmem);
        assert_eq!(classify_bus("vda", "/sys/block/vda"), Bus::Virtio);
    }
}
