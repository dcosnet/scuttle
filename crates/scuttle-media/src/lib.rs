//! Layer 2 - Media Intelligence
//!
//! Take a device descriptor and produce a `MediaDescriptor` that classifies the
//! device along the axes that matter for sanitization, and recommends a NIST
//! SP 800-88 class (Clear / Purge / Destroy). See `docs/MANIFEST.md` §5 Layer 2.

use scuttle_devices::{Bus, NwipeDevice};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum MediaError {
    #[error("device has zero size; refusing to classify")]
    ZeroSize,
}

/// NIST SP 800-88 Rev.1 sanitization class.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum NistClass {
    /// Logical sanitization (overwrite, trim).
    Clear,
    /// Firmware-level (SE, Sanitize, Crypto Erase).
    Purge,
    /// Physical destruction (out of scope for execution; framework only emits
    /// a pre-destruction certificate).
    Destroy,
}

impl NistClass {
    pub fn as_str(&self) -> &'static str {
        match self {
            NistClass::Clear => "Clear",
            NistClass::Purge => "Purge",
            NistClass::Destroy => "Destroy",
        }
    }
}

/// Firmware-level purge method, dispatched by Layer 9 (scuttle-firmware).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PurgeMethod {
    None,
    AtaSecureErase,
    AtaSecureEraseEnhanced,
    NvmeSanitizeCrypto,
    NvmeSanitizeBlock,
    NvmeSanitizeOverwrite,
    ScsiSanitize,
    PmemCryptoErase,
    /// eMMC SANITIZE (JEDEC eMMC 4.5+), via mmc-utils.
    MmcSanitize,
}

/// Zoned model reported by the kernel: "none", "host-aware" or
/// "host-managed". Drive-managed SMR drives report "none".
pub fn zoned_model(dev: &NwipeDevice) -> String {
    if dev.sysfs_path.is_empty() {
        return "none".into();
    }
    std::fs::read_to_string(format!("{}/queue/zoned", dev.sysfs_path))
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|_| "none".into())
}

/// The output of Layer 2 — a classification + NIST recommendation.
#[derive(Debug, Clone)]
pub struct MediaDescriptor {
    pub media_class: String,         // "hdd_cmr", "ssd_nvme", ...
    pub media_subclass: String,      // "cmr", "smr_host_managed", ...
    pub recommends_clear: bool,
    pub recommends_purge: bool,
    pub recommends_destroy: bool,
    pub purge_method: PurgeMethod,
    pub overwrite_recommended_after_purge: bool,
    pub rationale: String,
}

impl MediaDescriptor {
    pub fn primary_nist_class(&self) -> NistClass {
        if self.recommends_purge { NistClass::Purge }
        else if self.recommends_clear { NistClass::Clear }
        else { NistClass::Destroy }
    }
}

/// Classify a device into a `MediaDescriptor`.
pub fn classify(dev: &NwipeDevice) -> Result<MediaDescriptor, MediaError> {
    if dev.size_bytes == 0 {
        return Err(MediaError::ZeroSize);
    }

    // Build media_class + subclass + recommendation from device signals.
    let (media_class, media_subclass, recommends_clear, recommends_purge,
         purge_method, overwrite_after, rationale) = match dev.bus {

        // NVMe SSDs: recommend Purge (sanitize/crypto-erase) + 1 overwrite pass.
        Bus::Nvme => (
            "ssd_nvme".into(), "nvme".into(),
            true, true,
            if dev.supports_nvme_sanitize { PurgeMethod::NvmeSanitizeCrypto } else { PurgeMethod::None },
            true,
            format!(
                "NVMe SSD at {}: flash storage. NIST SP 800-88 Purge via NVMe Sanitize \
                 (crypto-erase) is recommended because firmware-level erase covers \
                 over-provisioned and discarded blocks that host writes cannot reach. \
                 A subsequent overwrite pass is belt-and-braces for verifiability.",
                dev.path,
            ),
        ),

        // SATA/SAS/USB — split on rotational:
        Bus::Sata | Bus::Sas | Bus::Usb if !dev.rotational => {
            let pm = if dev.supports_ata_se_enhanced { PurgeMethod::AtaSecureEraseEnhanced }
                     else if dev.supports_ata_se { PurgeMethod::AtaSecureErase }
                     else { PurgeMethod::None };
            (
                format!("ssd_{}", dev.bus.as_str()), "flash".into(),
                true, dev.supports_ata_se || dev.supports_ata_se_enhanced,
                pm, true,
                format!(
                    "Flash SSD at {} ({}). {}Secure Erase is supported; NIST Purge is preferred \
                     over host overwrite because firmware-level erase reaches spare blocks.",
                    dev.path, dev.bus.as_str(),
                    if dev.supports_ata_se_enhanced { "Enhanced ATA " }
                    else if dev.supports_ata_se { "ATA " } else { "No " },
                ),
            )
        },

        Bus::Sata | Bus::Sas | Bus::Usb if dev.rotational => {
            let zoned = zoned_model(dev);
            let (class, sub, note) = match zoned.as_str() {
                "host-managed" => ("hdd_smr", "smr_host_managed",
                    "Host-managed SMR: every pass resets the zones and then writes them \
                     sequentially with direct I/O."),
                "host-aware" => ("hdd_smr", "smr_host_aware",
                    "Host-aware SMR: accepts ordinary overwrites."),
                _ => ("hdd_cmr", "cmr",
                    "No host-visible zones (CMR, or drive-managed SMR, which accepts \
                     ordinary overwrites)."),
            };
            (
                class.into(), sub.into(),
                true, false, PurgeMethod::None, false,
                format!(
                    "Rotational HDD at {} ({}). Overwrite (NIST Clear) is sufficient for \
                     sanitization; no firmware purge command is required. {note}",
                    dev.path, dev.bus.as_str(),
                ),
            )
        }

        // SATA/SAS/USB with no rotational signal — assume flash.
        Bus::Sata | Bus::Sas | Bus::Usb => (
            "ssd_unknown".into(), "flash".into(),
            true, false, PurgeMethod::None, true,
            format!(
                "Storage at {} ({}); rotational flag not available. Treating as flash; \
                 NIST Clear via overwrite is the conservative default.",
                dev.path, dev.bus.as_str(),
            ),
        ),

        // eMMC: SANITIZE purges unmapped blocks; overwrite first, sanitize after.
        Bus::Mmc => (
            "mmc".into(), "embedded_flash".into(),
            true, false, PurgeMethod::MmcSanitize, true,
            format!(
                "Embedded flash at {} (mmc). Overwrite is the Clear; eMMC SANITIZE \
                 (mmc-utils) also purges blocks the card has unmapped, when the card \
                 supports it.",
                dev.path,
            ),
        ),
        // SD / UFS: no host-side sanitize scuttle can drive; overwrite is the Clear.
        Bus::Sd | Bus::Ufs => (
            format!("{}", dev.bus.as_str()), "embedded_flash".into(),
            true, false, PurgeMethod::None, true,
            format!(
                "Embedded flash at {} ({}). Overwrite is the Clear. SD cards have no \
                 sanitize command, and UFS purge needs the vendor's device-management \
                 tool; for Purge-level assurance destroy the card.",
                dev.path, dev.bus.as_str(),
            ),
        ),

        // Persistent memory (PMEM, NVDIMM-N/P/B) — Crypto Erase if available.
        Bus::Pmem => (
            "pmem".into(), "nvdimm".into(),
            true, false, PurgeMethod::PmemCryptoErase, true,
            format!(
                "Persistent memory at {}. Crypto-erase the namespace key, then \
                 overwrite the namespace, per NIST SP 800-88 Purge guidance for PMEM.",
                dev.path,
            ),
        ),

        // Loop, md, dm, virtio, virtual — Clear via overwrite.
        Bus::Loop | Bus::Md | Bus::Dm | Bus::Virtio | Bus::Virtual | Bus::Unknown => (
            "virtual".into(), "virtual".into(),
            true, false, PurgeMethod::None, false,
            format!(
                "Virtual / software block device at {}. NIST Clear via host overwrite \
                 is sufficient; no firmware purge applies.",
                dev.path,
            ),
        ),
    };

    let recommends_destroy = false; // physical destruction is operator-driven, never auto

    Ok(MediaDescriptor {
        media_class,
        media_subclass,
        recommends_clear,
        recommends_purge,
        recommends_destroy,
        purge_method,
        overwrite_recommended_after_purge: overwrite_after,
        rationale,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use scuttle_devices::NwipeDevice;

    fn fake_dev(bus: Bus, rotational: bool, size: u64) -> NwipeDevice {
        NwipeDevice {
            path: format!("/dev/fake-{}", bus.as_str()),
            model: "Fake".into(), serial: "SN".into(), wwn: String::new(),
            firmware_rev: String::new(), bus, size_bytes: size,
            logical_block_size: 512, physical_block_size: 512,
            rotational, removable: false,
            smart_health_ok: None, wear_level_pct: None,
            supports_ata_se: false, supports_ata_se_enhanced: false,
            supports_nvme_sanitize: true, supports_nvme_format: true,
            supports_scsi_sanitize: false,
            hpa_present: false, dco_present: false,
            media_class: String::new(), sysfs_path: String::new(),
            driver: String::new(),
        }
    }

    #[test]
    fn nvme_purge_recommended() {
        let d = fake_dev(Bus::Nvme, false, 1024 * 1024 * 1024);
        let m = classify(&d).unwrap();
        assert!(m.recommends_purge);
        assert_eq!(m.purge_method, PurgeMethod::NvmeSanitizeCrypto);
        assert!(
            m.rationale.to_lowercase().contains("sanitize"),
            "rationale must mention sanitize (case-insensitive): {}",
            m.rationale,
        );
    }

    #[test]
    fn hdd_clear_recommended() {
        let d = fake_dev(Bus::Sata, true, 1024 * 1024 * 1024);
        let m = classify(&d).unwrap();
        assert!(m.recommends_clear);
        assert!(!m.recommends_purge);
        assert_eq!(m.primary_nist_class(), NistClass::Clear);
    }

    #[test]
    fn zero_size_refused() {
        let d = fake_dev(Bus::Loop, false, 0);
        assert!(classify(&d).is_err());
    }
}
