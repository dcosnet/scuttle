//! Layer 4 — Policy Engine
//!
//! Per `docs/MANIFEST.md` §4.1, a policy is a function from
//! (media descriptor, operator intent) to (sequence of operations). Policies
//! are the only place where storage-class knowledge lives.
//!
//! A policy registry with a small set of built-in policies
//! covering the most common media classes (HDD overwrite, SSD purge+overwrite,
//! NVMe sanitize+overwrite, PMEM crypto-erase, virtual/loop overwrite,
//! freespace overwrite). The policy engine is invoked by the CLI when the
//! operator selects a Modern profile: the profile's `policy_map` is
//! consulted against the device's media class, and the matching policy
//! produces a `WipePlan` (a sequence of `PassSpec`s + verification level +
//! certificate format).

use std::sync::Arc;
use thiserror::Error;

use scuttle_devices::NwipeDevice;
use scuttle_media::{MediaDescriptor, NistClass};
use scuttle_methods::MethodSpec;
use scuttle_prng::PrngProvider;

#[derive(Debug, Error)]
pub enum PolicyError {
    #[error("policy '{0}' is not registered")]
    NotRegistered(String),
    #[error("media class '{0}' has no matching policy in this profile")]
    NoPolicyForMediaClass(String),
    #[error("policy requires firmware purge but device does not support it: {0}")]
    PurgeUnsupported(String),
}

/// Operator intent — high-level statement of what the operator wants to
/// achieve. The policy engine uses this to adjust the wipe plan.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum OperatorIntent {
    /// Quick clear — minimum work to satisfy "Clear" class.
    QuickClear,
    /// Modern random — single PRNG pass with a modern CSPRNG.
    ModernRandom,
    /// NIST Clear — overwrite + spot verification.
    NistClear,
    /// NIST Purge — firmware-level erase + overwrite belt-and-braces.
    NistPurge,
    /// Enterprise — multi-pass with full verification + Merkle root.
    Enterprise,
    /// Paranoid — multi-pass, multi-algorithm, full statistical verification.
    Paranoid,
    /// Research — configurable; default to NIST Clear + statistics.
    Research,
    /// Forensic — chain-of-custody, multi-pass, final zero, full verify.
    Forensic,
    /// Government — FIPS-mode, per-policy, every-pass verify.
    Government,
    /// Air Gap — offline, multi-pass, every-pass verify.
    AirGap,
    /// Custom — operator-defined; policy engine treats it as NIST Clear.
    Custom,
}

impl OperatorIntent {
    pub fn as_str(&self) -> &'static str {
        match self {
            OperatorIntent::QuickClear    => "quick_clear",
            OperatorIntent::ModernRandom  => "modern_random",
            OperatorIntent::NistClear     => "nist_clear",
            OperatorIntent::NistPurge     => "nist_purge",
            OperatorIntent::Enterprise    => "enterprise",
            OperatorIntent::Paranoid      => "paranoid",
            OperatorIntent::Research      => "research",
            OperatorIntent::Forensic      => "forensic",
            OperatorIntent::Government    => "government",
            OperatorIntent::AirGap        => "air_gap",
            OperatorIntent::Custom        => "custom",
        }
    }

    pub fn from_str(s: &str) -> Option<Self> {
        Some(match s.to_ascii_lowercase().as_str() {
            "quick_clear" | "quick-clear" | "quickclear" => OperatorIntent::QuickClear,
            "modern_random" | "modern-random" | "modernrandom" => OperatorIntent::ModernRandom,
            "nist_clear" | "nist-clear" | "nistclear" => OperatorIntent::NistClear,
            "nist_purge" | "nist-purge" | "nistpurge" => OperatorIntent::NistPurge,
            "enterprise" => OperatorIntent::Enterprise,
            "paranoid" => OperatorIntent::Paranoid,
            "research" => OperatorIntent::Research,
            "forensic" => OperatorIntent::Forensic,
            "government" => OperatorIntent::Government,
            "air_gap" | "air-gap" | "airgap" => OperatorIntent::AirGap,
            "custom" => OperatorIntent::Custom,
            _ => return None,
        })
    }

    /// The default NIST class for this intent.
    pub fn default_nist_class(&self) -> NistClass {
        match self {
            OperatorIntent::QuickClear | OperatorIntent::ModernRandom |
            OperatorIntent::NistClear | OperatorIntent::Research |
            OperatorIntent::Custom => NistClass::Clear,
            OperatorIntent::NistPurge | OperatorIntent::Enterprise |
            OperatorIntent::Paranoid | OperatorIntent::Forensic |
            OperatorIntent::Government | OperatorIntent::AirGap => NistClass::Purge,
        }
    }
}

/// A resolved wipe plan: the sequence of passes plus verification / cert
/// settings. The wipe engine consumes this directly.
#[derive(Clone, Debug)]
pub struct WipePlan {
    pub method: MethodSpec,
    pub rounds: u32,
    pub verify: String,         // "none" | "final" | "every"
    pub certificate: String,    // "none" | "json" | "pdf" | "both"
    pub noblank: bool,
    pub nist_class: NistClass,
    pub rationale: String,
    /// Optional firmware erase step to run BEFORE the overwrite passes.
    /// If set, the wipe engine invokes `scuttle_firmware::run_firmware_erase`
    /// before running `method`.
    pub firmware_erase: Option<scuttle_media::PurgeMethod>,
}

/// A policy is a function that takes (device, media, intent, prng) and
/// produces a WipePlan (or an error).
pub type PolicyFn = Arc<dyn Fn(&NwipeDevice, &MediaDescriptor, OperatorIntent, Arc<dyn PrngProvider>) -> Result<WipePlan, PolicyError> + Send + Sync>;

/// The policy registry. Maps media-class names to policy functions.
pub struct PolicyRegistry {
    policies: Vec<(String, PolicyFn)>,
}

impl Default for PolicyRegistry {
    fn default() -> Self {
        let mut r = Self { policies: Vec::new() };
        r.register("hdd_cmr",         Arc::new(policy_hdd_overwrite));
        // SMR: same plan; the wipe engine handles zones on host-managed drives.
        r.register("hdd_smr",         Arc::new(policy_hdd_overwrite));
        r.register("ssd_sata",        Arc::new(policy_ssd_purge_then_overwrite));
        r.register("ssd_sas",         Arc::new(policy_ssd_purge_then_overwrite));
        r.register("ssd_usb",         Arc::new(policy_ssd_purge_then_overwrite));
        r.register("ssd_nvme",        Arc::new(policy_nvme_sanitize_then_overwrite));
        r.register("pmem",            Arc::new(policy_pmem_crypto_erase));
        r.register("mmc",             Arc::new(policy_embedded_flash_overwrite));
        r.register("sd",              Arc::new(policy_embedded_flash_overwrite));
        r.register("ufs",             Arc::new(policy_embedded_flash_overwrite));
        r.register("virtual",         Arc::new(policy_virtual_overwrite));
        r.register("loop",            Arc::new(policy_virtual_overwrite));
        r.register("md",              Arc::new(policy_virtual_overwrite));
        r.register("dm",              Arc::new(policy_virtual_overwrite));
        r.register("virtio",          Arc::new(policy_virtual_overwrite));
        r.register("freespace_ext4",  Arc::new(policy_freespace_overwrite));
        r.register("freespace_xfs",   Arc::new(policy_freespace_overwrite));
        r.register("freespace_btrfs", Arc::new(policy_freespace_overwrite));
        r.register("freespace_tmpfs", Arc::new(policy_freespace_overwrite));
        r
    }
}

impl PolicyRegistry {
    pub fn new() -> Self { Self::default() }

    pub fn register(&mut self, media_class: impl Into<String>, policy: PolicyFn) {
        self.policies.push((media_class.into(), policy));
    }

    /// Resolve a policy by media class. Longest-prefix match: if the device's
    /// media_class is `freespace_ext4`, both `freespace_ext4` and
    /// `freespace_*` could match; we pick the exact match first, then any
    /// prefix match.
    pub fn resolve(&self, media_class: &str) -> Option<&PolicyFn> {
        // Exact match first.
        for (mc, p) in &self.policies {
            if mc == media_class { return Some(p); }
        }
        // Prefix match: `freespace_*` style.
        let prefix = media_class.split('_').next().unwrap_or("");
        for (mc, p) in &self.policies {
            if mc.starts_with(prefix) { return Some(p); }
        }
        None
    }

    /// Build a wipe plan for a device.
    pub fn plan(
    &self,
    device: &NwipeDevice,
    media: &MediaDescriptor,
    intent: OperatorIntent,
    prng: Arc<dyn PrngProvider>,
    ) -> Result<WipePlan, PolicyError> {
        let policy = self.resolve(&media.media_class)
            .ok_or_else(|| PolicyError::NoPolicyForMediaClass(media.media_class.clone()))?;
        policy(device, media, intent, prng)
    }
}

// ---------------------------------------------------------------------------
// Built-in policies
// ---------------------------------------------------------------------------

fn policy_hdd_overwrite(
    _dev: &NwipeDevice,
    media: &MediaDescriptor,
    intent: OperatorIntent,
    prng: Arc<dyn PrngProvider>,
) -> Result<WipePlan, PolicyError> {
    let (method, rounds, verify, cert, noblank, rationale) = match intent {
        OperatorIntent::QuickClear => (
            scuttle_methods::zero(), 1, "final", "json", false,
            "HDD Quick Clear: single-pass zero overwrite. Sufficient for non-sensitive media.".into(),
        ),
        OperatorIntent::ModernRandom => (
            scuttle_methods::random(prng), 1, "final", "json", false,
            "HDD Modern Random: single-pass PRNG stream with a modern CSPRNG.".into(),
        ),
        OperatorIntent::NistClear | OperatorIntent::Research | OperatorIntent::Custom => (
            scuttle_methods::random(prng), 1, "final", "json", false,
            "HDD NIST Clear: single-pass PRNG stream + final-pass verify. Satisfies NIST SP 800-88 Clear.".into(),
        ),
        OperatorIntent::NistPurge | OperatorIntent::Enterprise | OperatorIntent::Forensic
        | OperatorIntent::Government | OperatorIntent::AirGap => (
            // HDDs don't have a firmware purge; use DoD 5220.22-M 7-pass as
            // a belt-and-braces multi-pass.
            scuttle_methods::dod_522022m(prng), 1, "every", "both", false,
            "HDD multi-pass (DoD 5220.22-M 7-pass + every-pass verify). HDDs have no firmware purge; multi-pass overwrite is the strongest option.".into(),
        ),
        OperatorIntent::Paranoid => (
            scuttle_methods::gutmann(prng), 1, "every", "both", false,
            "HDD Paranoid: 35-pass Gutmann + every-pass verify. Maximum belt-and-braces for adversary-rich environments.".into(),
        ),
    };
    Ok(WipePlan {
        method, rounds, verify: verify.into(), certificate: cert.into(),
        noblank, nist_class: media.primary_nist_class(), rationale,
        firmware_erase: None,
    })
}

fn policy_ssd_purge_then_overwrite(
    dev: &NwipeDevice,
    media: &MediaDescriptor,
    intent: OperatorIntent,
    prng: Arc<dyn PrngProvider>,
) -> Result<WipePlan, PolicyError> {
    // If the device supports ATA SE, prefer it (Purge). Otherwise uses
    // to overwrite-only (Clear).
    let supports_purge = dev.supports_ata_se || dev.supports_ata_se_enhanced;
    let firmware_erase = if supports_purge {
        Some(if dev.supports_ata_se_enhanced {
            scuttle_media::PurgeMethod::AtaSecureEraseEnhanced
        } else {
            scuttle_media::PurgeMethod::AtaSecureErase
        })
    } else { None };
    let (method, rounds, verify, cert, noblank, rationale) = match intent {
        OperatorIntent::QuickClear => (
            scuttle_methods::zero(), 1, "final", "json", false,
            "SSD Quick Clear: single-pass zero overwrite. Not a firmware Purge; overwrites user-addressable blocks only.".into(),
        ),
        OperatorIntent::ModernRandom => (
            scuttle_methods::random(prng), 1, "final", "json", false,
            "SSD Modern Random: single-pass PRNG stream.".into(),
        ),
        OperatorIntent::NistClear | OperatorIntent::Research | OperatorIntent::Custom => (
            scuttle_methods::random(prng), 1, "final", "json", false,
            "SSD NIST Clear: single-pass PRNG stream + final verify.".into(),
        ),
        OperatorIntent::NistPurge | OperatorIntent::Enterprise | OperatorIntent::Forensic
        | OperatorIntent::Government | OperatorIntent::AirGap | OperatorIntent::Paranoid => {
            if supports_purge {
                // Firmware ATA SE + 7-pass DoD overwrite (belt-and-braces).
                (scuttle_methods::dod_522022m(prng), 1, "every", "both", false,
                 format!("SSD Purge+Overwrite: firmware ATA {}Secure Erase (Layer 9) followed by 7-pass DoD overwrite as belt-and-braces.",
                    if dev.supports_ata_se_enhanced { "Enhanced " } else { "" }))
            } else {
                // No firmware Purge available; do multi-pass overwrite.
                (scuttle_methods::dod_522022m(prng), 1, "every", "both", false,
                 "SSD multi-pass (DoD 5220.22-M 7-pass): device does not report ATA SE support; overwrite is the best available option.".into())
            }
        }
    };
    Ok(WipePlan {
        method, rounds, verify: verify.into(), certificate: cert.into(),
        noblank, nist_class: media.primary_nist_class(), rationale,
        firmware_erase,
    })
}

fn policy_nvme_sanitize_then_overwrite(
    dev: &NwipeDevice,
    media: &MediaDescriptor,
    intent: OperatorIntent,
    prng: Arc<dyn PrngProvider>,
) -> Result<WipePlan, PolicyError> {
    let supports_sanitize = dev.supports_nvme_sanitize;
    let firmware_erase = if supports_sanitize {
        Some(scuttle_media::PurgeMethod::NvmeSanitizeCrypto)
    } else { None };
    let (method, rounds, verify, cert, noblank, rationale) = match intent {
        OperatorIntent::QuickClear => (
            scuttle_methods::zero(), 1, "final", "json", false,
            "NVMe Quick Clear: single-pass zero overwrite.".into(),
        ),
        OperatorIntent::ModernRandom => (
            scuttle_methods::random(prng), 1, "final", "json", false,
            "NVMe Modern Random: single-pass PRNG stream.".into(),
        ),
        OperatorIntent::NistClear | OperatorIntent::Research | OperatorIntent::Custom => (
            scuttle_methods::random(prng), 1, "final", "json", false,
            "NVMe NIST Clear: single-pass PRNG stream + final verify.".into(),
        ),
        OperatorIntent::NistPurge | OperatorIntent::Enterprise | OperatorIntent::Forensic
        | OperatorIntent::Government | OperatorIntent::AirGap | OperatorIntent::Paranoid => {
            if supports_sanitize {
                (scuttle_methods::dod_522022m(prng), 1, "every", "both", false,
                 "NVMe Sanitize+Overwrite: firmware NVMe Sanitize (crypto-erase, Layer 9) followed by 7-pass DoD overwrite as belt-and-braces.".into())
            } else {
                (scuttle_methods::dod_522022m(prng), 1, "every", "both", false,
                 "NVMe multi-pass (DoD 5220.22-M 7-pass): device does not report NVMe Sanitize support.".into())
            }
        }
    };
    Ok(WipePlan {
        method, rounds, verify: verify.into(), certificate: cert.into(),
        noblank, nist_class: media.primary_nist_class(), rationale,
        firmware_erase,
    })
}

fn policy_pmem_crypto_erase(
    _dev: &NwipeDevice,
    media: &MediaDescriptor,
    intent: OperatorIntent,
    prng: Arc<dyn PrngProvider>,
) -> Result<WipePlan, PolicyError> {
    // Crypto-erase the DIMMs (ndctl) first, then overwrite the namespace.
    let firmware_erase = Some(scuttle_media::PurgeMethod::PmemCryptoErase);
    let (method, rounds, verify, cert, noblank, rationale) = match intent {
        OperatorIntent::QuickClear | OperatorIntent::ModernRandom => (
            scuttle_methods::random(prng), 1, "final", "json", false,
            "PMEM: ndctl crypto erase, then a single-pass PRNG stream overwrite.".into(),
        ),
        _ => (
            scuttle_methods::dod_522022m(prng), 1, "every", "both", false,
            "PMEM: ndctl crypto erase, then DoD 5220.22-M 7-pass + every-pass verify.".into(),
        ),
    };
    Ok(WipePlan {
        method, rounds, verify: verify.into(), certificate: cert.into(),
        noblank, nist_class: media.primary_nist_class(), rationale,
        firmware_erase,
    })
}

fn policy_embedded_flash_overwrite(
    _dev: &NwipeDevice,
    media: &MediaDescriptor,
    intent: OperatorIntent,
    prng: Arc<dyn PrngProvider>,
) -> Result<WipePlan, PolicyError> {
    let (method, rounds, verify, cert, noblank, rationale) = match intent {
        OperatorIntent::QuickClear | OperatorIntent::ModernRandom => (
            scuttle_methods::random(prng), 1, "final", "json", false,
            "Embedded flash overwrite: single-pass PRNG stream.".into(),
        ),
        _ => (
            scuttle_methods::dod_522022m(prng), 1, "every", "both", false,
            "Embedded flash multi-pass (DoD 7-pass + every-pass verify).".into(),
        ),
    };
    Ok(WipePlan {
        method, rounds, verify: verify.into(), certificate: cert.into(),
        noblank, nist_class: media.primary_nist_class(), rationale,
        // eMMC SANITIZE (when the media offers it) for every intent beyond a
        // quick clear; it purges blocks the overwrite cannot reach.
        firmware_erase: match (media.purge_method, intent) {
            (_, OperatorIntent::QuickClear | OperatorIntent::ModernRandom) => None,
            (scuttle_media::PurgeMethod::MmcSanitize, _) => Some(scuttle_media::PurgeMethod::MmcSanitize),
            _ => None,
        },
    })
}

fn policy_virtual_overwrite(
    _dev: &NwipeDevice,
    _media: &MediaDescriptor,
    intent: OperatorIntent,
    prng: Arc<dyn PrngProvider>,
) -> Result<WipePlan, PolicyError> {
    let (method, rounds, verify, cert, noblank, rationale) = match intent {
        OperatorIntent::QuickClear => (
            scuttle_methods::zero(), 1, "final", "json", false,
            "Virtual device Quick Clear: single-pass zero overwrite.".into(),
        ),
        OperatorIntent::ModernRandom | OperatorIntent::NistClear
        | OperatorIntent::Research | OperatorIntent::Custom => (
            scuttle_methods::random(prng), 1, "final", "json", false,
            "Virtual device NIST Clear: single-pass PRNG stream.".into(),
        ),
        _ => (
            scuttle_methods::dod_522022m(prng), 1, "every", "both", false,
            "Virtual device multi-pass (DoD 7-pass + every-pass verify).".into(),
        ),
    };
    Ok(WipePlan {
        method, rounds, verify: verify.into(), certificate: cert.into(),
        noblank, nist_class: NistClass::Clear, rationale,
        firmware_erase: None,
    })
}

fn policy_freespace_overwrite(
    _dev: &NwipeDevice,
    _media: &MediaDescriptor,
    intent: OperatorIntent,
    prng: Arc<dyn PrngProvider>,
) -> Result<WipePlan, PolicyError> {
    let (method, rounds, verify, cert, noblank, rationale) = match intent {
        OperatorIntent::QuickClear => (
            scuttle_methods::zero(), 1, "none", "json", false,
            "Freespace Quick Clear: single-pass zero fill.".into(),
        ),
        OperatorIntent::ModernRandom | OperatorIntent::NistClear
        | OperatorIntent::Research | OperatorIntent::Custom => (
            scuttle_methods::random(prng), 1, "none", "json", false,
            "Freespace NIST Clear: single-pass PRNG stream fill.".into(),
        ),
        _ => (
            scuttle_methods::dod_522022m(prng), 1, "none", "both", false,
            "Freespace multi-pass (DoD 7-pass). Each pass re-fills free space and deletes temp files.".into(),
        ),
    };
    Ok(WipePlan {
        method, rounds, verify: verify.into(), certificate: cert.into(),
        noblank, nist_class: NistClass::Clear, rationale,
        firmware_erase: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use scuttle_devices::Bus;
    use scuttle_prng::ChaCha20Prng;

    fn fake_dev(bus: Bus, rotational: bool, size: u64) -> NwipeDevice {
        NwipeDevice {
            path: format!("/dev/fake-{}", bus.as_str()),
            model: "Fake".into(), serial: "SN".into(), wwn: String::new(),
            firmware_rev: String::new(), bus, size_bytes: size,
            logical_block_size: 512, physical_block_size: 512,
            rotational, removable: false,
            smart_health_ok: None, wear_level_pct: None,
            supports_ata_se: false, supports_ata_se_enhanced: false,
            supports_nvme_sanitize: false, supports_nvme_format: false,
            supports_scsi_sanitize: false,
            hpa_present: false, dco_present: false,
            media_class: String::new(), sysfs_path: String::new(),
            driver: String::new(),
        }
    }

    fn fake_media(dev: &NwipeDevice) -> MediaDescriptor {
        scuttle_media::classify(dev).unwrap()
    }

    fn prng() -> Arc<dyn PrngProvider> { Arc::new(ChaCha20Prng) }

    #[test]
    fn registry_resolves_hdd_cmr() {
        let reg = PolicyRegistry::default();
        let dev = fake_dev(Bus::Sata, true, 1024 * 1024 * 1024);
        let media = fake_media(&dev);
        let plan = reg.plan(&dev, &media, OperatorIntent::NistClear, prng()).unwrap();
        assert_eq!(plan.nist_class, NistClass::Clear);
        assert!(plan.rationale.contains("HDD"));
    }

    #[test]
    fn registry_resolves_nvme() {
        let reg = PolicyRegistry::default();
        let dev = fake_dev(Bus::Nvme, false, 1024 * 1024 * 1024);
        let media = fake_media(&dev);
        let plan = reg.plan(&dev, &media, OperatorIntent::NistPurge, prng()).unwrap();
        assert!(plan.rationale.contains("NVMe"));
    }

    #[test]
    fn registry_resolves_virtual() {
        let reg = PolicyRegistry::default();
        let dev = fake_dev(Bus::Loop, false, 1024 * 1024);
        let media = fake_media(&dev);
        let plan = reg.plan(&dev, &media, OperatorIntent::QuickClear, prng()).unwrap();
        assert_eq!(plan.nist_class, NistClass::Clear);
        assert!(plan.rationale.contains("Virtual"));
    }

    #[test]
    fn registry_resolves_freespace_via_prefix() {
        let reg = PolicyRegistry::default();
        // Synthetic media_class "freespace_ext4".
        let dev = fake_dev(Bus::Loop, false, 1024 * 1024);
        let mut media = fake_media(&dev);
        media.media_class = "freespace_ext4".into();
        let plan = reg.plan(&dev, &media, OperatorIntent::QuickClear, prng()).unwrap();
        assert!(plan.rationale.contains("Freespace"));
    }

    #[test]
    fn unknown_media_class_returns_error() {
        let reg = PolicyRegistry::default();
        let dev = fake_dev(Bus::Loop, false, 1024 * 1024);
        let mut media = fake_media(&dev);
        media.media_class = "nonexistent_xyz".into();
        let r = reg.plan(&dev, &media, OperatorIntent::NistClear, prng());
        assert!(matches!(r, Err(PolicyError::NoPolicyForMediaClass(_))));
    }

    #[test]
    fn operator_intent_round_trip() {
        for s in &["quick_clear", "nist_purge", "paranoid", "air_gap", "custom"] {
            let intent = OperatorIntent::from_str(s).unwrap();
            assert_eq!(intent.as_str(), *s);
        }
        assert!(OperatorIntent::from_str("nonexistent").is_none());
    }

    #[test]
    fn quick_clear_uses_zero_pass_for_hdd() {
        let reg = PolicyRegistry::default();
        let dev = fake_dev(Bus::Sata, true, 1024 * 1024 * 1024);
        let media = fake_media(&dev);
        let plan = reg.plan(&dev, &media, OperatorIntent::QuickClear, prng()).unwrap();
        assert_eq!(plan.method.label, "Fill With Zeros");
        assert_eq!(plan.rounds, 1);
        assert_eq!(plan.verify, "final");
    }

    #[test]
    fn paranoid_uses_gutmann_for_hdd() {
        let reg = PolicyRegistry::default();
        let dev = fake_dev(Bus::Sata, true, 1024 * 1024 * 1024);
        let media = fake_media(&dev);
        let plan = reg.plan(&dev, &media, OperatorIntent::Paranoid, prng()).unwrap();
        assert_eq!(plan.method.label, "Gutmann Wipe");
        assert_eq!(plan.verify, "every");
        assert_eq!(plan.certificate, "both");
    }

    #[test]
    fn nvme_purge_plan_has_firmware_erase_set() {
        let reg = PolicyRegistry::default();
        let mut dev = fake_dev(Bus::Nvme, false, 1024 * 1024 * 1024);
        dev.supports_nvme_sanitize = true;
        let media = fake_media(&dev);
        let plan = reg.plan(&dev, &media, OperatorIntent::NistPurge, prng()).unwrap();
        assert!(plan.firmware_erase.is_some(), "NVMe Purge plan should have firmware_erase set");
        assert_eq!(plan.firmware_erase, Some(scuttle_media::PurgeMethod::NvmeSanitizeCrypto));
        assert!(plan.rationale.contains("NVMe Sanitize"));
    }

    #[test]
    fn ssd_purge_plan_has_ata_se_when_supported() {
        let reg = PolicyRegistry::default();
        let mut dev = fake_dev(Bus::Sata, false, 1024 * 1024 * 1024);
        dev.supports_ata_se = true;
        let media = fake_media(&dev);
        let plan = reg.plan(&dev, &media, OperatorIntent::NistPurge, prng()).unwrap();
        assert_eq!(plan.firmware_erase, Some(scuttle_media::PurgeMethod::AtaSecureErase));
    }

    #[test]
    fn ssd_purge_plan_has_ata_se_enhanced_when_supported() {
        let reg = PolicyRegistry::default();
        let mut dev = fake_dev(Bus::Sata, false, 1024 * 1024 * 1024);
        dev.supports_ata_se_enhanced = true;
        let media = fake_media(&dev);
        let plan = reg.plan(&dev, &media, OperatorIntent::Paranoid, prng()).unwrap();
        assert_eq!(plan.firmware_erase, Some(scuttle_media::PurgeMethod::AtaSecureEraseEnhanced));
    }

    #[test]
    fn hdd_overwrite_plan_has_no_firmware_erase() {
        let reg = PolicyRegistry::default();
        let dev = fake_dev(Bus::Sata, true, 1024 * 1024 * 1024);
        let media = fake_media(&dev);
        let plan = reg.plan(&dev, &media, OperatorIntent::NistClear, prng()).unwrap();
        assert!(plan.firmware_erase.is_none(), "HDD overwrite plan should NOT have firmware_erase");
    }

    #[test]
    fn ssd_without_ata_se_has_no_firmware_erase() {
        let reg = PolicyRegistry::default();
        let dev = fake_dev(Bus::Sata, false, 1024 * 1024 * 1024);
        // supports_ata_se = false, supports_ata_se_enhanced = false
        let media = fake_media(&dev);
        let plan = reg.plan(&dev, &media, OperatorIntent::NistPurge, prng()).unwrap();
        assert!(plan.firmware_erase.is_none(), "SSD without ATA SE should have no firmware_erase");
    }
}
