//! Legacy and Modern profile catalog.
//!
//! Per `docs/MANIFEST.md`:
//!   * §7.1 — Legacy profiles are named, declarative wrappers around an
//!     existing `MethodSpec`. They bundle the method name, default PRNG, NIST
//!     class, default verify level, default certificate format, and a human-
//!     readable description.
//!   * §4.4 — Modern profiles extend this with a `policy_map` (media class →
//!     policy name) and `constraints` (require_secure_erase_capable,
//!     abort_on_verify_failure, require_signed_certificate, minimum_passes).
//!     The policy engine (in `scuttle-policy`) consumes the `policy_map` to
//!     pick the right policy for a given device.
//!
//! v0.4 scope: both legacy and modern profiles load from the same TOML schema.
//! Legacy profiles have no `policy_map` and no `constraints`; modern profiles
//! have both. The resolver distinguishes them via the presence of
//! `policy_map`.
//!
//! All 20 profiles (9 legacy + 11 modern) are shipped as embedded TOML files
//! so the catalog is always available without filesystem access.

use std::sync::Arc;
use serde::Deserialize;
use thiserror::Error;

use scuttle_methods::{by_name as method_by_name, MethodSpec};
use scuttle_prng::{ChaCha20Prng, PrngProvider};

#[derive(Debug, Error)]
pub enum ProfileError {
    #[error("profile '{0}' is not in the catalog")]
    NotInCatalog(String),
    #[error("TOML parse error in profile '{name}': {source}")]
    Toml { name: String, #[source] source: toml::de::Error },
    #[error("profile '{name}' references unknown method '{method}'")]
    UnknownMethod { name: String, method: String },
    #[error("profile '{name}' references unknown PRNG '{prng}'")]
    UnknownPrng { name: String, prng: String },
}

/// NIST SP 800-88 sanitization class for a profile.
/// Most legacy profiles are "Clear" (overwrite); none of the legacy profiles
/// ship as "Purge" because firmware erase is Layer 9 (v0.6).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum NistClass {
    Clear,
    Purge,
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

/// The TOML schema for a profile (legacy or modern). Modern profiles
/// additionally have `policy_map` and `constraints` sections; legacy
/// profiles omit them.
#[derive(Debug, Clone, Deserialize)]
pub struct ProfileFile {
    pub meta: ProfileMeta,
    pub defaults: ProfileDefaults,
    /// Modern profiles only: maps media class → policy name. The policy
    /// engine resolves the policy name to a function that produces a WipePlan.
    pub policy_map: Option<std::collections::HashMap<String, String>>,
    /// Modern profiles only: constraints that the operator must satisfy.
    pub constraints: Option<ProfileConstraints>,
}

// Backward-compat alias.
pub type LegacyProfileFile = ProfileFile;

#[derive(Debug, Clone, Deserialize)]
pub struct ProfileMeta {
    pub name: String,
    pub version: u32,
    pub description: String,
    pub nist_class: NistClass,
    pub audience: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ProfileDefaults {
    /// Legacy profiles: the method name (e.g. "dod", "gutmann"). Modern
    /// profiles: omitted (the policy engine picks the method based on media
    /// class); if present, it's a hint.
    pub method: Option<String>,
    /// Modern profiles: a pool of PRNG names for round-robin selection.
    /// Legacy profiles: a single PRNG name.
    pub prng: Option<String>,
    pub prng_pool: Option<Vec<String>>,
    pub hash: Option<String>,
    pub rounds: Option<u32>,             // default 1
    pub verify: Option<String>,          // "none" | "final" | "every"; default "final"
    pub certificate: Option<String>,     // "none" | "json" | "pdf" | "both"; default "json"
    pub noblank: Option<bool>,           // default false
    pub report: Option<Vec<String>>,     // report sections to include
}

#[derive(Debug, Clone, Deserialize)]
pub struct ProfileConstraints {
    pub require_secure_erase_capable: Option<bool>,
    pub abort_on_verify_failure:      Option<bool>,
    pub require_signed_certificate:   Option<bool>,
    pub minimum_passes:               Option<u32>,
}

impl Default for ProfileConstraints {
    fn default() -> Self {
        Self {
            require_secure_erase_capable: None,
            abort_on_verify_failure: Some(true),
            require_signed_certificate: None,
            minimum_passes: Some(1),
        }
    }
}

/// A resolved profile — ready to feed into the wipe engine or policy engine.
#[derive(Clone)]
pub struct ResolvedProfile {
    pub name: String,
    pub description: String,
    pub nist_class: NistClass,
    pub audience: String,
    /// For legacy profiles: the resolved MethodSpec. For modern profiles:
    /// `None` (the policy engine produces the WipePlan, which contains a
    /// MethodSpec).
    pub method: Option<MethodSpec>,
    pub prng_pool: Vec<String>,
    pub hash: Option<String>,
    pub rounds: u32,
    pub verify: String,
    pub certificate: String,
    pub noblank: bool,
    pub report: Vec<String>,
    /// Modern profiles only: maps media class → policy name.
    pub policy_map: Option<std::collections::HashMap<String, String>>,
    /// Modern profiles only: constraints.
    pub constraints: ProfileConstraints,
    /// True iff this profile is "modern" (has a policy_map).
    pub is_modern: bool,
}

impl std::fmt::Debug for ResolvedProfile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ResolvedProfile")
            .field("name", &self.name)
            .field("description", &self.description)
            .field("nist_class", &self.nist_class)
            .field("method_label", &self.method.as_ref().map(|m| m.label))
            .field("prng_pool", &self.prng_pool)
            .field("hash", &self.hash)
            .field("rounds", &self.rounds)
            .field("verify", &self.verify)
            .field("certificate", &self.certificate)
            .field("noblank", &self.noblank)
            .field("is_modern", &self.is_modern)
            .field("policy_map_keys", &self.policy_map.as_ref().map(|m| m.len()))
            .finish()
    }
}

/// Resolve a PRNG by name. Returns a default (ChaCha20) if name is None.
fn resolve_prng(name: Option<&str>) -> Result<Arc<dyn PrngProvider>, ProfileError> {
    let prng: Arc<dyn PrngProvider> = match name {
        None => Arc::new(ChaCha20Prng),
        Some(n) => arc_for_prng_name(n)?,
    };
    Ok(prng)
}

/// Build an `Arc<dyn PrngProvider>` from a (case-insensitive) name.
fn arc_for_prng_name(name: &str) -> Result<Arc<dyn PrngProvider>, ProfileError> {
    Ok(match name.to_ascii_lowercase().as_str() {
        // v0.1 legacy PRNGs:
        "chacha20 (csprng)" | "chacha20" => Arc::new(ChaCha20Prng),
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
        other => return Err(ProfileError::UnknownPrng { name: other.into(), prng: other.into() }),
    })
}

/// Load a single profile (legacy or modern) from its TOML text and resolve it.
pub fn load_from_toml(name: &str, toml_text: &str) -> Result<ResolvedProfile, ProfileError> {
    let file: ProfileFile = toml::from_str(toml_text)
        .map_err(|e| ProfileError::Toml { name: name.into(), source: e })?;

    let is_modern = file.policy_map.is_some();

    // Resolve the method (legacy only) or leave None (modern).
    let method: Option<MethodSpec> = if let Some(method_name) = &file.defaults.method {
        let prng_name = file.defaults.prng.as_deref();
        let prng = resolve_prng(prng_name)?;
        Some(method_by_name(method_name, prng)
            .ok_or_else(|| ProfileError::UnknownMethod {
                name: name.into(),
                method: method_name.clone(),
            })?)
    } else {
        None
    };

    // Build the PRNG pool: prng_pool > prng > default.
    let prng_pool: Vec<String> = file.defaults.prng_pool.clone()
        .or_else(|| file.defaults.prng.clone().map(|p| vec![p]))
        .unwrap_or_else(|| vec!["ChaCha20 (CSPRNG)".into()]);

    Ok(ResolvedProfile {
        name: file.meta.name,
        description: file.meta.description,
        nist_class: file.meta.nist_class,
        audience: file.meta.audience,
        method,
        prng_pool,
        hash: file.defaults.hash,
        rounds: file.defaults.rounds.unwrap_or(1),
        verify: file.defaults.verify.clone().unwrap_or_else(|| "final".into()),
        certificate: file.defaults.certificate.clone().unwrap_or_else(|| "json".into()),
        noblank: file.defaults.noblank.unwrap_or(false),
        report: file.defaults.report.unwrap_or_default(),
        policy_map: file.policy_map,
        constraints: file.constraints.unwrap_or_default(),
        is_modern,
    })
}

/// The catalog of embedded profile TOML files (legacy + modern).
/// Names are matched case-insensitively.
pub static PROFILES: &[(&str, &str)] = &[
    // v0.2 legacy profiles (§7.1):
    ("legacy_zero",     include_str!("../../../profiles/legacy_zero.profile.toml")),
    ("legacy_one",      include_str!("../../../profiles/legacy_one.profile.toml")),
    ("legacy_random",   include_str!("../../../profiles/legacy_random.profile.toml")),
    ("legacy_dod",      include_str!("../../../profiles/legacy_dod.profile.toml")),
    ("legacy_gutmann",  include_str!("../../../profiles/legacy_gutmann.profile.toml")),
    ("legacy_rcmp",     include_str!("../../../profiles/legacy_rcmp.profile.toml")),
    ("legacy_hmg",      include_str!("../../../profiles/legacy_hmg.profile.toml")),
    ("legacy_schneier", include_str!("../../../profiles/legacy_schneier.profile.toml")),
    ("legacy_bmb",      include_str!("../../../profiles/legacy_bmb.profile.toml")),
    // v0.4 modern profiles (§7.2):
    ("quick_clear",     include_str!("../../../profiles/quick_clear.profile.toml")),
    ("modern_random",   include_str!("../../../profiles/modern_random.profile.toml")),
    ("nist_clear",      include_str!("../../../profiles/nist_clear.profile.toml")),
    ("nist_purge",      include_str!("../../../profiles/nist_purge.profile.toml")),
    ("enterprise",      include_str!("../../../profiles/enterprise.profile.toml")),
    ("paranoid",        include_str!("../../../profiles/paranoid.profile.toml")),
    ("research",        include_str!("../../../profiles/research.profile.toml")),
    ("forensic",        include_str!("../../../profiles/forensic.profile.toml")),
    ("government",      include_str!("../../../profiles/government.profile.toml")),
    ("air_gap",         include_str!("../../../profiles/air_gap.profile.toml")),
    ("custom",          include_str!("../../../profiles/custom.profile.toml")),
];

/// Backward-compat alias for v0.2 callers.
pub static LEGACY_PROFILES: &[(&str, &str)] = PROFILES;

/// Resolve a profile by name from the embedded catalog.
pub fn by_name(name: &str) -> Result<ResolvedProfile, ProfileError> {
    let key = name.to_ascii_lowercase();
    for (n, toml_text) in PROFILES {
        if n.eq_ignore_ascii_case(&key) {
            return load_from_toml(n, toml_text);
        }
    }
    Err(ProfileError::NotInCatalog(name.into()))
}

/// List all available profile names.
pub fn list() -> Vec<&'static str> {
    PROFILES.iter().map(|(n, _)| *n).collect()
}

/// List only legacy profile names.
pub fn list_legacy() -> Vec<&'static str> {
    PROFILES.iter()
        .filter(|(n, _)| n.starts_with("legacy_"))
        .map(|(n, _)| *n)
        .collect()
}

/// List only modern profile names.
pub fn list_modern() -> Vec<&'static str> {
    PROFILES.iter()
        .filter(|(n, _)| !n.starts_with("legacy_"))
        .map(|(n, _)| *n)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn catalog_loads_all_profiles() {
        for (name, _) in PROFILES {
            let p = by_name(name).unwrap_or_else(|e| panic!("loading {name}: {e}"));
            assert!(!p.description.is_empty(), "{name} description empty");
            assert!(p.rounds >= 1, "{name} rounds < 1");
            assert!(matches!(p.verify.as_str(), "none" | "final" | "every"));
            assert!(matches!(p.certificate.as_str(), "none" | "json" | "pdf" | "both"));
        }
    }

    #[test]
    fn by_name_case_insensitive() {
        assert!(by_name("Legacy_Dod").is_ok());
        assert!(by_name("LEGACY_GUTMANN").is_ok());
        assert!(by_name("legacy_zero").is_ok());
        assert!(by_name("Quick_Clear").is_ok());
        assert!(by_name("AIR_GAP").is_ok());
    }

    #[test]
    fn by_name_unknown_returns_error() {
        let r = by_name("does_not_exist");
        assert!(matches!(r, Err(ProfileError::NotInCatalog(_))));
    }

    #[test]
    fn legacy_zero_resolves_correctly() {
        let p = by_name("legacy_zero").unwrap();
        assert_eq!(p.name, "Legacy Zero");
        assert_eq!(p.nist_class, NistClass::Clear);
        assert_eq!(p.method.as_ref().unwrap().label, "Fill With Zeros");
        assert_eq!(p.rounds, 1);
        assert_eq!(p.verify, "final");
        assert_eq!(p.certificate, "json");
        assert!(!p.noblank);
        assert!(!p.is_modern);
    }

    #[test]
    fn legacy_dod_resolves_correctly() {
        let p = by_name("legacy_dod").unwrap();
        assert_eq!(p.method.as_ref().unwrap().label, "DoD 5220.22-M");
        assert_eq!(p.method.as_ref().unwrap().pass_count(), 7);
        assert_eq!(p.nist_class, NistClass::Clear);
    }

    #[test]
    fn legacy_gutmann_has_35_passes() {
        let p = by_name("legacy_gutmann").unwrap();
        assert_eq!(p.method.as_ref().unwrap().label, "Gutmann Wipe");
        assert_eq!(p.method.as_ref().unwrap().pass_count(), 35);
    }

    #[test]
    fn modern_profiles_have_policy_map() {
        for name in list_modern() {
            let p = by_name(name).unwrap();
            assert!(p.is_modern, "{} should be modern", name);
            assert!(p.policy_map.is_some(), "{} should have policy_map", name);
            assert!(p.constraints.minimum_passes.is_some(), "{} should have minimum_passes", name);
        }
    }

    #[test]
    fn modern_paranoid_resolves_correctly() {
        let p = by_name("paranoid").unwrap();
        assert_eq!(p.name, "Paranoid");
        assert_eq!(p.nist_class, NistClass::Purge);
        assert!(p.is_modern);
        assert!(p.prng_pool.len() >= 1);
        assert_eq!(p.verify, "every");
        assert_eq!(p.certificate, "both");
        assert_eq!(p.constraints.minimum_passes, Some(3));
    }

    #[test]
    fn modern_air_gap_uses_shake256() {
        let p = by_name("air_gap").unwrap();
        assert!(p.prng_pool.iter().any(|n| n.contains("SHAKE256")));
        assert_eq!(p.constraints.minimum_passes, Some(7));
    }

    #[test]
    fn modern_quick_clear_uses_blake3_xof() {
        let p = by_name("quick_clear").unwrap();
        assert!(p.prng_pool.iter().any(|n| n.contains("BLAKE3")));
        assert_eq!(p.nist_class, NistClass::Clear);
    }

    #[test]
    fn list_legacy_and_modern_are_disjoint() {
        let legacy = list_legacy();
        let modern = list_modern();
        let total = list();
        assert_eq!(legacy.len() + modern.len(), total.len());
        for l in &legacy {
            assert!(!modern.contains(l), "{} should not be in both lists", l);
        }
    }
}
