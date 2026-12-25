//! Layer 7 - Audit record signing.
//!
//! Bind a scuttle audit record to an operator identity with a detached
//! signature over its sorted-key JSON (the exact bytes of a JSON
//! certificate written by `scuttle wipe`). Per `docs/MANIFEST.md` §5
//! Layer 7 and §6.4, three signer backends:
//!   * Ed25519, in-process via `ed25519-dalek`.
//!   * OpenPGP, through the system `gpg` (GnuPG 2): a binary detached
//!     signature made with the operator's secret key.
//!   * X.509, through the system `openssl`: a detached DER CMS (PKCS#7)
//!     signature made with the operator's certificate and private key.
//!
//! Every signature is stored hex-encoded in [`SignatureResult`].
//!
//! Key management: scuttle does NOT generate or store private keys. The
//! operator provides a key file (raw 32-byte seed) or a key fingerprint for
//! lookup. This matches the manifest's "Key management — keys are supplied
//! by Layer 18 (HSM/TPM/OpenSSL engine) or loaded from a configured path".

use std::path::Path;
use thiserror::Error;

use ed25519_dalek::{Signer, Verifier, SigningKey, VerifyingKey, Signature};
use scuttle_audit::AuditRecord;

#[derive(Debug, Error)]
pub enum SigningError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("ed25519 error: {0}")]
    Ed25519(String),
    #[error("invalid key length: expected 32, got {0}")]
    InvalidKeyLength(usize),
    #[error("{tool} failed: {detail}")]
    Tool { tool: &'static str, detail: String },
    #[error("bad signature encoding: {0}")]
    Encoding(String),
}

/// Signer backend kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignerKind {
    Ed25519,
    OpenPgp,
    X509,
}

/// A signing result: the signature bytes + algorithm name + key fingerprint.
#[derive(Debug, Clone)]
pub struct SignatureResult {
    pub algorithm: String,         // "ed25519", "openpgp", "x509"
    pub signature_hex: String,
    pub key_fingerprint: String,   // hex SHA-256 of the public key
    pub signed_payload_hash: String, // hex SHA-256 of the sorted-key JSON that was signed
}

/// Load an Ed25519 signing key from a 32-byte seed file.
pub fn load_ed25519_key(path: &Path) -> Result<SigningKey, SigningError> {
    let bytes = std::fs::read(path)?;
    if bytes.len() != 32 {
        return Err(SigningError::InvalidKeyLength(bytes.len()));
    }
    let seed: [u8; 32] = bytes.as_slice().try_into().unwrap();
    Ok(SigningKey::from_bytes(&seed))
}

/// Load an Ed25519 public key from a file holding its raw 32 bytes.
pub fn load_ed25519_public(path: &Path) -> Result<VerifyingKey, SigningError> {
    let bytes = std::fs::read(path)?;
    let arr: [u8; 32] = bytes.as_slice().try_into()
        .map_err(|_| SigningError::InvalidKeyLength(bytes.len()))?;
    VerifyingKey::from_bytes(&arr).map_err(|e| SigningError::Ed25519(e.to_string()))
}

/// Compute the SHA-256 fingerprint of a public key (hex-encoded).
pub fn key_fingerprint(public_key: &VerifyingKey) -> String {
    use sha2::Digest;
    let mut h = sha2::Sha256::new();
    h.update(public_key.to_bytes());
    hex::encode(h.finalize())
}

/// Sign an audit record with Ed25519. Returns the signature + key fingerprint.
pub fn sign_ed25519(record: &AuditRecord, key: &SigningKey) -> Result<SignatureResult, SigningError> {
    let payload = record.to_sorted_json()
        .map_err(|e| SigningError::Ed25519(format!("sorted-key JSON: {e}")))?;
    let signature: Signature = key.sign(payload.as_bytes());
    let verifying = key.verifying_key();
    let fp = key_fingerprint(&verifying);
    use sha2::Digest;
    let mut h = sha2::Sha256::new();
    h.update(payload.as_bytes());
    let payload_hash = hex::encode(h.finalize());
    Ok(SignatureResult {
        algorithm: "ed25519".into(),
        signature_hex: hex::encode(signature.to_bytes()),
        key_fingerprint: fp,
        signed_payload_hash: payload_hash,
    })
}

/// Verify an Ed25519 signature against an audit record, given the verifying key.
pub fn verify_ed25519_with_key(
    record: &AuditRecord,
    sig: &SignatureResult,
    public_key: &VerifyingKey,
) -> Result<bool, SigningError> {
    let payload = record.to_sorted_json()
        .map_err(|e| SigningError::Ed25519(format!("sorted-key JSON: {e}")))?;
    let sig_bytes = hex::decode(&sig.signature_hex)
        .map_err(|e| SigningError::Ed25519(format!("hex decode: {e}")))?;
    if sig_bytes.len() != 64 {
        return Err(SigningError::Ed25519(format!("bad signature length: {}", sig_bytes.len())));
    }
    let sig_arr: [u8; 64] = sig_bytes.as_slice().try_into().unwrap();
    let signature = Signature::from_bytes(&sig_arr);
    Ok(public_key.verify(payload.as_bytes(), &signature).is_ok())
}

/// Generate a new Ed25519 key pair from the OS random source.
pub fn generate_ed25519_keypair() -> (SigningKey, VerifyingKey) {
    use rand::rngs::OsRng;
    let mut csprng = OsRng;
    let signing = SigningKey::generate(&mut csprng);
    let verifying = signing.verifying_key();
    (signing, verifying)
}

/// Generate an Ed25519 key pair and write it as `seed_path` (the raw 32-byte
/// seed, mode 0600, never overwritten) and `seed_path.pub` (the raw 32-byte
/// public key). Returns the public key's fingerprint.
pub fn write_ed25519_keypair(seed_path: &Path) -> Result<(std::path::PathBuf, String), SigningError> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let (sk, vk) = generate_ed25519_keypair();
    let mut pub_path = seed_path.as_os_str().to_owned();
    pub_path.push(".pub");
    let pub_path = std::path::PathBuf::from(pub_path);
    let mut f = std::fs::OpenOptions::new()
        .write(true).create_new(true).mode(0o600)
        .open(seed_path)?;
    f.write_all(&sk.to_bytes())?;
    f.sync_all()?;
    let mut p = std::fs::OpenOptions::new()
        .write(true).create_new(true).mode(0o644)
        .open(&pub_path)?;
    p.write_all(vk.as_bytes())?;
    Ok((pub_path, key_fingerprint(&vk)))
}

/// Signer backend trait.
pub trait SignerBackend: Send + Sync {
    fn kind(&self) -> SignerKind;
    /// Sign arbitrary bytes (a JSON certificate file, for example).
    fn sign_bytes(&self, payload: &[u8]) -> Result<SignatureResult, SigningError>;
    /// Sign the sorted-key JSON of an audit record.
    fn sign(&self, record: &AuditRecord) -> Result<SignatureResult, SigningError> {
        let payload = record.to_sorted_json()
            .map_err(|e| SigningError::Encoding(format!("sorted-key JSON: {e}")))?;
        self.sign_bytes(payload.as_bytes())
    }
}

fn sha256_hex(data: &[u8]) -> String {
    use sha2::Digest;
    hex::encode(sha2::Sha256::digest(data))
}

/// Ed25519 signer backend (implements SignerBackend).
pub struct Ed25519Signer {
    key: SigningKey,
}

impl Ed25519Signer {
    pub fn new(key: SigningKey) -> Self { Self { key } }
}

impl SignerBackend for Ed25519Signer {
    fn kind(&self) -> SignerKind { SignerKind::Ed25519 }
    fn sign_bytes(&self, payload: &[u8]) -> Result<SignatureResult, SigningError> {
        let signature: Signature = self.key.sign(payload);
        Ok(SignatureResult {
            algorithm: "ed25519".into(),
            signature_hex: hex::encode(signature.to_bytes()),
            key_fingerprint: key_fingerprint(&self.key.verifying_key()),
            signed_payload_hash: sha256_hex(payload),
        })
    }
}

/// Verify an Ed25519 signature over raw bytes.
pub fn verify_ed25519_bytes(payload: &[u8], sig: &SignatureResult, public_key: &VerifyingKey)
    -> Result<bool, SigningError>
{
    let bytes = hex::decode(&sig.signature_hex).map_err(|e| SigningError::Encoding(e.to_string()))?;
    let arr: [u8; 64] = bytes.as_slice().try_into()
        .map_err(|_| SigningError::Ed25519(format!("bad signature length: {}", bytes.len())))?;
    Ok(public_key.verify(payload, &Signature::from_bytes(&arr)).is_ok())
}

// ---------------------------------------------------------------------------
// External tools
// ---------------------------------------------------------------------------

/// Run `cmd` with `stdin` fed in and return stdout; a non-zero exit is an error.
fn run_tool(tool: &'static str, cmd: &mut std::process::Command, stdin: &[u8])
    -> Result<Vec<u8>, SigningError>
{
    use std::io::Write;
    use std::process::Stdio;
    let mut child = cmd.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped())
        .spawn()
        .map_err(|e| SigningError::Tool { tool, detail: format!("cannot run: {e}") })?;
    // Feed stdin from a thread so a large payload cannot deadlock against
    // a full stdout pipe.
    let mut pipe = child.stdin.take().expect("stdin is piped");
    let data = stdin.to_vec();
    let writer = std::thread::spawn(move || pipe.write_all(&data));
    let out = child.wait_with_output()?;
    writer.join().map_err(|_| SigningError::Tool { tool, detail: "stdin writer panicked".into() })??;
    if !out.status.success() {
        return Err(SigningError::Tool {
            tool,
            detail: String::from_utf8_lossy(&out.stderr).trim().to_string(),
        });
    }
    Ok(out.stdout)
}

/// A private temp file removed on drop (mode 0600).
struct TempFile(std::path::PathBuf);

impl TempFile {
    fn with(contents: &[u8]) -> Result<Self, SigningError> {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let mut rnd = [0u8; 8];
        rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut rnd);
        let path = std::env::temp_dir().join(format!("scuttle-sig-{}", hex::encode(rnd)));
        let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&path)?;
        f.write_all(contents)?;
        Ok(Self(path))
    }
}

impl Drop for TempFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

// ---------------------------------------------------------------------------
// OpenPGP (gpg)
// ---------------------------------------------------------------------------

/// OpenPGP signer: `gpg --detach-sign` with the given secret key.
#[derive(Debug, Clone, Default)]
pub struct OpenPgpSigner {
    /// Key ID, fingerprint or user ID passed to `--local-user`; `None` uses
    /// gpg's default key.
    pub key: Option<String>,
    /// GnuPG home directory (`--homedir`); `None` uses gpg's default.
    pub homedir: Option<std::path::PathBuf>,
}

impl OpenPgpSigner {
    fn gpg(&self) -> std::process::Command {
        let mut c = std::process::Command::new("gpg");
        c.args(["--batch", "--no-tty", "--yes"]);
        if let Some(h) = &self.homedir {
            c.arg("--homedir").arg(h);
        }
        c
    }

    /// Fingerprint of the signing key, from gpg's colon listing.
    fn fingerprint(&self) -> Result<String, SigningError> {
        let mut c = self.gpg();
        c.args(["--with-colons", "--list-secret-keys"]);
        if let Some(k) = &self.key {
            c.arg(k);
        }
        let out = run_tool("gpg", &mut c, &[])?;
        String::from_utf8_lossy(&out).lines()
            .find_map(|l| l.strip_prefix("fpr:").map(|r| r.trim_matches(':').to_string()))
            .ok_or_else(|| SigningError::Tool { tool: "gpg", detail: "no secret key found".into() })
    }
}

impl SignerBackend for OpenPgpSigner {
    fn kind(&self) -> SignerKind { SignerKind::OpenPgp }
    fn sign_bytes(&self, payload: &[u8]) -> Result<SignatureResult, SigningError> {
        let fingerprint = self.fingerprint()?;
        let mut c = self.gpg();
        c.args(["--detach-sign", "--digest-algo", "SHA256", "--local-user", &fingerprint, "--output", "-"]);
        let sig = run_tool("gpg", &mut c, payload)?;
        Ok(SignatureResult {
            algorithm: "openpgp".into(),
            signature_hex: hex::encode(sig),
            key_fingerprint: fingerprint,
            signed_payload_hash: sha256_hex(payload),
        })
    }
}

/// Verify an OpenPGP detached signature with the keys in `homedir` (or
/// gpg's default keyring). Returns the signer's fingerprint when valid.
pub fn verify_openpgp_bytes(payload: &[u8], sig: &SignatureResult, homedir: Option<&Path>)
    -> Result<Option<String>, SigningError>
{
    let raw = hex::decode(&sig.signature_hex).map_err(|e| SigningError::Encoding(e.to_string()))?;
    let sigfile = TempFile::with(&raw)?;
    let mut c = std::process::Command::new("gpg");
    c.args(["--batch", "--no-tty", "--status-fd", "1"]);
    if let Some(h) = homedir {
        c.arg("--homedir").arg(h);
    }
    c.arg("--verify").arg(&sigfile.0).arg("-");
    let out = match run_tool("gpg", &mut c, payload) {
        Ok(o) => o,
        Err(SigningError::Tool { .. }) => return Ok(None),
        Err(e) => return Err(e),
    };
    Ok(String::from_utf8_lossy(&out).lines()
        .find_map(|l| l.strip_prefix("[GNUPG:] VALIDSIG "))
        .and_then(|r| r.split_whitespace().next().map(str::to_string)))
}

// ---------------------------------------------------------------------------
// X.509 / CMS (openssl)
// ---------------------------------------------------------------------------

/// X.509 signer: a detached DER CMS signature by `openssl cms -sign`.
#[derive(Debug, Clone)]
pub struct X509Signer {
    /// PEM certificate of the signer.
    pub cert: std::path::PathBuf,
    /// PEM private key matching `cert`.
    pub key: std::path::PathBuf,
}

/// SHA-256 fingerprint of a PEM certificate, as lowercase hex.
pub fn x509_fingerprint(cert: &Path) -> Result<String, SigningError> {
    let mut c = std::process::Command::new("openssl");
    c.args(["x509", "-noout", "-fingerprint", "-sha256", "-in"]).arg(cert);
    let out = run_tool("openssl", &mut c, &[])?;
    let text = String::from_utf8_lossy(&out);
    let fp = text.trim().rsplit('=').next().unwrap_or("").replace(':', "").to_ascii_lowercase();
    if fp.len() != 64 {
        return Err(SigningError::Tool { tool: "openssl", detail: format!("unexpected fingerprint output: {}", text.trim()) });
    }
    Ok(fp)
}

impl SignerBackend for X509Signer {
    fn kind(&self) -> SignerKind { SignerKind::X509 }
    fn sign_bytes(&self, payload: &[u8]) -> Result<SignatureResult, SigningError> {
        let fingerprint = x509_fingerprint(&self.cert)?;
        let mut c = std::process::Command::new("openssl");
        c.args(["cms", "-sign", "-binary", "-md", "sha256", "-outform", "DER", "-signer"])
            .arg(&self.cert).arg("-inkey").arg(&self.key);
        let sig = run_tool("openssl", &mut c, payload)?;
        Ok(SignatureResult {
            algorithm: "x509-cms".into(),
            signature_hex: hex::encode(sig),
            key_fingerprint: fingerprint,
            signed_payload_hash: sha256_hex(payload),
        })
    }
}

/// Verify a detached CMS signature. `ca` is the trust anchor (PEM); the
/// signer certificate must chain to it. Returns true when valid.
pub fn verify_x509_bytes(payload: &[u8], sig: &SignatureResult, ca: &Path) -> Result<bool, SigningError> {
    let raw = hex::decode(&sig.signature_hex).map_err(|e| SigningError::Encoding(e.to_string()))?;
    let sigfile = TempFile::with(&raw)?;
    let content = TempFile::with(payload)?;
    let mut c = std::process::Command::new("openssl");
    c.args(["cms", "-verify", "-binary", "-inform", "DER", "-purpose", "any", "-in"])
        .arg(&sigfile.0).arg("-content").arg(&content.0).arg("-CAfile").arg(ca)
        .args(["-out", "/dev/null"]);
    match run_tool("openssl", &mut c, &[]) {
        Ok(_) => Ok(true),
        Err(SigningError::Tool { .. }) => Ok(false),
        Err(e) => Err(e),
    }
}

/// JSON-friendly mirror of `SignatureResult` for embedding in the audit record.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct SignatureJson {
    pub algorithm: String,
    pub signature_hex: String,
    pub key_fingerprint: String,
    pub signed_payload_hash: String,
}

impl From<&SignatureJson> for SignatureResult {
    fn from(s: &SignatureJson) -> Self {
        Self {
            algorithm: s.algorithm.clone(),
            signature_hex: s.signature_hex.clone(),
            key_fingerprint: s.key_fingerprint.clone(),
            signed_payload_hash: s.signed_payload_hash.clone(),
        }
    }
}

impl From<&SignatureResult> for SignatureJson {
    fn from(s: &SignatureResult) -> Self {
        Self {
            algorithm: s.algorithm.clone(),
            signature_hex: s.signature_hex.clone(),
            key_fingerprint: s.key_fingerprint.clone(),
            signed_payload_hash: s.signed_payload_hash.clone(),
        }
    }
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
        r
    }

    #[test]
    fn ed25519_sign_and_verify_roundtrip() {
        let (signing, verifying) = generate_ed25519_keypair();
        let record = fake_record();
        let sig = sign_ed25519(&record, &signing).unwrap();
        assert_eq!(sig.algorithm, "ed25519");
        assert!(!sig.signature_hex.is_empty());
        assert!(!sig.key_fingerprint.is_empty());
        assert_eq!(sig.signed_payload_hash.len(), 64); // SHA-256 hex

        // Verify with the matching public key.
        let ok = verify_ed25519_with_key(&record, &sig, &verifying).unwrap();
        assert!(ok, "signature must verify with matching key");
    }

    #[test]
    fn ed25519_verify_fails_with_wrong_key() {
        let (signing, _) = generate_ed25519_keypair();
        let (_, wrong_verifying) = generate_ed25519_keypair();
        let record = fake_record();
        let sig = sign_ed25519(&record, &signing).unwrap();
        let ok = verify_ed25519_with_key(&record, &sig, &wrong_verifying).unwrap();
        assert!(!ok, "signature must NOT verify with wrong key");
    }

    #[test]
    fn ed25519_signature_changes_with_record() {
        let (signing, _) = generate_ed25519_keypair();
        let mut record = fake_record();
        let sig1 = sign_ed25519(&record, &signing).unwrap();
        record.result = "failure".into();
        let sig2 = sign_ed25519(&record, &signing).unwrap();
        assert_ne!(sig1.signature_hex, sig2.signature_hex, "signatures must differ for different records");
    }

    fn have(tool: &str) -> bool {
        std::process::Command::new(tool).arg("--version").output().is_ok()
            || std::process::Command::new(tool).arg("version").output().is_ok()
    }

    fn scratch() -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("scuttle-signing-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&d).unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o700)).unwrap();
        d
    }

    #[test]
    fn openpgp_sign_and_verify_with_throwaway_key() {
        if !have("gpg") {
            eprintln!("gpg not installed; OpenPGP round trip not exercised");
            return;
        }
        let home = scratch();
        let st = std::process::Command::new("gpg")
            .args(["--batch", "--no-tty", "--homedir"]).arg(&home)
            .args(["--passphrase", "", "--quick-gen-key", "scuttle test <test@invalid>", "ed25519", "sign", "1d"])
            .output().unwrap();
        assert!(st.status.success(), "{}", String::from_utf8_lossy(&st.stderr));
        let signer = OpenPgpSigner { key: None, homedir: Some(home.clone()) };
        let record = fake_record();
        let sig = signer.sign(&record).unwrap();
        assert_eq!(sig.algorithm, "openpgp");
        let payload = record.to_sorted_json().unwrap();
        let fp = verify_openpgp_bytes(payload.as_bytes(), &sig, Some(&home)).unwrap();
        assert_eq!(fp.as_deref(), Some(sig.key_fingerprint.as_str()));
        let bad = verify_openpgp_bytes(b"tampered", &sig, Some(&home)).unwrap();
        assert!(bad.is_none());
        let _ = std::process::Command::new("gpgconf").arg("--homedir").arg(&home).args(["--kill", "all"]).output();
        std::fs::remove_dir_all(&home).ok();
    }

    #[test]
    fn x509_sign_and_verify_with_self_signed_cert() {
        if !have("openssl") {
            eprintln!("openssl not installed; X.509 round trip not exercised");
            return;
        }
        let d = scratch();
        let (cert, key) = (d.join("c.pem"), d.join("k.pem"));
        let st = std::process::Command::new("openssl")
            .args(["req", "-x509", "-newkey", "ed25519", "-nodes", "-days", "1", "-subj", "/CN=scuttle test", "-keyout"])
            .arg(&key).arg("-out").arg(&cert).output().unwrap();
        assert!(st.status.success(), "{}", String::from_utf8_lossy(&st.stderr));
        let signer = X509Signer { cert: cert.clone(), key };
        let record = fake_record();
        let sig = signer.sign(&record).unwrap();
        assert_eq!(sig.key_fingerprint.len(), 64);
        let payload = record.to_sorted_json().unwrap();
        assert!(verify_x509_bytes(payload.as_bytes(), &sig, &cert).unwrap());
        assert!(!verify_x509_bytes(b"tampered", &sig, &cert).unwrap());
        std::fs::remove_dir_all(&d).ok();
    }

    #[test]
    fn ed25519_bytes_round_trip() {
        let (signing, verifying) = generate_ed25519_keypair();
        let s = Ed25519Signer::new(signing).sign_bytes(b"certificate").unwrap();
        assert!(verify_ed25519_bytes(b"certificate", &s, &verifying).unwrap());
        assert!(!verify_ed25519_bytes(b"certificatE", &s, &verifying).unwrap());
    }

    #[test]
    fn ed25519_signer_backend_trait() {
        let (signing, _) = generate_ed25519_keypair();
        let backend = Ed25519Signer::new(signing);
        assert_eq!(backend.kind(), SignerKind::Ed25519);
        let sig = backend.sign(&fake_record()).unwrap();
        assert_eq!(sig.algorithm, "ed25519");
    }

    #[test]
    fn load_ed25519_key_rejects_wrong_length() {
        let path = std::env::temp_dir().join(format!("scuttle-key-{}.bin", uuid::Uuid::new_v4()));
        std::fs::write(&path, &[0u8; 16]).unwrap();
        let r = load_ed25519_key(&path);
        assert!(matches!(r, Err(SigningError::InvalidKeyLength(16))));
        std::fs::remove_file(&path).ok();
    }

    #[test]
    fn load_ed25519_key_loads_32_bytes() {
        let path = std::env::temp_dir().join(format!("scuttle-key-{}.bin", uuid::Uuid::new_v4()));
        std::fs::write(&path, &[0x42u8; 32]).unwrap();
        let key = load_ed25519_key(&path).unwrap();
        let fp = key_fingerprint(&key.verifying_key());
        assert_eq!(fp.len(), 64); // SHA-256 hex
        std::fs::remove_file(&path).ok();
    }

    #[test]
    fn keygen_writes_a_usable_pair_and_never_overwrites() {
        use std::os::unix::fs::PermissionsExt;
        let d = std::env::temp_dir().join(format!("scuttle-keygen-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&d).unwrap();
        let seed = d.join("k");
        let (pub_path, fp) = write_ed25519_keypair(&seed).unwrap();
        assert_eq!(std::fs::metadata(&seed).unwrap().permissions().mode() & 0o777, 0o600);
        let sk = load_ed25519_key(&seed).unwrap();
        let vk = load_ed25519_public(&pub_path).unwrap();
        assert_eq!(sk.verifying_key(), vk);
        assert_eq!(fp, key_fingerprint(&vk));
        let sig = Ed25519Signer::new(sk).sign_bytes(b"payload").unwrap();
        assert!(verify_ed25519_bytes(b"payload", &sig, &vk).unwrap());
        assert!(write_ed25519_keypair(&seed).is_err(), "existing key must not be overwritten");
        std::fs::remove_dir_all(&d).ok();
    }
}
