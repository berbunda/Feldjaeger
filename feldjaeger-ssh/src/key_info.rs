//! Local OpenSSH key inspection. Never return the key material or comment.

use std::{fs, io::Read, path::Path};

use russh::keys::{Algorithm, HashAlg, PrivateKey};

use crate::{SshError, SshResult};

/// Public identity embedded in an OpenSSH private key file.
#[derive(Debug, PartialEq, Eq)]
pub struct PrivateKeyInfo {
    pub key_type: String,
    pub fingerprint: String,
}

/// Reads the public identity without decrypting the private key or contacting a server.
pub fn inspect_private_key(path: &Path) -> SshResult<PrivateKeyInfo> {
    tracing::info!(target: "ssh", "Inspecting local SSH key identity");
    let unreadable = |_| SshError::new("Cannot read the private key file");
    let metadata = fs::metadata(path).map_err(unreadable)?;
    if !metadata.is_file() {
        return Err(SshError::new("Select a regular private key file"));
    }
    if metadata.len() > 1024 * 1024 {
        return Err(SshError::new("Key file exceeds the 1 MiB preview limit"));
    }
    let file = fs::File::open(path).map_err(unreadable)?;
    // Bound the preview read even if the file grows after selection.
    let key = PrivateKey::read_openssh(&mut file.take(1024 * 1024))
        .map_err(|_| SshError::new("Expected an OpenSSH private key (up to 1 MiB)"))?;
    let key_type = match key.algorithm() {
        Algorithm::Ed25519 => "Ed25519".to_owned(),
        Algorithm::Rsa { .. } => "RSA".to_owned(),
        Algorithm::Ecdsa { curve } => format!("ECDSA ({curve})"),
        _ => return Err(SshError::new("Unsupported private key type")),
    };
    Ok(PrivateKeyInfo {
        key_type,
        fingerprint: key.fingerprint(HashAlg::Sha256).to_string(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use russh::keys::ssh_key::LineEnding;

    #[test]
    fn encrypted_and_plain_keys_show_the_same_public_identity() {
        let path = std::env::temp_dir().join(uuid::Uuid::new_v4().to_string());
        let mut rng = rand::rng();
        let key = PrivateKey::random(&mut rng, Algorithm::Ed25519).unwrap();
        key.write_openssh_file(&path, LineEnding::LF).unwrap();
        let plain = inspect_private_key(&path).unwrap();
        let encrypted = key.encrypt(&mut rng, "test only").unwrap();
        encrypted.write_openssh_file(&path, LineEnding::LF).unwrap();
        let protected = inspect_private_key(&path).unwrap();
        fs::write(&path, "invalid secret content").unwrap();
        let error = inspect_private_key(&path).unwrap_err();
        fs::remove_file(path).unwrap();
        assert!(!error.to_string().contains("secret content"));
        assert_eq!(plain, protected);
        assert_eq!(plain.key_type, "Ed25519");
        assert!(plain.fingerprint.starts_with("SHA256:"));
        assert_eq!(
            plain.fingerprint,
            key.public_key().fingerprint(HashAlg::Sha256).to_string()
        );
    }
}
