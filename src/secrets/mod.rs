use crate::error::{Result, SimaError};

pub const SERVICE_NAME: &str = "sima";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecretKind {
    CfApiToken,
    CfServiceTokenSecret,
}

impl SecretKind {
    fn suffix(self) -> &'static str {
        match self {
            Self::CfApiToken => "cf_api_token",
            Self::CfServiceTokenSecret => "cf_service_token_secret",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeyringStatus {
    Available,
    Unavailable(String),
}

pub fn entry_username(profile: &str, kind: SecretKind) -> String {
    format!("{profile}:{}", kind.suffix())
}

/// Inspect whether the platform OS keyring (Secret Service / Keychain / Credential Manager)
/// initialized successfully in this environment.
pub fn status() -> KeyringStatus {
    match keyring::Entry::store_status() {
        Ok(()) => KeyringStatus::Available,
        Err(err) => KeyringStatus::Unavailable(err.to_string()),
    }
}

/// Look up a secret in the OS keyring. Returns `Ok(None)` if not stored or if the
/// keyring daemon is unavailable (so callers can fall back cleanly to env / config).
pub fn get_secret(profile: &str, kind: SecretKind) -> Option<String> {
    if !matches!(status(), KeyringStatus::Available) {
        return None;
    }
    let user = entry_username(profile, kind);
    let entry = keyring::Entry::new(SERVICE_NAME, &user).ok()?;
    entry.get_password().ok().filter(|v| !v.is_empty())
}

/// Persist a secret in the OS keyring.
pub fn set_secret(profile: &str, kind: SecretKind, value: &str) -> Result<()> {
    let user = entry_username(profile, kind);
    let entry = keyring::Entry::new(SERVICE_NAME, &user)
        .map_err(|e| SimaError::Config(format!("keyring unavailable: {e}")))?;
    entry
        .set_password(value)
        .map_err(|e| SimaError::Config(format!("failed to save secret to keyring: {e}")))?;
    Ok(())
}

/// Delete a secret from the OS keyring if present.
pub fn delete_secret(profile: &str, kind: SecretKind) -> Result<()> {
    if !matches!(status(), KeyringStatus::Available) {
        return Ok(());
    }
    let user = entry_username(profile, kind);
    let entry = keyring::Entry::new(SERVICE_NAME, &user)
        .map_err(|e| SimaError::Config(format!("keyring unavailable: {e}")))?;
    match entry.delete_credential() {
        Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
        Err(e) => Err(SimaError::Config(format!(
            "failed to delete secret from keyring: {e}"
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_profile_scoped_entry_keys() {
        assert_eq!(
            entry_username("prod", SecretKind::CfApiToken),
            "prod:cf_api_token"
        );
        assert_eq!(
            entry_username("ci", SecretKind::CfServiceTokenSecret),
            "ci:cf_service_token_secret"
        );
    }
}
