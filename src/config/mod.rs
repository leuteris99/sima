use crate::error::{Result, SimaError};
use crate::secrets::{self, SecretKind};
use directories::ProjectDirs;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AuthMode {
    #[default]
    User,
    Service,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SecretSource {
    Env,
    Keyring,
    ConfigFile,
    #[default]
    Missing,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ProfileConfig {
    pub account_id: String,
    pub zone_id: String,
    pub base_domain: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub team_domain: Option<String>,
    #[serde(default)]
    pub auth_mode: AuthMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_token: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cf_service_token_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cf_service_token_secret: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppConfig {
    #[serde(default = "default_profile_name")]
    pub active_profile: String,
    #[serde(default)]
    pub profiles: BTreeMap<String, ProfileConfig>,
}

fn default_profile_name() -> String {
    "default".to_string()
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            active_profile: default_profile_name(),
            profiles: BTreeMap::new(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct ResolvedProfile {
    pub name: String,
    pub config: ProfileConfig,
    pub api_token_source: SecretSource,
    pub service_token_source: SecretSource,
}

impl AppConfig {
    pub fn default_path() -> Result<PathBuf> {
        let dirs = ProjectDirs::from("dev", "sima", "sima")
            .ok_or_else(|| SimaError::Config("could not determine XDG config directory".into()))?;
        Ok(dirs.config_dir().join("config.yaml"))
    }

    pub fn load(path: &Path) -> Result<Self> {
        if !path.exists() {
            return Ok(Self::default());
        }
        let raw = std::fs::read_to_string(path)?;
        let cfg: Self = serde_yaml_ng::from_str(&raw)?;
        Ok(cfg)
    }

    pub fn save(&self, path: &Path) -> Result<()> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700))?;
            }
        }
        let yaml = serde_yaml_ng::to_string(self)?;
        std::fs::write(path, yaml)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
        }
        Ok(())
    }

    /// Resolve the active profile using strict priority:
    /// **Environment variable -> OS Keyring -> `config.yaml` (`0600`)**.
    pub fn resolve_profile_with_providers<E, K>(
        &self,
        cli_profile: Option<&str>,
        env_get: E,
        keyring_get: K,
    ) -> ResolvedProfile
    where
        E: Fn(&str) -> Option<String>,
        K: Fn(&str, SecretKind) -> Option<String>,
    {
        let name = cli_profile
            .map(ToOwned::to_owned)
            .or_else(|| env_get("SIMA_PROFILE").filter(|v| !v.is_empty()))
            .unwrap_or_else(|| self.active_profile.clone());

        let mut cfg = self.profiles.get(&name).cloned().unwrap_or_default();

        // API token precedence: Env -> Keyring -> config.yaml
        let mut api_token_source = if cfg.api_token.as_deref().is_some_and(|v| !v.is_empty()) {
            SecretSource::ConfigFile
        } else {
            SecretSource::Missing
        };
        if let Some(v) = env_get("SIMA_CF_API_TOKEN").filter(|v| !v.is_empty()) {
            cfg.api_token = Some(v);
            api_token_source = SecretSource::Env;
        } else if let Some(v) = keyring_get(&name, SecretKind::CfApiToken) {
            cfg.api_token = Some(v);
            api_token_source = SecretSource::Keyring;
        }

        if let Some(v) = env_get("SIMA_CF_ACCOUNT_ID").filter(|v| !v.is_empty()) {
            cfg.account_id = v;
        }
        if let Some(v) = env_get("SIMA_CF_ZONE_ID").filter(|v| !v.is_empty()) {
            cfg.zone_id = v;
        }
        if let Some(v) = env_get("SIMA_BASE_DOMAIN").filter(|v| !v.is_empty()) {
            cfg.base_domain = v;
        }
        if let Some(v) = env_get("SIMA_TEAM_DOMAIN").filter(|v| !v.is_empty()) {
            cfg.team_domain = Some(v);
        }

        if let Some(id) = env_get("CF_SERVICE_TOKEN_ID").filter(|v| !v.is_empty()) {
            cfg.cf_service_token_id = Some(id);
            cfg.auth_mode = AuthMode::Service;
        }

        let mut service_token_source = if cfg
            .cf_service_token_secret
            .as_deref()
            .is_some_and(|v| !v.is_empty())
        {
            SecretSource::ConfigFile
        } else {
            SecretSource::Missing
        };

        if let Some(secret) = env_get("CF_SERVICE_TOKEN_SECRET").filter(|v| !v.is_empty()) {
            cfg.cf_service_token_secret = Some(secret);
            service_token_source = SecretSource::Env;
        } else if cfg.auth_mode == AuthMode::Service
            && let Some(secret) = keyring_get(&name, SecretKind::CfServiceTokenSecret)
        {
            cfg.cf_service_token_secret = Some(secret);
            service_token_source = SecretSource::Keyring;
        }

        // Security hygiene: strip service tokens when explicitly in user mode.
        if cfg.auth_mode == AuthMode::User {
            cfg.cf_service_token_id = None;
            cfg.cf_service_token_secret = None;
            service_token_source = SecretSource::Missing;
        }

        ResolvedProfile {
            name,
            config: cfg,
            api_token_source,
            service_token_source,
        }
    }

    pub fn resolve_profile(&self, cli_profile: Option<&str>) -> ResolvedProfile {
        self.resolve_profile_with_providers(
            cli_profile,
            |k| std::env::var(k).ok(),
            secrets::get_secret,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    #[test]
    fn env_and_keyring_precedence_and_user_mode_hygiene() {
        let mut cfg = AppConfig::default();
        cfg.profiles.insert(
            "prod".into(),
            ProfileConfig {
                account_id: "acct-file".into(),
                zone_id: "zone-file".into(),
                base_domain: "example.com".into(),
                auth_mode: AuthMode::User,
                api_token: Some("file-tok".into()),
                cf_service_token_id: Some("stale-id".into()),
                cf_service_token_secret: Some("stale-secret".into()),
                ..Default::default()
            },
        );

        let env = HashMap::from([("SIMA_CF_ACCOUNT_ID", "acct-env")]);
        let resolved = cfg.resolve_profile_with_providers(
            Some("prod"),
            |k| env.get(k).map(|v| (*v).to_string()),
            |profile, kind| {
                if profile == "prod" && kind == SecretKind::CfApiToken {
                    Some("keyring-tok".into())
                } else {
                    None
                }
            },
        );
        assert_eq!(resolved.name, "prod");
        assert_eq!(resolved.config.account_id, "acct-env");
        assert_eq!(resolved.config.api_token.as_deref(), Some("keyring-tok"));
        assert_eq!(resolved.api_token_source, SecretSource::Keyring);
        assert!(resolved.config.cf_service_token_id.is_none());
        assert!(resolved.config.cf_service_token_secret.is_none());
    }

    #[test]
    fn save_and_load_roundtrip() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sima").join("config.yaml");
        let mut cfg = AppConfig::default();
        cfg.profiles.insert(
            "default".into(),
            ProfileConfig {
                account_id: "acct-1".into(),
                zone_id: "zone-1".into(),
                base_domain: "example.com".into(),
                ..Default::default()
            },
        );
        cfg.save(&path).unwrap();
        let loaded = AppConfig::load(&path).unwrap();
        assert_eq!(loaded.profiles["default"].base_domain, "example.com");
    }
}
