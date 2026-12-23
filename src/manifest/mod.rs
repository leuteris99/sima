use crate::error::{Result, SimaError};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::Path;

/// Declarative `sima.yaml` manifest for the hybrid state model.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Manifest {
    #[serde(default = "default_version")]
    pub version: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile: Option<String>,
    pub base_domain: String,
    #[serde(default)]
    pub policies: BTreeMap<String, PolicySpec>,
    #[serde(default)]
    pub tunnels: BTreeMap<String, TunnelSpec>,
}

fn default_version() -> u32 {
    1
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PolicySpec {
    /// `allow`, `non_identity` (Service Auth), `block`, or `bypass`
    pub decision: String,
    #[serde(default)]
    pub include: Vec<serde_yaml_ng::Value>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub require: Vec<serde_yaml_ng::Value>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exclude: Vec<serde_yaml_ng::Value>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct TunnelSpec {
    #[serde(default)]
    pub resources: Vec<ResourceSpec>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cidr_routes: Vec<CidrRouteSpec>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Protocol {
    Ssh,
    Tcp,
    Http,
    Https,
    Rdp,
    Smb,
    Unix,
    Bastion,
}

/// Access protection is strictly opt-in (`enabled: false` by default).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct AccessSpec {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub policies: Vec<String>,
    #[serde(default)]
    pub browser_terminal: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ResourceSpec {
    pub name: String,
    pub protocol: Protocol,
    pub service: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hostname: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_port: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ssh_user: Option<String>,
    /// Opt-in Cloudflare Access block. Omitted or `enabled: false` leaves the resource Public.
    #[serde(default)]
    pub access: AccessSpec,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CidrRouteSpec {
    pub network: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub virtual_network: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub comment: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum DiffOp {
    Create {
        kind: String,
        target: String,
        summary: String,
    },
    Update {
        kind: String,
        target: String,
        summary: String,
    },
    Delete {
        kind: String,
        target: String,
        summary: String,
    },
}

impl Manifest {
    pub fn load(path: &Path) -> Result<Self> {
        let raw = std::fs::read_to_string(path).map_err(|e| SimaError::Manifest {
            path: path.to_path_buf(),
            message: e.to_string(),
        })?;
        serde_yaml_ng::from_str(&raw).map_err(|e| SimaError::Manifest {
            path: path.to_path_buf(),
            message: e.to_string(),
        })
    }

    pub fn save(&self, path: &Path) -> Result<()> {
        let yaml = serde_yaml_ng::to_string(self)?;
        std::fs::write(path, yaml)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resource_defaults_to_public_without_access_block() {
        let yaml = r#"
version: 1
base_domain: example.com
tunnels:
  edge-1:
    resources:
      - name: status
        protocol: http
        service: http://localhost:8080
"#;
        let m: Manifest = serde_yaml_ng::from_str(yaml).unwrap();
        let res = &m.tunnels["edge-1"].resources[0];
        assert!(!res.access.enabled);
        assert!(res.access.policies.is_empty());
        assert!(!res.access.browser_terminal);
    }

    #[test]
    fn example_manifest_parses() {
        let m: Manifest = serde_yaml_ng::from_str(include_str!("../../sima.example.yaml")).unwrap();
        let resources = &m.tunnels["prod-eu-1"].resources;
        assert!(resources[0].access.enabled);
        assert!(!resources[2].access.enabled);
        for policy in resources.iter().flat_map(|r| &r.access.policies) {
            assert!(m.policies.contains_key(policy), "undefined policy {policy}");
        }
    }
}
