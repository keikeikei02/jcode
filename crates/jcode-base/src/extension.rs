use serde::Deserialize;
use std::collections::HashSet;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtensionRootInfo {
    pub scope: String,
    pub path: PathBuf,
    pub exists: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtensionInfo {
    pub id: Option<String>,
    pub name: Option<String>,
    pub version: Option<String>,
    pub source: String,
    pub status: String,
    pub manifest_path: PathBuf,
    pub failure: Option<String>,
    pub tools: Vec<String>,
    pub slash_commands: Vec<String>,
    pub hooks: Vec<String>,
    pub permissions: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtensionDiscovery {
    pub roots: Vec<ExtensionRootInfo>,
    pub disabled_ids: Vec<String>,
    pub entries: Vec<ExtensionInfo>,
    pub warnings: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(default)]
struct ExtensionManifest {
    id: String,
    name: Option<String>,
    version: Option<String>,
    tools: Vec<String>,
    slash_commands: Vec<String>,
    hooks: Vec<String>,
    permissions: Vec<String>,
}

impl Default for ExtensionManifest {
    fn default() -> Self {
        Self {
            id: String::new(),
            name: None,
            version: None,
            tools: Vec::new(),
            slash_commands: Vec::new(),
            hooks: Vec::new(),
            permissions: Vec::new(),
        }
    }
}

pub fn discover_extensions(working_dir: Option<&Path>) -> ExtensionDiscovery {
    let roots = extension_roots(working_dir);
    let disabled = disabled_extension_ids();
    let mut seen_active = HashSet::new();
    let mut entries = Vec::new();
    let mut warnings = Vec::new();

    for root in &roots {
        for manifest_path in manifest_paths_in_root(&root.path) {
            let entry = load_extension_manifest(&manifest_path, &root.scope, &disabled, &mut seen_active);
            if entry.status == "failed" {
                warnings.push(format!(
                    "failed_manifest:{}",
                    entry.manifest_path.display()
                ));
            } else if entry.status == "shadowed" {
                if let Some(id) = entry.id.as_deref() {
                    warnings.push(format!("shadowed_extension:{id}"));
                }
            }
            entries.push(entry);
        }
    }

    let mut disabled_ids = disabled.into_iter().collect::<Vec<_>>();
    disabled_ids.sort();

    ExtensionDiscovery {
        roots,
        disabled_ids,
        entries,
        warnings,
    }
}

fn extension_roots(working_dir: Option<&Path>) -> Vec<ExtensionRootInfo> {
    let project_dir = working_dir.unwrap_or(Path::new("."));
    let mut roots = vec![ExtensionRootInfo {
        scope: "project".to_string(),
        path: project_dir.join(".jcode").join("extensions"),
        exists: project_dir.join(".jcode").join("extensions").is_dir(),
    }];

    if let Ok(global_root) = crate::storage::jcode_dir().map(|dir| dir.join("extensions")) {
        roots.push(ExtensionRootInfo {
            scope: "global".to_string(),
            exists: global_root.is_dir(),
            path: global_root,
        });
    }

    roots
}

fn disabled_extension_ids() -> HashSet<String> {
    std::env::var("JCODE_DISABLED_EXTENSIONS")
        .ok()
        .into_iter()
        .flat_map(|value| {
            value
                .split(|ch: char| ch == ',' || ch == ';' || ch.is_whitespace())
                .map(normalize_extension_id)
                .collect::<Vec<_>>()
        })
        .filter(|id| !id.is_empty())
        .collect()
}

fn manifest_paths_in_root(root: &Path) -> Vec<PathBuf> {
    let Ok(entries) = std::fs::read_dir(root) else {
        return Vec::new();
    };

    let mut paths = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            for name in ["extension.json", "manifest.json"] {
                let candidate = path.join(name);
                if candidate.is_file() {
                    paths.push(candidate);
                    break;
                }
            }
        } else if path.extension().and_then(|ext| ext.to_str()) == Some("json") {
            paths.push(path);
        }
    }

    paths.sort();
    paths
}

fn load_extension_manifest(
    manifest_path: &Path,
    source: &str,
    disabled: &HashSet<String>,
    seen_active: &mut HashSet<String>,
) -> ExtensionInfo {
    let raw = match std::fs::read_to_string(manifest_path) {
        Ok(raw) => raw,
        Err(error) => {
            return failed_extension(manifest_path, source, format!("read_error:{error}"));
        }
    };

    let manifest: ExtensionManifest = match serde_json::from_str(&raw) {
        Ok(manifest) => manifest,
        Err(error) => {
            return failed_extension(manifest_path, source, format!("parse_error:{error}"));
        }
    };

    let id = manifest.id.trim().to_string();
    if id.is_empty() {
        return failed_extension(manifest_path, source, "missing_id".to_string());
    }

    let normalized = normalize_extension_id(&id);
    let status = if disabled.contains(&normalized) {
        "disabled"
    } else if !seen_active.insert(normalized) {
        "shadowed"
    } else {
        "active"
    };

    ExtensionInfo {
        id: Some(id),
        name: manifest.name,
        version: manifest.version,
        source: source.to_string(),
        status: status.to_string(),
        manifest_path: manifest_path.to_path_buf(),
        failure: None,
        tools: manifest.tools,
        slash_commands: manifest.slash_commands,
        hooks: manifest.hooks,
        permissions: manifest.permissions,
    }
}

fn failed_extension(manifest_path: &Path, source: &str, failure: String) -> ExtensionInfo {
    ExtensionInfo {
        id: None,
        name: None,
        version: None,
        source: source.to_string(),
        status: "failed".to_string(),
        manifest_path: manifest_path.to_path_buf(),
        failure: Some(failure),
        tools: Vec::new(),
        slash_commands: Vec::new(),
        hooks: Vec::new(),
        permissions: Vec::new(),
    }
}

fn normalize_extension_id(id: &str) -> String {
    id.trim().to_ascii_lowercase()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn discovers_active_disabled_shadowed_and_failed_extensions() {
        let _guard = crate::storage::lock_test_env();
        let prev_home = std::env::var_os("JCODE_HOME");
        let prev_disabled = std::env::var_os("JCODE_DISABLED_EXTENSIONS");
        let temp = tempfile::TempDir::new().unwrap();
        crate::env::set_var("JCODE_HOME", temp.path());
        crate::env::set_var("JCODE_DISABLED_EXTENSIONS", "beta.extension");

        let project_dir = tempfile::TempDir::new().unwrap();
        let project_extensions = project_dir.path().join(".jcode/extensions");
        std::fs::create_dir_all(project_extensions.join("alpha")).unwrap();
        std::fs::write(
            project_extensions.join("alpha/extension.json"),
            r#"{"id":"alpha.extension","name":"Alpha","version":"0.1.0","tools":["read"],"slash_commands":["/alpha"]}"#,
        )
        .unwrap();
        std::fs::create_dir_all(project_extensions.join("beta")).unwrap();
        std::fs::write(
            project_extensions.join("beta/manifest.json"),
            r#"{"id":"beta.extension","name":"Beta"}"#,
        )
        .unwrap();
        std::fs::write(project_extensions.join("bad.json"), "{not-json").unwrap();

        let global_extensions = temp.path().join("extensions");
        std::fs::create_dir_all(global_extensions.join("alpha-copy")).unwrap();
        std::fs::write(
            global_extensions.join("alpha-copy/extension.json"),
            r#"{"id":"alpha.extension","name":"Alpha Duplicate"}"#,
        )
        .unwrap();

        let discovery = discover_extensions(Some(project_dir.path()));

        assert!(discovery.roots.iter().any(|root| root.scope == "project" && root.exists));
        assert!(discovery.disabled_ids.contains(&"beta.extension".to_string()));
        assert!(discovery
            .entries
            .iter()
            .any(|entry| entry.id.as_deref() == Some("alpha.extension") && entry.status == "active"));
        assert!(discovery
            .entries
            .iter()
            .any(|entry| entry.id.as_deref() == Some("beta.extension") && entry.status == "disabled"));
        assert!(discovery
            .entries
            .iter()
            .any(|entry| entry.id.as_deref() == Some("alpha.extension") && entry.status == "shadowed"));
        assert!(discovery.entries.iter().any(|entry| entry.status == "failed"));
        assert!(discovery
            .warnings
            .iter()
            .any(|warning| warning.starts_with("failed_manifest:")));
        assert!(discovery
            .warnings
            .iter()
            .any(|warning| warning == "shadowed_extension:alpha.extension"));

        if let Some(prev_home) = prev_home {
            crate::env::set_var("JCODE_HOME", prev_home);
        } else {
            crate::env::remove_var("JCODE_HOME");
        }
        if let Some(prev_disabled) = prev_disabled {
            crate::env::set_var("JCODE_DISABLED_EXTENSIONS", prev_disabled);
        } else {
            crate::env::remove_var("JCODE_DISABLED_EXTENSIONS");
        }
    }
}
