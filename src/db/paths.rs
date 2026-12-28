use crate::error::{Result, SpecError};
use std::env;
use std::ffi::OsString;
use std::fs;
use std::path::{Component, Path, PathBuf};

/// Resolve the base state directory using the process environment.
pub fn state_dir() -> Result<PathBuf> {
    state_dir_with(|key| env::var_os(key))
}

pub(crate) fn state_dir_with<F>(lookup: F) -> Result<PathBuf>
where
    F: Fn(&str) -> Option<OsString>,
{
    if let Some(dir) = non_empty(lookup("STACK_SPEC_STATE_DIR")) {
        return Ok(PathBuf::from(dir));
    }
    if let Some(dir) = non_empty(lookup("XDG_STATE_HOME"))
        .filter(|v| Path::new(v).is_absolute())
    {
        return Ok(PathBuf::from(dir).join("stack-spec"));
    }
    if let Some(dir) = non_empty(lookup("XDG_CACHE_HOME"))
        .filter(|v| Path::new(v).is_absolute())
    {
        return Ok(PathBuf::from(dir).join("stack-spec"));
    }
    if let Some(home) = non_empty(lookup("HOME")) {
        return Ok(PathBuf::from(home)
            .join(".local")
            .join("state")
            .join("stack-spec"));
    }
    Err(SpecError::InvalidInput(
        "cannot resolve state directory: set STACK_SPEC_STATE_DIR, XDG_STATE_HOME, XDG_CACHE_HOME, or HOME"
            .to_string(),
    ))
}

fn non_empty(value: Option<OsString>) -> Option<OsString> {
    value.filter(|v| !v.is_empty())
}

/// Resolve the SQLite database path for a workspace.
pub fn workspace_db_path(workspace: &Path) -> Result<PathBuf> {
    let state = state_dir()?;
    workspace_db_path_with_state_dir(workspace, &state)
}

pub(crate) fn workspace_db_path_with_state_dir(
    workspace: &Path,
    state_dir: &Path,
) -> Result<PathBuf> {
    let canonical = canonicalize_workspace(workspace);
    let canonical_str = canonical.to_str().ok_or_else(|| {
        SpecError::InvalidInput(format!(
            "workspace path is not valid UTF-8: {}",
            canonical.display()
        ))
    })?;

    let digest = blake3::hash(canonical_str.as_bytes());
    let short: String = digest.to_hex().chars().take(16).collect();
    let dirname = canonical
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("workspace");
    let sanitized = sanitize_component(dirname);

    Ok(state_dir.join(format!("{sanitized}-{short}.sqlite")))
}

fn canonicalize_workspace(workspace: &Path) -> PathBuf {
    if let Ok(canonical) = fs::canonicalize(workspace) {
        return canonical;
    }
    let components: Vec<Component<'_>> = workspace.components().collect();
    let mut found: Option<(PathBuf, usize)> = None;
    for prefix_len in (1..=components.len()).rev() {
        let prefix: PathBuf = components[..prefix_len].iter().collect();
        if prefix.as_os_str().is_empty() {
            continue;
        }
        if let Ok(canonical) = fs::canonicalize(&prefix) {
            found = Some((canonical, prefix_len));
            break;
        }
    }
    let (mut base, start) = match found {
        Some(found) => found,
        None => {
            let fallback = if workspace.is_absolute() {
                PathBuf::from(std::path::MAIN_SEPARATOR.to_string())
            } else {
                match env::current_dir() {
                    Ok(cwd) => fs::canonicalize(&cwd).unwrap_or(cwd),
                    Err(_) => PathBuf::from("."),
                }
            };
            (fallback, 0)
        }
    };
    for component in components.iter().skip(start) {
        match component {
            Component::CurDir | Component::RootDir | Component::Prefix(_) => {}
            Component::ParentDir => {
                base.pop();
            }
            Component::Normal(part) => base.push(part),
        }
    }
    base
}

fn sanitize_component(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut prev_underscore = false;
    for ch in input.chars() {
        if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' {
            out.push(ch.to_ascii_lowercase());
            prev_underscore = false;
        } else if !prev_underscore {
            out.push('_');
            prev_underscore = true;
        }
    }
    let trimmed = out.trim_matches('_');
    if trimmed.is_empty() {
        return "workspace".to_string();
    }
    let capped = &trimmed[..trimmed.len().min(64)];
    capped.trim_matches('_').to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::OsString;
    use tempfile::tempdir;

    #[test]
    fn workspace_db_path_is_deterministic_and_hashed() {
        let dir = tempdir().unwrap();
        let workspace = dir.path().join("My Project");
        fs::create_dir_all(&workspace).unwrap();
        let state = dir.path().join("state");

        let p1 = workspace_db_path_with_state_dir(&workspace, &state).unwrap();
        let p2 = workspace_db_path_with_state_dir(&workspace, &state).unwrap();
        assert_eq!(p1, p2);
        assert_eq!(p1.parent(), Some(state.as_path()));

        let canonical = fs::canonicalize(&workspace).unwrap();
        let digest = blake3::hash(canonical.to_str().unwrap().as_bytes());
        let short: String = digest.to_hex().chars().take(16).collect();
        let expected = format!("my_project-{short}.sqlite");
        assert_eq!(p1.file_name().unwrap().to_str().unwrap(), expected);
    }

    #[test]
    fn workspace_db_path_falls_back_for_missing_workspace() {
        let dir = tempdir().unwrap();
        let missing = dir.path().join("Not Yet Here");
        let state = dir.path().join("state");

        let path = workspace_db_path_with_state_dir(&missing, &state).unwrap();
        let name = path.file_name().unwrap().to_str().unwrap();
        assert!(name.starts_with("not_yet_here-"));
        assert!(name.ends_with(".sqlite"));
        assert_eq!(workspace_db_path_with_state_dir(&missing, &state).unwrap(), path);
    }

    #[test]
    fn workspace_db_path_canonicalizes_existing_ancestor_for_missing_leaf() {
        let dir = tempdir().unwrap();
        let missing = dir.path().join("Deep").join("Not Yet Here");
        let state = dir.path().join("state");

        let before = workspace_db_path_with_state_dir(&missing, &state).unwrap();
        fs::create_dir_all(&missing).unwrap();
        let after = workspace_db_path_with_state_dir(&missing, &state).unwrap();
        assert_eq!(before, after);
        assert!(before.file_name().unwrap().to_str().unwrap().starts_with("not_yet_here-"));
    }

    #[test]
    fn sanitize_component_caps_long_basenames() {
        let dir = tempdir().unwrap();
        let long_name = "A".repeat(200);
        let workspace = dir.path().join(&long_name);
        fs::create_dir_all(&workspace).unwrap();
        let state = dir.path().join("state");

        let path = workspace_db_path_with_state_dir(&workspace, &state).unwrap();
        let filename = path.file_name().unwrap().to_str().unwrap();
        let short_len = 16;
        let max_len = 64 + 1 + short_len + ".sqlite".len();
        assert!(filename.len() <= max_len, "filename too long: {}", filename.len());
        assert_eq!(&filename[..64], &"a".repeat(64));
        assert!(filename.ends_with(".sqlite"));
        assert!(filename.len() + ".sqlite-wal".len() < 255);
    }

    #[test]
    fn relative_xdg_directories_are_ignored() {
        let resolved = state_dir_with(|key| match key {
            "XDG_STATE_HOME" => Some(OsString::from("relative/state")),
            "XDG_CACHE_HOME" => Some(OsString::from("relative/cache")),
            "HOME" => Some(OsString::from("/tmp/home")),
            _ => None,
        })
        .unwrap();
        assert_eq!(
            resolved,
            PathBuf::from("/tmp/home/.local/state/stack-spec")
        );

        let cache_ignored = state_dir_with(|key| match key {
            "XDG_CACHE_HOME" => Some(OsString::from("relative/cache")),
            "HOME" => Some(OsString::from("/tmp/home")),
            _ => None,
        })
        .unwrap();
        assert_eq!(
            cache_ignored,
            PathBuf::from("/tmp/home/.local/state/stack-spec")
        );
    }

    #[test]
    fn state_dir_resolution_order_and_override() {
        let override_dir = state_dir_with(|key| match key {
            "STACK_SPEC_STATE_DIR" => Some(OsString::from("/tmp/override")),
            "XDG_STATE_HOME" => Some(OsString::from("/tmp/xdg-state")),
            "XDG_CACHE_HOME" => Some(OsString::from("/tmp/xdg-cache")),
            "HOME" => Some(OsString::from("/tmp/home")),
            _ => None,
        })
        .unwrap();
        assert_eq!(override_dir, PathBuf::from("/tmp/override"));

        let xdg_state = state_dir_with(|key| match key {
            "XDG_STATE_HOME" => Some(OsString::from("/tmp/xdg-state")),
            "XDG_CACHE_HOME" => Some(OsString::from("/tmp/xdg-cache")),
            "HOME" => Some(OsString::from("/tmp/home")),
            _ => None,
        })
        .unwrap();
        assert_eq!(xdg_state, PathBuf::from("/tmp/xdg-state/stack-spec"));

        let xdg_cache = state_dir_with(|key| match key {
            "XDG_CACHE_HOME" => Some(OsString::from("/tmp/xdg-cache")),
            "HOME" => Some(OsString::from("/tmp/home")),
            _ => None,
        })
        .unwrap();
        assert_eq!(xdg_cache, PathBuf::from("/tmp/xdg-cache/stack-spec"));

        let home_only = state_dir_with(|key| match key {
            "HOME" => Some(OsString::from("/tmp/home")),
            _ => None,
        })
        .unwrap();
        assert_eq!(
            home_only,
            PathBuf::from("/tmp/home/.local/state/stack-spec")
        );

        let empty_override_ignored = state_dir_with(|key| match key {
            "STACK_SPEC_STATE_DIR" => Some(OsString::new()),
            "XDG_STATE_HOME" => Some(OsString::from("/tmp/xdg-state")),
            _ => None,
        })
        .unwrap();
        assert_eq!(
            empty_override_ignored,
            PathBuf::from("/tmp/xdg-state/stack-spec")
        );

        assert!(state_dir_with(|_| None).is_err());
    }
}
