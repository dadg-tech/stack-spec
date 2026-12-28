//! BLAKE3 input digests over watched paths and live staleness refresh.

use crate::db::Store;
use crate::error::{Result, SpecError};
use std::ffi::OsStr;
use std::fs;
use std::path::{Component, Path, PathBuf};

const EMPTY_WATCH_SET: &[u8] = b"stack-spec:empty-watch-set";

pub(crate) fn normalize_watch_path(raw: &str) -> Result<String> {
    let slash = raw.replace('\\', "/");
    if Path::new(raw).is_absolute()
        || raw.starts_with('/')
        || raw.starts_with('\\')
        || Path::new(&slash).is_absolute()
    {
        return Err(SpecError::InvalidInput(format!(
            "watched path must stay inside workspace: {raw}"
        )));
    }
    if raw.split(['/', '\\']).any(|segment| segment == "..")
        || Path::new(raw)
            .components()
            .any(|component| matches!(component, Component::ParentDir))
        || Path::new(&slash).components().any(|component| {
            matches!(
                component,
                Component::ParentDir | Component::RootDir | Component::Prefix(_)
            )
        })
    {
        return Err(SpecError::InvalidInput(format!(
            "watched path must stay inside workspace: {raw}"
        )));
    }

    let mut trimmed = slash.as_str();
    while let Some(rest) = trimmed.strip_prefix("./") {
        trimmed = rest;
    }
    let trimmed = trimmed.trim_matches('/');
    let normalized = if trimmed.is_empty() || trimmed == "." {
        ".".to_string()
    } else {
        trimmed.to_string()
    };
    for component in Path::new(&normalized).components() {
        match component {
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(SpecError::InvalidInput(format!(
                    "watched path must stay inside workspace: {raw}"
                )));
            }
            _ => {}
        }
    }
    Ok(normalized)
}

/// Normalize, sort, and deduplicate watched paths into their canonical set
/// representation.
pub(crate) fn normalize_watched_paths(paths: &[String]) -> Result<Vec<String>> {
    let mut normalized = paths
        .iter()
        .map(|path| normalize_watch_path(path))
        .collect::<Result<Vec<_>>>()?;
    normalized.sort();
    normalized.dedup();
    Ok(normalized)
}

fn path_bytes(path: &Path) -> &[u8] {
    path.as_os_str().as_encoded_bytes()
}

fn hash_bytes(hasher: &mut blake3::Hasher, value: &[u8]) {
    hasher.update(&(value.len() as u64).to_le_bytes());
    hasher.update(value);
}

fn hash_missing(hasher: &mut blake3::Hasher, rel: &Path) {
    hasher.update(b"MISSING\0");
    hash_bytes(hasher, path_bytes(rel));
}

fn hash_file(hasher: &mut blake3::Hasher, rel: &Path, full: &Path) -> Result<()> {
    let bytes = fs::read(full)?;
    hasher.update(b"FILE\0");
    hash_bytes(hasher, path_bytes(rel));
    hasher.update(&(bytes.len() as u64).to_le_bytes());
    hasher.update(&bytes);
    Ok(())
}

/// Resolve a path inside the canonical workspace. Symlinks are followed only
/// when their canonical target stays inside `workspace`; escaping symlinks are
/// rejected with `SpecError::InvalidInput`. Missing/dangling paths return
/// `Ok(None)` so they hash as missing.
fn resolve_contained(workspace: &Path, full: &Path, rel: &Path) -> Result<Option<PathBuf>> {
    match fs::symlink_metadata(full) {
        Ok(metadata) => {
            if metadata.file_type().is_symlink() {
                match fs::canonicalize(full) {
                    Ok(target) => {
                        if !target.starts_with(workspace) {
                            return Err(SpecError::InvalidInput(format!(
                                "watched path symlink escapes workspace: {}",
                                rel.display()
                            )));
                        }
                        Ok(Some(target))
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
                    Err(err) => Err(err.into()),
                }
            } else {
                Ok(Some(full.to_path_buf()))
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(err.into()),
    }
}

fn collect_directory_files(
    dir: &Path,
    rel_prefix: &Path,
    workspace: &Path,
    out: &mut Vec<(PathBuf, PathBuf)>,
) -> Result<()> {
    let mut entries: Vec<_> = fs::read_dir(dir)?.collect::<std::io::Result<Vec<_>>>()?;
    entries.sort_by_key(|entry| entry.file_name());
    for entry in entries {
        let name = entry.file_name();
        let child_rel = rel_prefix.join(&name);
        let path = entry.path();
        let file_type = entry.file_type()?;
        if file_type.is_symlink() {
            // Validate the symlink target even when we skip directory symlinks
            // to avoid cycles; escaping symlinks are always rejected.
            if let Some(target) = resolve_contained(workspace, &path, &child_rel)? {
                let metadata = fs::metadata(&target)?;
                if metadata.is_file() {
                    out.push((child_rel, target));
                }
            }
        } else if file_type.is_dir() {
            if name == OsStr::new(".git") || name == OsStr::new("target") {
                continue;
            }
            collect_directory_files(&path, &child_rel, workspace, out)?;
        } else if file_type.is_file() {
            out.push((child_rel, path));
        }
    }
    Ok(())
}

fn hash_watched_path(hasher: &mut blake3::Hasher, workspace: &Path, rel: &str) -> Result<()> {
    let rel_path = Path::new(rel);
    let full = if rel == "." {
        workspace.to_path_buf()
    } else {
        workspace.join(rel)
    };
    let Some(resolved) = resolve_contained(workspace, &full, rel_path)? else {
        hash_missing(hasher, rel_path);
        return Ok(());
    };
    let metadata = fs::metadata(&resolved)?;
    if metadata.is_file() {
        hash_file(hasher, rel_path, &resolved)
    } else if metadata.is_dir() {
        hasher.update(b"DIR\0");
        hash_bytes(hasher, path_bytes(rel_path));
        let prefix = if rel == "." {
            PathBuf::new()
        } else {
            PathBuf::from(rel)
        };
        let mut files = Vec::new();
        collect_directory_files(&resolved, &prefix, workspace, &mut files)?;
        files.sort_by(|a, b| path_bytes(&a.0).cmp(path_bytes(&b.0)));
        for (file_rel, file_path) in &files {
            hash_file(hasher, file_rel, file_path)?;
        }
        Ok(())
    } else {
        hash_missing(hasher, rel_path);
        Ok(())
    }
}

/// Compute a deterministic BLAKE3 digest over the watched paths relative to
/// `workspace`. Watched paths are normalized, sorted, and deduplicated.
pub fn compute_input_digest(workspace: &Path, watched_paths: &[String]) -> Result<String> {
    let normalized = normalize_watched_paths(watched_paths)?;
    if normalized.is_empty() {
        return Ok(blake3::hash(EMPTY_WATCH_SET).to_hex().to_string());
    }
    let canonical_workspace = fs::canonicalize(workspace)?;
    let mut hasher = blake3::Hasher::new();
    for rel in &normalized {
        hash_watched_path(&mut hasher, &canonical_workspace, rel)?;
    }
    Ok(hasher.finalize().to_hex().to_string())
}

/// Recompute digests of checks with watched paths. Checks whose inputs changed
/// become stale, and checks that went stale that way become valid again once
/// their inputs are back to what was verified. Returns the newly stale ids.
pub fn refresh_staleness(
    store: &mut Store,
    spec_id: &str,
    workspace: &Path,
) -> Result<Vec<String>> {
    let recoverable = store.recoverable_check_ids(spec_id)?;
    let mut newly_stale = Vec::new();
    let mut restored = Vec::new();
    for check in store.list_checks(spec_id)? {
        if check.watched_paths.is_empty() || (check.stale && !recoverable.contains(&check.id)) {
            continue;
        }
        let matches = compute_input_digest(workspace, &check.watched_paths)? == check.input_digest;
        match (check.stale, matches) {
            (false, false) => newly_stale.push(check.id),
            (true, true) => restored.push(check.id),
            _ => {}
        }
    }

    if !newly_stale.is_empty() || !restored.is_empty() {
        store.update_staleness(spec_id, &newly_stale, &restored)?;
    }

    Ok(newly_stale)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{AcStatus, AcceptanceCriterion, Check, CheckExecutor, CheckPhase, Spec};
    use std::io::Write;
    use tempfile::tempdir;

    #[test]
    fn digest_is_deterministic_and_sensitive_to_changes() {
        let dir = tempdir().unwrap();
        let workspace = dir.path();
        fs::write(workspace.join("a.txt"), b"hello").unwrap();
        fs::create_dir_all(workspace.join("src")).unwrap();
        fs::write(workspace.join("src").join("b.rs"), b"fn main() {}").unwrap();

        let empty = compute_input_digest(workspace, &[]).unwrap();
        assert_eq!(
            empty,
            blake3::hash(b"stack-spec:empty-watch-set").to_hex().to_string()
        );

        let first = compute_input_digest(
            workspace,
            &["src".to_string(), "./a.txt".to_string(), "missing.txt".to_string()],
        )
        .unwrap();
        let second = compute_input_digest(
            workspace,
            &["missing.txt".to_string(), "a.txt".to_string(), "src/".to_string()],
        )
        .unwrap();
        assert_eq!(first, second);

        fs::write(workspace.join("a.txt"), b"changed").unwrap();
        let changed = compute_input_digest(workspace, &["a.txt".to_string(), "src".to_string()])
            .unwrap();
        assert_ne!(first, changed);

        // `.git` and `target` directories are ignored inside watched dirs.
        fs::create_dir_all(workspace.join("target")).unwrap();
        fs::write(workspace.join("target").join("junk"), b"junk").unwrap();
        fs::create_dir_all(workspace.join(".git")).unwrap();
        fs::write(workspace.join(".git").join("HEAD"), b"ref").unwrap();
        let after_ignored =
            compute_input_digest(workspace, &["a.txt".to_string(), "src".to_string()]).unwrap();
        assert_eq!(changed, after_ignored);

        assert!(compute_input_digest(workspace, &["../outside".to_string()]).is_err());
    }

    #[test]
    fn digest_rejects_absolute_paths_and_escapes() {
        let dir = tempdir().unwrap();
        let workspace = dir.path();
        fs::write(workspace.join("a.txt"), b"hello").unwrap();

        for raw in [
            "/etc/passwd".to_string(),
            "\\windows\\system32".to_string(),
            "../outside".to_string(),
            "sub/../../outside".to_string(),
            "a/../b".to_string(),
            Path::new("/tmp/absolute").to_string_lossy().to_string(),
        ] {
            let err = compute_input_digest(workspace, std::slice::from_ref(&raw)).unwrap_err();
            assert!(
                matches!(err, SpecError::InvalidInput(_)),
                "expected InvalidInput for {raw:?}, got {err:?}"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn digest_rejects_symlinks_escaping_workspace() {
        use std::os::unix::fs::symlink;

        let dir = tempdir().unwrap();
        let workspace = dir.path().join("workspace");
        let outside = dir.path().join("outside");
        fs::create_dir_all(&workspace).unwrap();
        fs::create_dir_all(&outside).unwrap();
        fs::write(outside.join("secret.txt"), b"secret").unwrap();
        fs::write(workspace.join("inside.txt"), b"ok").unwrap();

        // Direct watched symlink escaping the workspace.
        symlink(outside.join("secret.txt"), workspace.join("escape.txt")).unwrap();
        let err = compute_input_digest(&workspace, &["escape.txt".to_string()]).unwrap_err();
        assert!(matches!(err, SpecError::InvalidInput(_)));

        // Symlink discovered during a directory walk escaping the workspace.
        fs::create_dir_all(workspace.join("dir")).unwrap();
        symlink(outside.join("secret.txt"), workspace.join("dir").join("escape.txt")).unwrap();
        let err = compute_input_digest(&workspace, &["dir".to_string()]).unwrap_err();
        assert!(matches!(err, SpecError::InvalidInput(_)));

        // Symlink staying inside the workspace is allowed.
        symlink(workspace.join("inside.txt"), workspace.join("alias.txt")).unwrap();
        assert!(compute_input_digest(&workspace, &["alias.txt".to_string()]).is_ok());
    }

    #[test]
    fn refresh_staleness_marks_changed_checks_and_ac_stale() {
        let dir = tempdir().unwrap();
        let workspace = dir.path();
        let mut file = fs::File::create(workspace.join("watched.txt")).unwrap();
        file.write_all(b"v1").unwrap();

        let mut store = Store::open_in_memory().unwrap();
        let spec = Spec::new("Stale", "Detect changes");
        let spec_id = spec.id.clone();
        store.create_spec(&spec).unwrap();
        let ac = AcceptanceCriterion::new(&spec_id, "AC-1", "watched check", None);
        store.add_ac(&ac).unwrap();

        let digest = compute_input_digest(workspace, &["watched.txt".to_string()]).unwrap();
        let mut check = Check::new(&spec_id, CheckPhase::After, "true", 0, true, 1, digest);
        check.ac_id = Some(ac.id.clone());
        check.watched_paths = vec!["watched.txt".to_string()];
        check.executor = CheckExecutor::Harness;
        store.record_check(&check).unwrap();
        store.update_ac_status(&ac.id, AcStatus::Passing).unwrap();

        // No change -> nothing stale.
        assert!(refresh_staleness(&mut store, &spec_id, workspace).unwrap().is_empty());
        assert!(!store.list_checks(&spec_id).unwrap()[0].stale);

        // Modify watched file -> stale check + AC status updated.
        fs::write(workspace.join("watched.txt"), b"v2").unwrap();
        let stale_ids = refresh_staleness(&mut store, &spec_id, workspace).unwrap();
        assert_eq!(stale_ids, vec![check.id.clone()]);
        assert!(store.list_checks(&spec_id).unwrap()[0].stale);
        assert_eq!(
            store.list_active_acs(&spec_id).unwrap()[0].status,
            AcStatus::Stale
        );

        // Second refresh is idempotent.
        assert!(refresh_staleness(&mut store, &spec_id, workspace).unwrap().is_empty());
        assert!(store.list_checks(&spec_id).unwrap()[0].stale);

        // Restoring the verified content restores the proof.
        fs::write(workspace.join("watched.txt"), b"v1").unwrap();
        refresh_staleness(&mut store, &spec_id, workspace).unwrap();
        assert!(!store.list_checks(&spec_id).unwrap()[0].stale);
        assert_eq!(store.list_active_acs(&spec_id).unwrap()[0].status, AcStatus::Passing);

        // A check that went stale for another reason stays stale.
        store.mark_check_stale(&check.id).unwrap();
        refresh_staleness(&mut store, &spec_id, workspace).unwrap();
        assert!(store.list_checks(&spec_id).unwrap()[0].stale);
    }
}
