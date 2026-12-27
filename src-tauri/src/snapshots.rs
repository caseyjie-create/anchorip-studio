//! Clean Workspace Snapshots ("Time Machine") with running-state SQLite corruption guard,
//! device-key AES-256-GCM encryption, strict path-traversal rejection, and atomic `.rollback-staging` swap.

use crate::backup::{ArchivedProfileFile, collect_profile_files_public, is_safe_archive_rel_path};
use crate::storage::data_dir;
use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use anyhow::{Context, Result, bail};
use base64::Engine;
use chrono::{DateTime, Utc};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs;
use std::path::{Path, PathBuf};
use uuid::Uuid;

const MAX_SNAPSHOTS_PER_WORKSPACE: usize = 10;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WorkspaceSnapshotMeta {
    pub id: String,
    pub workspace_id: String,
    pub label: String,
    pub auto_created: bool,
    pub file_count: usize,
    pub payload_bytes: u64,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SnapshotPayload {
    meta: WorkspaceSnapshotMeta,
    files: Vec<ArchivedProfileFile>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct EncryptedSnapshotFile {
    format: String,
    version: u32,
    meta: WorkspaceSnapshotMeta,
    nonce_b64: String,
    ciphertext_b64: String,
}

fn validate_safe_id(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 80
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
    {
        bail!("非法标识参数");
    }
    Ok(trimmed.to_owned())
}

fn snapshots_dir_for(workspace_id: &str) -> Result<PathBuf> {
    let safe_ws = validate_safe_id(workspace_id)?;
    let dir = data_dir()?.join("workspace-snapshots").join(safe_ws);
    fs::create_dir_all(&dir)?;
    Ok(dir)
}

static SNAPSHOT_KEY_LOCK: parking_lot::Mutex<()> = parking_lot::Mutex::new(());

fn load_or_create_snapshot_key() -> Result<[u8; 32]> {
    let _guard = SNAPSHOT_KEY_LOCK.lock();
    let path = data_dir()?.join(".snapshot.key");
    if path.exists() {
        let raw = fs::read_to_string(&path).context("无法读取快照主密钥文件")?;
        let plain = crate::secrets::unseal_secret(raw.trim());
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(plain.trim())
            .context("快照主密钥解密失败：请勿替换或跨账号拷贝 .snapshot.key")?;
        if bytes.len() != 32 {
            bail!("快照主密钥长度损坏，拒绝覆盖以保护历史快照");
        }
        let mut key = [0u8; 32];
        key.copy_from_slice(&bytes);
        return Ok(key);
    }
    let mut key = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut key);
    let b64 = base64::engine::general_purpose::STANDARD.encode(key);
    let sealed = crate::secrets::seal_secret(&b64).unwrap_or(b64);
    let tmp = path.with_extension("key.tmp");
    fs::write(&tmp, sealed)?;
    fs::rename(&tmp, &path)?;
    Ok(key)
}

/// Detects whether Chromium or Firefox actively holds an OS-level profile lock.
///
/// PLATFORM INVARIANTS:
/// - On Windows, Chromium (`lockfile`) and Firefox/Camoufox (`parent.lock`) NEVER delete their
///   0-byte lock files on normal exit (they only release the unshared `CreateFileW` handle).
///   Using `.exists()` would permanently false-positive after the first browser session!
///   Instead, we probe `OpenOptions` for `ERROR_SHARING_VIOLATION` (32) / `ERROR_LOCK_VIOLATION` (33).
/// - On macOS/Linux, Chromium creates `SingletonLock` as a dangling symlink (`<host>-<pid>`) and
///   Firefox creates `lock` (`127.0.0.1:+<pid>`), where `Path::exists()` returns `false`!
///   We inspect `symlink_metadata` + `read_link` and verify whether `<pid>` is alive.
pub fn has_browser_profile_lock(profile_dir: &Path) -> bool {
    if !profile_dir.is_dir() {
        return false;
    }

    #[cfg(windows)]
    {
        for name in ["lockfile", "parent.lock", "SingletonLock"] {
            let p = profile_dir.join(name);
            if !p.exists() {
                continue;
            }
            match fs::OpenOptions::new().read(true).write(true).open(&p) {
                Ok(_file) => {
                    // File is not held exclusively by any running browser process.
                }
                Err(err) => {
                    if matches!(err.raw_os_error(), Some(32 | 33))
                        || err.kind() == std::io::ErrorKind::PermissionDenied
                    {
                        return true;
                    }
                }
            }
        }
        false
    }

    #[cfg(not(windows))]
    {
        let sl = profile_dir.join("SingletonLock");
        if let Ok(meta) = fs::symlink_metadata(&sl) {
            if meta.file_type().is_symlink() {
                if let Ok(target) = fs::read_link(&sl) {
                    let s = target.to_string_lossy();
                    if let Some((_, pid_str)) = s.rsplit_once('-')
                        && let Ok(pid) = pid_str.trim().parse::<u32>()
                    {
                        if anchor_gateway::is_pid_alive(pid) {
                            return true;
                        }
                    } else {
                        return true;
                    }
                } else {
                    return true;
                }
            } else {
                return true;
            }
        }

        let ff_symlink = profile_dir.join("lock");
        if let Ok(meta) = fs::symlink_metadata(&ff_symlink)
            && meta.file_type().is_symlink()
            && let Ok(target) = fs::read_link(&ff_symlink)
        {
            let s = target.to_string_lossy();
            if let Some((_, pid_part)) = s.rsplit_once(':')
                && let Ok(pid) = pid_part.trim_start_matches('+').trim().parse::<u32>()
            {
                if anchor_gateway::is_pid_alive(pid) {
                    return true;
                }
            } else {
                return true;
            }
        }
        false
    }
}

pub fn create_snapshot_at(
    workspace_id: &str,
    label: &str,
    auto_created: bool,
    profile_dir: &Path,
    snapshots_root: &Path,
    key: &[u8; 32],
    is_running: bool,
) -> Result<WorkspaceSnapshotMeta> {
    let safe_ws = validate_safe_id(workspace_id)?;
    if is_running || has_browser_profile_lock(profile_dir) {
        bail!(
            "WORKSPACE_RUNNING_CLOSE_FIRST: 该工作空间浏览器正在运行中，为防止 SQLite Cookie 数据库写坏，请先关闭该浏览器窗口再打纯净快照"
        );
    }
    if !profile_dir.is_dir() {
        bail!("该工作空间尚无本地配置目录（请先启动并登录一次再打快照）");
    }

    let mut files = Vec::new();
    let mut total_bytes = 0u64;
    collect_profile_files_public(profile_dir, profile_dir, &mut files, &mut total_bytes)?;
    if files.is_empty() {
        bail!("未检测到可归档的 Cookie 或会话文件（请先打开该隔离浏览器完成登录）");
    }

    let snap_id = format!("snap_{}", &Uuid::new_v4().simple().to_string()[..12]);
    let clean_label = {
        let t = label.trim();
        if t.is_empty() {
            format!("纯净快照 {}", Utc::now().format("%m-%d %H:%M"))
        } else {
            t.chars().take(64).collect()
        }
    };
    let meta = WorkspaceSnapshotMeta {
        id: snap_id.clone(),
        workspace_id: safe_ws,
        label: clean_label,
        auto_created,
        file_count: files.len(),
        payload_bytes: total_bytes,
        created_at: Utc::now(),
    };

    let payload = SnapshotPayload {
        meta: meta.clone(),
        files,
    };
    let plaintext = serde_json::to_vec(&payload)?;
    let cipher = Aes256Gcm::new_from_slice(key).context("init snapshot cipher")?;
    let mut nonce = [0u8; 12];
    rand::thread_rng().fill_bytes(&mut nonce);
    let ciphertext = cipher
        .encrypt(Nonce::from_slice(&nonce), plaintext.as_ref())
        .map_err(|_| anyhow::anyhow!("加密快照失败"))?;

    let b64 = base64::engine::general_purpose::STANDARD;
    let envelope = EncryptedSnapshotFile {
        format: "anchorip-workspace-snapshot".to_owned(),
        version: 1,
        meta: meta.clone(),
        nonce_b64: b64.encode(nonce),
        ciphertext_b64: b64.encode(ciphertext),
    };

    fs::create_dir_all(snapshots_root)?;
    let target = snapshots_root.join(format!("{snap_id}.anchorsnap"));
    let tmp = snapshots_root.join(format!("{snap_id}.anchorsnap.tmp"));
    fs::write(&tmp, serde_json::to_string_pretty(&envelope)?)?;
    fs::rename(&tmp, &target)?;
    // Write lightweight sidecar metadata so listing snapshots never needs to parse multi-MB Base64 blobs.
    let meta_sidecar = snapshots_root.join(format!("{snap_id}.meta.json"));
    let _ = fs::write(&meta_sidecar, serde_json::to_string(&meta)?);

    prune_old_snapshots(snapshots_root, MAX_SNAPSHOTS_PER_WORKSPACE);
    Ok(meta)
}

fn prune_old_snapshots(dir: &Path, keep: usize) {
    let Ok(mut list) = list_snapshots_at(dir) else {
        return;
    };
    if list.len() <= keep {
        return;
    }
    list.sort_by_key(|a| std::cmp::Reverse(a.created_at));
    for old in list.into_iter().skip(keep) {
        if let Ok(safe_id) = validate_safe_id(&old.id) {
            let _ = fs::remove_file(dir.join(format!("{safe_id}.anchorsnap")));
            let _ = fs::remove_file(dir.join(format!("{safe_id}.meta.json")));
        }
    }
}

pub fn list_snapshots_at(dir: &Path) -> Result<Vec<WorkspaceSnapshotMeta>> {
    let mut out = Vec::new();
    let Ok(rd) = fs::read_dir(dir) else {
        return Ok(out);
    };
    for entry in rd.flatten() {
        let p = entry.path();
        if p.extension().and_then(|e| e.to_str()) != Some("anchorsnap") {
            continue;
        }
        let stem = p.file_stem().and_then(|s| s.to_str()).unwrap_or("");
        if validate_safe_id(stem).is_err() {
            continue;
        }
        let sidecar = dir.join(format!("{stem}.meta.json"));
        if let Ok(meta_raw) = fs::read_to_string(&sidecar)
            && let Ok(meta) = serde_json::from_str::<WorkspaceSnapshotMeta>(&meta_raw)
        {
            out.push(meta);
            continue;
        }
        if let Ok(raw) = fs::read_to_string(&p)
            && let Ok(env) = serde_json::from_str::<EncryptedSnapshotFile>(&raw)
            && env.format == "anchorip-workspace-snapshot"
        {
            let _ = fs::write(&sidecar, serde_json::to_string(&env.meta).unwrap_or_default());
            out.push(env.meta);
        }
    }
    out.sort_by_key(|a| std::cmp::Reverse(a.created_at));
    Ok(out)
}

pub fn restore_snapshot_at(
    snapshot_id: &str,
    profile_dir: &Path,
    snapshots_root: &Path,
    key: &[u8; 32],
    is_running: bool,
) -> Result<usize> {
    let safe_snap = validate_safe_id(snapshot_id)?;
    if is_running || has_browser_profile_lock(profile_dir) {
        bail!(
            "WORKSPACE_RUNNING_CLOSE_FIRST: 该工作空间浏览器正在运行中，请先关闭窗口再回滚纯净快照"
        );
    }

    let snap_path = snapshots_root.join(format!("{safe_snap}.anchorsnap"));
    let raw = fs::read_to_string(&snap_path).context("未找到指定纯净快照文件")?;
    let env: EncryptedSnapshotFile = serde_json::from_str(&raw).context("快照文件格式损坏")?;
    if env.format != "anchorip-workspace-snapshot" {
        bail!("无效的快照文件格式");
    }

    let b64 = base64::engine::general_purpose::STANDARD;
    let nonce = b64.decode(&env.nonce_b64).context("快照 nonce 解码失败")?;
    let ciphertext = b64
        .decode(&env.ciphertext_b64)
        .context("快照密文解码失败")?;
    if nonce.len() != 12 {
        bail!("快照 nonce 长度无效");
    }
    let cipher = Aes256Gcm::new_from_slice(key).context("init snapshot cipher")?;
    let plaintext = cipher
        .decrypt(Nonce::from_slice(&nonce), ciphertext.as_ref())
        .map_err(|_| anyhow::anyhow!("快照解密失败：本机密钥不匹配或文件已损坏"))?;
    let payload: SnapshotPayload =
        serde_json::from_slice(&plaintext).context("快照载荷解析失败")?;

    // Pre-validate every entry path & base64 payload BEFORE touching the live profile directory!
    let mut decoded_files: Vec<(String, Vec<u8>)> = Vec::with_capacity(payload.files.len());
    for item in &payload.files {
        if !is_safe_archive_rel_path(&item.rel_path) {
            bail!("快照包含非法路径（已拦截路径穿越）: {}", item.rel_path);
        }
        let bytes = b64
            .decode(&item.data_b64)
            .with_context(|| format!("快照条目解码失败: {}", item.rel_path))?;
        decoded_files.push((item.rel_path.clone(), bytes));
    }

    // Atomic staging restore: move live profile -> `.rollback-staging-<uuid>`, extract into a fresh
    // temp directory, then swap into `profile_dir`. Any error restores the original directory 100%!
    let parent = profile_dir
        .parent()
        .ok_or_else(|| anyhow::anyhow!("无法定位配置根目录"))?;
    fs::create_dir_all(parent)?;
    let suffix = &Uuid::new_v4().simple().to_string()[..10];
    let staging_new = parent.join(format!(".snapshot-extract-{suffix}"));
    let staging_backup = parent.join(format!(".rollback-staging-{suffix}"));

    let extract_res: Result<()> = (|| {
        fs::create_dir_all(&staging_new)?;
        // Preserve non-session, non-cache profile assets (such as installed Extensions, Bookmarks,
        // and custom TLS certificates) while stripping post-snapshot session/cookie/WAL files so
        // restored cookies and storage revert cleanly without destroying user extensions.
        if profile_dir.is_dir() {
            copy_unmanaged_profile_assets(profile_dir, profile_dir, &staging_new)?;
        }
        for (rel, bytes) in &decoded_files {
            let dest = staging_new.join(rel);
            if let Some(p) = dest.parent() {
                fs::create_dir_all(p)?;
            }
            fs::write(&dest, bytes)?;
        }
        Ok(())
    })();

    if let Err(err) = extract_res {
        let _ = fs::remove_dir_all(&staging_new);
        return Err(err);
    }

    let had_existing = profile_dir.exists();
    if had_existing && let Err(err) = fs::rename(profile_dir, &staging_backup) {
        let _ = fs::remove_dir_all(&staging_new);
        return Err(err).context("无法暂存当前工作空间目录（可能有文件仍被浏览器占用）");
    }

    if let Err(err) = fs::rename(&staging_new, profile_dir) {
        if had_existing {
            let _ = fs::rename(&staging_backup, profile_dir);
        }
        let _ = fs::remove_dir_all(&staging_new);
        return Err(err).context("回滚切换目录失败，已自动恢复原配置目录");
    }

    if had_existing {
        let _ = fs::remove_dir_all(&staging_backup);
    }
    Ok(decoded_files.len())
}

pub fn create_workspace_snapshot(
    workspace_id: &str,
    label: &str,
    auto_created: bool,
    profile_dir: &Path,
    is_running: bool,
) -> Result<WorkspaceSnapshotMeta> {
    let dir = snapshots_dir_for(workspace_id)?;
    let key = load_or_create_snapshot_key()?;
    create_snapshot_at(workspace_id, label, auto_created, profile_dir, &dir, &key, is_running)
}

pub fn list_workspace_snapshots(workspace_id: &str) -> Result<Vec<WorkspaceSnapshotMeta>> {
    let dir = snapshots_dir_for(workspace_id)?;
    list_snapshots_at(&dir)
}

pub fn restore_workspace_snapshot(
    workspace_id: &str,
    snapshot_id: &str,
    profile_dir: &Path,
    is_running: bool,
) -> Result<usize> {
    let dir = snapshots_dir_for(workspace_id)?;
    let key = load_or_create_snapshot_key()?;
    restore_snapshot_at(snapshot_id, profile_dir, &dir, &key, is_running)
}

pub fn delete_workspace_snapshot(workspace_id: &str, snapshot_id: &str) -> Result<()> {
    let safe_snap = validate_safe_id(snapshot_id)?;
    let dir = snapshots_dir_for(workspace_id)?;
    let path = dir.join(format!("{safe_snap}.anchorsnap"));
    if path.is_file() {
        fs::remove_file(&path)?;
    }
    let sidecar = dir.join(format!("{safe_snap}.meta.json"));
    if sidecar.is_file() {
        let _ = fs::remove_file(&sidecar);
    }
    Ok(())
}

fn copy_unmanaged_profile_assets(root: &Path, cur: &Path, staging_root: &Path) -> Result<()> {
    let Ok(rd) = fs::read_dir(cur) else {
        return Ok(());
    };
    for entry in rd.flatten() {
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if ft.is_symlink() {
            continue;
        }
        let path = entry.path();
        let name_low = entry.file_name().to_string_lossy().to_ascii_lowercase();
        if ft.is_dir() {
            if matches!(
                name_low.as_str(),
                "cache"
                    | "code cache"
                    | "gpucache"
                    | "grshadercache"
                    | "shadercache"
                    | "crashpad"
                    | "cache2"
                    | "service worker"
                    | "blob_storage"
            ) {
                continue;
            }
            copy_unmanaged_profile_assets(root, &path, staging_root)?;
        } else if ft.is_file() {
            if matches!(
                name_low.as_str(),
                "lockfile" | "parent.lock" | ".parentlock" | "singletonlock" | "devtoolsactiveport"
            ) {
                continue;
            }
            let Ok(rel) = path.strip_prefix(root) else {
                continue;
            };
            let rel_str = rel.display().to_string().replace('\\', "/");
            if crate::backup::is_managed_session_profile_rel(&rel_str) {
                continue;
            }
            let dest = staging_root.join(rel);
            if let Some(p) = dest.parent() {
                fs::create_dir_all(p)?;
            }
            let _ = fs::copy(&path, &dest);
        }
    }
    Ok(())
}

/// Computes a compact digest of a directory name for tests/sanity.
#[allow(dead_code)]
pub fn snapshot_id_hash(raw: &str) -> String {
    hex::encode(&Sha256::digest(raw.as_bytes())[..6])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn snapshot_blocks_running_profile_and_roundtrips_with_atomic_rollback() {
        let tmp = std::env::temp_dir().join(format!("anchorip_snap_test_{}", Uuid::new_v4()));
        let profile = tmp.join("profiles").join("ws_1");
        let snaps = tmp.join("snaps");
        fs::create_dir_all(profile.join("Default/Network")).unwrap();
        fs::write(profile.join("Default/Network/Cookies"), b"CLEAN_COOKIE_V1").unwrap();
        fs::write(profile.join("Default/Preferences"), b"{\"ok\":true}").unwrap();
        let key = [0x42u8; 32];

        // 1. Running browser MUST be blocked from snapshotting
        assert!(
            create_snapshot_at("ws_1", "bad", false, &profile, &snaps, &key, true).is_err()
        );
        // OS-level lock handle blocks snapshotting, while a leftover closed 0-byte `lockfile`
        // / `parent.lock` on Windows MUST NOT permanently brick snapshots after browser exit!
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            let lock_path = profile.join("lockfile");
            let held = fs::OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(true)
                .share_mode(0)
                .open(&lock_path)
                .unwrap();
            assert!(
                create_snapshot_at("ws_1", "locked", false, &profile, &snaps, &key, false).is_err(),
                "actively held exclusive lockfile handle MUST block snapshot"
            );
            drop(held);
            assert!(
                lock_path.exists(),
                "0-byte lockfile remains on disk after CloseHandle just like real Chromium/Firefox"
            );
            assert!(
                !has_browser_profile_lock(&profile),
                "released leftover lockfile on Windows MUST NOT false-positive as running"
            );
        }
        #[cfg(not(windows))]
        {
            fs::write(profile.join("SingletonLock"), b"1").unwrap();
            assert!(
                create_snapshot_at("ws_1", "locked", false, &profile, &snaps, &key, false).is_err()
            );
            fs::remove_file(profile.join("SingletonLock")).unwrap();
        }

        // Also seed an unmanaged asset (e.g. Bookmarks) to verify non-destructive snapshot restore!
        fs::write(profile.join("Default/Bookmarks"), b"{\"roots\":{}}").unwrap();

        // 2. Clean closed profile snapshots cleanly
        let meta =
            create_snapshot_at("ws_1", "登录成功", false, &profile, &snaps, &key, false).unwrap();
        assert_eq!(meta.file_count, 2);
        assert_eq!(list_snapshots_at(&snaps).unwrap().len(), 1);

        // 3. Mutate cookies, then restore snapshot -> original bytes come back AND Bookmarks stay intact!
        fs::write(profile.join("Default/Network/Cookies"), b"CORRUPTED_BY_AGENT").unwrap();
        let count = restore_snapshot_at(&meta.id, &profile, &snaps, &key, false).unwrap();
        assert_eq!(count, 2);
        assert_eq!(
            fs::read(profile.join("Default/Network/Cookies")).unwrap(),
            b"CLEAN_COOKIE_V1"
        );
        assert_eq!(
            fs::read(profile.join("Default/Bookmarks")).unwrap(),
            b"{\"roots\":{}}"
        );

        let _ = fs::remove_dir_all(&tmp);
    }
}
