use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use eyre::eyre;
// Matches the bridge `temp_data` base64 transport bound (`(4 * ceil(4 MiB / 3) / 4) * 3 = 4_194_306`).
// Invalid protocol-sized candidates must remain replayable by a cold follower after `temp_data` purge.
pub const MAX_ARCHIVE_BYTES: usize = (4 * 1024 * 1024usize).div_ceil(3) * 3;
pub const MAX_TEMP_DATA_B64_LEN: usize = (MAX_ARCHIVE_BYTES / 3) * 4;
// Upper bound on UTF-8 bytes of Obyte v4 `getJsonSourceString(tp.data)` when `data_length <= MAX_TEMP_DATA_B64_LEN`
// (worst case: every UTF-16 unit escaped as 6-byte `\uXXXX` plus JSON container framing).
pub const MAX_TEMP_DATA_PREIMAGE_BYTES: usize = MAX_TEMP_DATA_B64_LEN * 6 + 65_536;
pub const DEFAULT_MAX_REJECTED_ARCHIVE_BYTES: u64 = 512 * 1024 * 1024;
pub const DEFAULT_MAX_TEMP_DATA_ARCHIVE_BYTES: u64 = 512 * 1024 * 1024;
use sha2::{Digest, Sha256};

fn env_quota_bytes(var: &str, default: u64) -> u64 {
    std::env::var(var)
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
        .filter(|&v| v > 0)
        .unwrap_or(default)
}

fn open_regular_file_nofollow(path: &Path) -> eyre::Result<Option<fs::File>> {
    let mut opts = fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    let file = match opts.open(path) {
        Ok(file) => file,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(err.into()),
    };
    let meta = file.metadata()?;
    eyre::ensure!(
        meta.is_file(),
        "archive entry {} is not a regular file",
        path.display()
    );
    Ok(Some(file))
}

fn enforce_dir_quota(dir: &Path, max_bytes: u64, protect: Option<&Path>, label: &str) {
    let Ok(buckets) = fs::read_dir(dir) else {
        return;
    };
    let mut entries: Vec<(SystemTime, u64, PathBuf)> = Vec::new();
    let mut total: u64 = 0;
    for bucket in buckets.flatten() {
        let bucket_path = bucket.path();
        let Ok(bucket_meta) = fs::symlink_metadata(&bucket_path) else {
            continue;
        };
        if !bucket_meta.is_dir() {
            continue;
        }
        let Ok(files) = fs::read_dir(&bucket_path) else {
            continue;
        };
        for entry in files.flatten() {
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) != Some("zst") {
                continue;
            }
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            if !meta.is_file() {
                continue;
            }
            let len = meta.len();
            let mtime = meta.modified().unwrap_or(SystemTime::UNIX_EPOCH);
            total = total.saturating_add(len);
            entries.push((mtime, len, path));
        }
    }
    if total <= max_bytes {
        return;
    }
    entries.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.2.cmp(&b.2)));
    let mut evicted = 0usize;
    for (_, len, path) in entries {
        if total <= max_bytes {
            break;
        }
        if protect.is_some_and(|p| p == path) {
            continue;
        }
        if fs::remove_file(&path).is_ok() {
            total = total.saturating_sub(len);
            evicted += 1;
        }
    }
    if evicted > 0 || total > max_bytes {
        tracing::warn!(
            archive = label,
            evicted,
            remaining_bytes = total,
            max_bytes,
            "ArchiveDb non-canonical quota exceeded; evicted oldest archive entries"
        );
    }
}

#[derive(Debug, Clone)]
pub struct ArchiveDb {
    root: PathBuf,
    max_rejected_bytes: u64,
    max_temp_data_bytes: u64,
}

impl ArchiveDb {
    pub fn new(root: impl Into<PathBuf>) -> eyre::Result<Self> {
        Self::with_quotas(
            root,
            env_quota_bytes(
                "OCHAIN_MAX_REJECTED_ARCHIVE_BYTES",
                DEFAULT_MAX_REJECTED_ARCHIVE_BYTES,
            ),
            env_quota_bytes(
                "OCHAIN_MAX_TEMP_DATA_ARCHIVE_BYTES",
                DEFAULT_MAX_TEMP_DATA_ARCHIVE_BYTES,
            ),
        )
    }

    pub fn with_quotas(
        root: impl Into<PathBuf>,
        max_rejected_bytes: u64,
        max_temp_data_bytes: u64,
    ) -> eyre::Result<Self> {
        let root = root.into();
        fs::create_dir_all(&root)?;
        Ok(Self {
            root,
            max_rejected_bytes: max_rejected_bytes.max(1),
            max_temp_data_bytes: max_temp_data_bytes.max(1),
        })
    }

    fn clean_digest(sha256_hex: &str) -> eyre::Result<String> {
        let clean = sha256_hex.trim().to_ascii_lowercase();
        if clean.len() != 64 || !clean.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(eyre!("invalid sha256 hex digest: {sha256_hex}"));
        }
        Ok(clean)
    }

    fn path_for(&self, sha256_hex: &str) -> eyre::Result<PathBuf> {
        let clean = Self::clean_digest(sha256_hex)?;
        Ok(self.root.join(&clean[..2]).join(format!("{clean}.zst")))
    }

    fn rejected_path_for(&self, sha256_hex: &str) -> eyre::Result<PathBuf> {
        let clean = Self::clean_digest(sha256_hex)?;
        Ok(self
            .root
            .join("rejected")
            .join(&clean[..2])
            .join(format!("{clean}.zst")))
    }

    fn read_verified_blob(&self, path: &Path, sha256_hex: &str) -> eyre::Result<Option<Vec<u8>>> {
        let Some(file) = open_regular_file_nofollow(path)? else {
            return Ok(None);
        };
        let mut data = Vec::new();
        file.take(MAX_ARCHIVE_BYTES as u64 + 1)
            .read_to_end(&mut data)?;
        eyre::ensure!(
            data.len() <= MAX_ARCHIVE_BYTES,
            "oversized archive entry {sha256_hex}"
        );
        let expected = hex::decode(sha256_hex.trim().to_ascii_lowercase())?;
        let actual = Sha256::digest(&data);
        if actual.as_slice() != expected.as_slice() {
            return Err(eyre!("corrupt archive entry on disk for {sha256_hex}"));
        }
        Ok(Some(data))
    }

    pub fn put(&self, expected_sha256: &[u8; 32], compressed: &[u8]) -> eyre::Result<()> {
        if compressed.len() > MAX_ARCHIVE_BYTES {
            return Err(eyre!("compressed blob exceeds {MAX_ARCHIVE_BYTES} bytes"));
        }
        let actual: [u8; 32] = Sha256::digest(compressed).into();
        if &actual != expected_sha256 {
            return Err(eyre!("archive put digest mismatch"));
        }
        let hex_digest = hex::encode(expected_sha256);
        let final_path = self.path_for(&hex_digest)?;
        if self
            .read_verified_blob(&final_path, &hex_digest)
            .is_ok_and(|existing| existing.is_some())
        {
            fs::File::open(final_path.parent().unwrap())?.sync_all()?;
            if let Ok(rej) = self.rejected_path_for(&hex_digest) {
                let _ = fs::remove_file(rej);
            }
            return Ok(());
        }
        let parent = final_path.parent().unwrap();
        fs::create_dir_all(parent)?;
        fs::File::open(&self.root)?.sync_all()?;
        let mut file = tempfile::NamedTempFile::new_in(parent)?;
        file.write_all(compressed)?;
        file.as_file().sync_all()?;
        file.persist(&final_path)?;
        fs::File::open(parent)?.sync_all()?;
        if let Ok(rej) = self.rejected_path_for(&hex_digest) {
            let _ = fs::remove_file(rej);
        }
        Ok(())
    }

    /// Archives a rejected active-BP candidate blob in a dedicated quota-bounded tier so
    /// cold followers can deterministically replay rejections without risking canonical
    /// finalized batch storage or unbounded disk exhaustion.
    pub fn put_rejected(&self, expected_sha256: &[u8; 32], compressed: &[u8]) -> eyre::Result<()> {
        if compressed.len() > MAX_ARCHIVE_BYTES {
            return Err(eyre!("compressed blob exceeds {MAX_ARCHIVE_BYTES} bytes"));
        }
        let actual: [u8; 32] = Sha256::digest(compressed).into();
        if &actual != expected_sha256 {
            return Err(eyre!("archive put digest mismatch"));
        }
        let hex_digest = hex::encode(expected_sha256);
        let canonical_path = self.path_for(&hex_digest)?;
        if self
            .read_verified_blob(&canonical_path, &hex_digest)
            .is_ok_and(|existing| existing.is_some())
        {
            return Ok(());
        }
        let final_path = self.rejected_path_for(&hex_digest)?;
        if self
            .read_verified_blob(&final_path, &hex_digest)
            .is_ok_and(|existing| existing.is_some())
        {
            fs::File::open(final_path.parent().unwrap())?.sync_all()?;
            return Ok(());
        }
        let parent = final_path.parent().unwrap();
        fs::create_dir_all(parent)?;
        fs::File::open(&self.root)?.sync_all()?;
        fs::File::open(self.root.join("rejected"))?.sync_all()?;
        let mut file = tempfile::NamedTempFile::new_in(parent)?;
        file.write_all(compressed)?;
        file.as_file().sync_all()?;
        file.persist(&final_path)?;
        fs::File::open(parent)?.sync_all()?;
        enforce_dir_quota(
            &self.root.join("rejected"),
            self.max_rejected_bytes,
            Some(&final_path),
            "rejected_bp",
        );
        Ok(())
    }

    pub fn get_with_tier(&self, sha256_hex: &str) -> eyre::Result<Option<(Vec<u8>, bool)>> {
        let canonical = self.path_for(sha256_hex)?;
        if let Some(data) = self.read_verified_blob(&canonical, sha256_hex)? {
            return Ok(Some((data, true)));
        }
        let rejected = self.rejected_path_for(sha256_hex)?;
        Ok(self
            .read_verified_blob(&rejected, sha256_hex)?
            .map(|data| (data, false)))
    }

    pub fn get(&self, sha256_hex: &str) -> eyre::Result<Option<Vec<u8>>> {
        Ok(self.get_with_tier(sha256_hex)?.map(|(data, _)| data))
    }

    fn temp_data_path_for(&self, sha256_hex: &str) -> eyre::Result<PathBuf> {
        let clean = Self::clean_digest(sha256_hex)?;
        Ok(self
            .root
            .join("temp_data")
            .join(&clean[..2])
            .join(format!("{clean}.zst")))
    }

    /// Archives a verified Obyte v4 `temp_data` JSON source preimage (`SHA256 == temp_data_hash`),
    /// zstd-compressed on disk so cold followers after 24h `purgeTempData` can deterministically
    /// prove non-canonical or mismatched `temp_data` payloads (quota-bounded).
    pub fn put_temp_data(&self, expected_sha256: &[u8; 32], raw_preimage: &[u8]) -> eyre::Result<()> {
        if raw_preimage.len() > MAX_TEMP_DATA_PREIMAGE_BYTES {
            return Err(eyre!(
                "temp_data preimage exceeds {MAX_TEMP_DATA_PREIMAGE_BYTES} bytes"
            ));
        }
        let actual: [u8; 32] = Sha256::digest(raw_preimage).into();
        if &actual != expected_sha256 {
            return Err(eyre!("temp_data archive put digest mismatch"));
        }
        let hex_digest = hex::encode(expected_sha256);
        let final_path = self.temp_data_path_for(&hex_digest)?;
        if self
            .get_temp_data(&hex_digest)
            .is_ok_and(|existing| existing.is_some())
        {
            fs::File::open(final_path.parent().unwrap())?.sync_all()?;
            return Ok(());
        }
        let encoded = ochain_types::compress_zstd(raw_preimage, 1)?;
        let parent = final_path.parent().unwrap();
        fs::create_dir_all(parent)?;
        fs::File::open(&self.root)?.sync_all()?;
        fs::File::open(self.root.join("temp_data"))?.sync_all()?;
        let mut file = tempfile::NamedTempFile::new_in(parent)?;
        file.write_all(&encoded)?;
        file.as_file().sync_all()?;
        file.persist(&final_path)?;
        fs::File::open(parent)?.sync_all()?;
        enforce_dir_quota(
            &self.root.join("temp_data"),
            self.max_temp_data_bytes,
            Some(&final_path),
            "temp_data",
        );
        Ok(())
    }

    pub fn get_temp_data(&self, sha256_hex: &str) -> eyre::Result<Option<Vec<u8>>> {
        let path = self.temp_data_path_for(sha256_hex)?;
        let Some(file) = open_regular_file_nofollow(&path)? else {
            return Ok(None);
        };
        let bounded_file = file.take(MAX_TEMP_DATA_PREIMAGE_BYTES as u64 + 1024);
        let data =
            ochain_types::decompress_zstd_bounded(bounded_file, MAX_TEMP_DATA_PREIMAGE_BYTES)?;
        let expected = hex::decode(sha256_hex.trim().to_ascii_lowercase())?;
        let actual = Sha256::digest(&data);
        if actual.as_slice() != expected.as_slice() {
            return Err(eyre!("corrupt temp_data archive entry on disk for {sha256_hex}"));
        }
        Ok(Some(data))
    }

    #[cfg(test)]
    pub fn has(&self, sha256_hex: &str) -> bool {
        self.path_for(sha256_hex).is_ok_and(|p| p.exists())
            || self
                .rejected_path_for(sha256_hex)
                .is_ok_and(|p| p.exists())
    }

    #[cfg(test)]
    pub fn has_canonical(&self, sha256_hex: &str) -> bool {
        self.path_for(sha256_hex).is_ok_and(|p| p.exists())
    }

    #[cfg(test)]
    pub fn has_rejected(&self, sha256_hex: &str) -> bool {
        self.rejected_path_for(sha256_hex)
            .is_ok_and(|p| p.exists())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn content_addressed_roundtrip_and_corruption_detection() {
        let dir = tempfile::tempdir().unwrap();
        let db = ArchiveDb::new(dir.path().join("batches")).unwrap();
        let blob = b"compressed-batch-bytes";
        let sha: [u8; 32] = Sha256::digest(blob).into();
        let sha_hex = hex::encode(sha);

        assert!(!db.has(&sha_hex));
        db.put(&sha, blob).unwrap();
        assert!(db.has(&sha_hex));
        assert_eq!(db.get(&sha_hex).unwrap().as_deref(), Some(blob.as_slice()));
        assert!(db.get("not-a-sha").is_err());

        let wrong_sha = [0u8; 32];
        assert!(db.put(&wrong_sha, blob).is_err());

        let td_preimage = br#"{"evil":1}"#;
        let td_sha: [u8; 32] = Sha256::digest(td_preimage).into();
        let td_hex = hex::encode(td_sha);
        assert_eq!(db.get_temp_data(&td_hex).unwrap(), None);
        db.put_temp_data(&td_sha, td_preimage).unwrap();
        assert_eq!(
            db.get_temp_data(&td_hex).unwrap().as_deref(),
            Some(td_preimage.as_slice())
        );
        assert_eq!(db.get(&td_hex).unwrap(), None);
        assert!(db.put_temp_data(&wrong_sha, td_preimage).is_err());
    }

    #[test]
    fn rejected_and_temp_data_quotas_evict_oldest_without_touching_canonical_and_reject_symlinks() {
        let dir = tempfile::tempdir().unwrap();
        let db = ArchiveDb::with_quotas(dir.path().join("batches"), 100, 120).unwrap();

        let canon = vec![0xAAu8; 80];
        let canon_sha: [u8; 32] = Sha256::digest(&canon).into();
        let canon_hex = hex::encode(canon_sha);
        db.put(&canon_sha, &canon).unwrap();
        assert!(db.has_canonical(&canon_hex));

        // Write 2 rejected blobs (60 bytes each = 120 > 100 byte quota); oldest must be evicted.
        let rej1 = vec![0x11u8; 60];
        let rej1_sha: [u8; 32] = Sha256::digest(&rej1).into();
        let rej1_hex = hex::encode(rej1_sha);
        db.put_rejected(&rej1_sha, &rej1).unwrap();
        assert_eq!(db.get(&rej1_hex).unwrap().as_deref(), Some(rej1.as_slice()));
        assert!(db.has_rejected(&rej1_hex));

        std::thread::sleep(std::time::Duration::from_millis(20));
        let rej2 = vec![0x22u8; 60];
        let rej2_sha: [u8; 32] = Sha256::digest(&rej2).into();
        let rej2_hex = hex::encode(rej2_sha);
        db.put_rejected(&rej2_sha, &rej2).unwrap();
        // rej1 (60) + rej2 (60) = 120 > 100 -> rej1 evicted, rej2 kept, canonical untouched!
        assert!(!db.has_rejected(&rej1_hex), "oldest rejected blob must be evicted");
        assert!(db.has_rejected(&rej2_hex), "newest rejected blob must be retained");
        assert!(db.has_canonical(&canon_hex), "canonical blob must never be evicted");
        assert_eq!(db.get(&canon_hex).unwrap().as_deref(), Some(canon.as_slice()));

        // Promoting a rejected entry to canonical removes the rejected copy.
        db.put(&rej2_sha, &rej2).unwrap();
        assert!(db.has_canonical(&rej2_hex));
        assert!(!db.has_rejected(&rej2_hex));

        // Temp-data quota also evicts oldest entry without affecting canonical blobs.
        let td1: Vec<u8> = (0u8..200).map(|i| i.wrapping_mul(37).wrapping_add(1)).collect();
        let td1_sha: [u8; 32] = Sha256::digest(&td1).into();
        let td1_hex = hex::encode(td1_sha);
        db.put_temp_data(&td1_sha, &td1).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(20));
        let td2: Vec<u8> = (0u8..200).map(|i| i.wrapping_mul(73).wrapping_add(9)).collect();
        let td2_sha: [u8; 32] = Sha256::digest(&td2).into();
        let td2_hex = hex::encode(td2_sha);
        db.put_temp_data(&td2_sha, &td2).unwrap();
        assert_eq!(db.get_temp_data(&td1_hex).unwrap(), None, "oldest temp_data must be evicted");
        assert_eq!(db.get_temp_data(&td2_hex).unwrap().as_deref(), Some(td2.as_slice()));
        assert!(db.has_canonical(&canon_hex));

        // Unix defense-in-depth: symlinks at archive paths must be rejected via O_NOFOLLOW.
        #[cfg(unix)]
        {
            let target_file = dir.path().join("outside.bin");
            fs::write(&target_file, &canon).unwrap();
            let sym_sha: [u8; 32] = Sha256::digest(b"symlink-test").into();
            let sym_hex = hex::encode(sym_sha);
            let sym_path = db.path_for(&sym_hex).unwrap();
            fs::create_dir_all(sym_path.parent().unwrap()).unwrap();
            std::os::unix::fs::symlink(&target_file, &sym_path).unwrap();
            assert!(
                db.get(&sym_hex).is_err(),
                "O_NOFOLLOW must reject symlinked archive entries"
            );
        }
    }
}
