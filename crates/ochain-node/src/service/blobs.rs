use super::*;
use crate::archive_db::{
    MAX_ARCHIVE_BYTES, MAX_TEMP_DATA_B64_LEN, MAX_TEMP_DATA_PREIMAGE_BYTES,
};

pub(super) enum BlobOutcome {
    Valid(BatchPayload, Option<Vec<u8>>),
    Invalid,
}

pub(super) fn archive_fetch_timeout(max_bytes: usize) -> Duration {
    if max_bytes > MAX_ARCHIVE_BYTES {
        Duration::from_secs(45)
    } else {
        Duration::from_secs(10)
    }
}

pub(super) enum ArchiveSource {
    Bridge(reqwest::Url),
    Trusted(String),
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ArchiveOrigin {
    External,
    LocalRejected,
    LocalCanonical,
}

fn extract_canonical_blob_from_temp_preimage(
    td_preimage: &[u8],
    expected_blob_sha: &[u8; 32],
) -> Option<Vec<u8>> {
    if td_preimage.len() < 2
        || td_preimage.first() != Some(&b'"')
        || td_preimage.last() != Some(&b'"')
    {
        return None;
    }
    let inner = &td_preimage[1..td_preimage.len() - 1];
    if inner.is_empty() || inner.len() > MAX_TEMP_DATA_B64_LEN {
        return None;
    }
    let inner_str = std::str::from_utf8(inner).ok()?;
    let decoded = base64::engine::general_purpose::STANDARD.decode(inner).ok()?;
    if decoded.is_empty()
        || decoded.len() > MAX_ARCHIVE_BYTES
        || base64::engine::general_purpose::STANDARD.encode(&decoded) != inner_str
    {
        return None;
    }
    (<[u8; 32]>::from(Sha256::digest(&decoded)) == *expected_blob_sha).then_some(decoded)
}

#[cfg(test)]
tokio::task_local! {
    pub(super) static TEST_BRIDGE_VERIFY_TOKEN: String;
}

impl SharedNodeState {
    pub(super) fn collect_archive_sources(
        &self,
        peer_route_prefix: &str,
        sha: &str,
    ) -> Vec<(String, ArchiveSource)> {
        let mut sources: Vec<(String, ArchiveSource)> = Vec::new();
        if let Ok(url) =
            crate::bridge_client::endpoint(&self.opts.bridge_url, &format!("/blob/{sha}"), &[])
        {
            let key = url.to_string();
            sources.push((key, ArchiveSource::Bridge(url)));
        }
        for base in self
            .opts
            .archive_peers
            .iter()
            .map(String::as_str)
            .chain(self.opts.bft_peers.iter().map(String::as_str))
            .chain(self.opts.follower_peers.iter().map(String::as_str))
            .filter_map(sanitize_peer_url)
            .filter(|base| !self.is_self_peer_url(base))
        {
            let url = format!("{base}/{peer_route_prefix}/{sha}");
            sources.push((url.clone(), ArchiveSource::Trusted(url)));
        }
        sources
    }

    async fn fetch_from_archive_sources(
        &self,
        sources: Vec<(String, ArchiveSource)>,
        expected_digest: [u8; 32],
        max_bytes: usize,
        label: &'static str,
    ) -> Option<Vec<u8>> {
        let matching = |bytes: &[u8]| <[u8; 32]>::from(Sha256::digest(bytes)) == expected_digest;
        let timeout = archive_fetch_timeout(max_bytes);
        let mut tried = HashSet::new();
        for (key, source) in sources {
            if !tried.insert(key) {
                continue;
            }
            let (source_tag, req) = match source {
                ArchiveSource::Bridge(url) => ("bridge".to_string(), crate::bridge_client::get(url)),
                ArchiveSource::Trusted(url) => {
                    let tag = reqwest::Url::parse(&url)
                        .ok()
                        .map(|u| u.origin().ascii_serialization())
                        .unwrap_or_else(|| "peer".to_string());
                    (tag, self.http.get(&url))
                }
            };
            let response = match req.timeout(timeout).send().await {
                Ok(resp) => resp,
                Err(err) => {
                    let reason = crate::http_util::sanitize_reqwest_error(err);
                    tracing::debug!(source = %source_tag, label, %reason, "archive fetch transport error");
                    continue;
                }
            };
            if !response.status().is_success() {
                if response.status() != reqwest::StatusCode::NOT_FOUND {
                    tracing::debug!(
                        source = %source_tag,
                        label,
                        status = %response.status(),
                        "archive fetch returned non-success status"
                    );
                }
                continue;
            }
            match crate::http_util::read_reqwest_body_limited_with_timeout(
                response, max_bytes, timeout, label,
            )
            .await
            {
                Ok(raw) if matching(&raw) => return Some(raw),
                Ok(_) => {
                    tracing::warn!(
                        source = %source_tag,
                        label,
                        "archive source returned blob with mismatched sha256 digest"
                    );
                }
                Err(reason) => {
                    tracing::debug!(
                        source = %source_tag,
                        label,
                        %reason,
                        "archive fetch body read failed"
                    );
                }
            }
        }
        None
    }

    async fn resolve_temp_data_preimage(
        &self,
        expected_tdh: [u8; 32],
    ) -> eyre::Result<Option<Vec<u8>>> {
        let tdh_hex = hex::encode(expected_tdh);
        let db = self.archive_db.clone();
        let hex_clone = tdh_hex.clone();
        if let Ok(Ok(Some(existing))) =
            tokio::task::spawn_blocking(move || db.get_temp_data(&hex_clone)).await
        {
            return Ok(Some(existing));
        }
        let sources = self.collect_archive_sources("archive/temp_data", &tdh_hex);
        let Some(raw) = self
            .fetch_from_archive_sources(
                sources,
                expected_tdh,
                MAX_TEMP_DATA_PREIMAGE_BYTES,
                "archive temp_data response",
            )
            .await
        else {
            return Ok(None);
        };
        self.put_temp_data_archive_blocking(expected_tdh, raw.clone())
            .await?;
        self.notify_bridge_blob_verified(expected_tdh).await;
        Ok(Some(raw))
    }

    /// Only the manifest digest identifies authoritative bytes. An unavailable copy
    /// says nothing about the validity of this or any subsequent candidate, whereas
    /// an authentic preimage failing size, `temp_data_hash`, or codec checks is invalid.
    pub(super) async fn batch_payload(
        &self,
        event: &BridgeBatchEvent,
        digest: [u8; 32],
        expected_temp_data_hash: Option<[u8; 32]>,
    ) -> eyre::Result<BlobOutcome> {
        let matching = |bytes: &[u8]| <[u8; 32]>::from(Sha256::digest(bytes)) == digest;
        let inline = event
            .blob_base64
            .as_ref()
            .and_then(|s| base64::engine::general_purpose::STANDARD.decode(s).ok());

        if event.manifest.author_kind == AuthorKind::Peasant {
            let raw = if let Some(raw) = inline {
                raw
            } else if event.blob_source.as_deref() == Some("omitted") {
                match self
                    .fetch_local_bridge_blob(digest, ochain_types::MAX_PEASANT_BLOB_BYTES)
                    .await?
                {
                    Some(raw) => raw,
                    None => {
                        let sha = hex::encode(digest);
                        let reason = format!("local bridge missing omitted peasant blob sha256={sha}");
                        self.runtime.write().sync_issue = Some(reason.clone());
                        return Err(eyre::eyre!(reason));
                    }
                }
            } else {
                return Ok(BlobOutcome::Invalid);
            };
            if raw.len() > ochain_types::MAX_PEASANT_BLOB_BYTES {
                return Ok(BlobOutcome::Invalid);
            }
            let Ok(payload) = decode_batch(&raw, &digest) else {
                return Ok(BlobOutcome::Invalid);
            };
            return Ok(BlobOutcome::Valid(payload, Some(raw)));
        }

        let Some(expected_tdh) = expected_temp_data_hash else {
            return Ok(BlobOutcome::Invalid);
        };

        if let Some(ref raw) = inline
            && matching(raw)
            && raw.len() > MAX_ARCHIVE_BYTES
        {
            // Authentic preimage of `blob_sha256` exceeds `MAX_COMPRESSED_BATCH_BYTES`;
            // reject deterministically instead of stalling L1 DAG sync.
            return Ok(BlobOutcome::Invalid);
        }

        if event.blob_source.as_deref() == Some("temp_data_invalid")
            && let Some(td_preimage) = self.resolve_temp_data_preimage(expected_tdh).await?
        {
            if let Some(valid_blob_bytes) =
                extract_canonical_blob_from_temp_preimage(&td_preimage, &digest)
                && let Ok(payload) = decode_batch(&valid_blob_bytes, &digest)
            {
                return Ok(BlobOutcome::Valid(payload, Some(valid_blob_bytes)));
            }
            return Ok(BlobOutcome::Invalid);
        }

        if let Some((bytes, origin)) = self.try_archived_bytes(digest, inline).await? {
            if ochain_types::obyte_temp_data_hash_bytes(&bytes) != expected_tdh {
                if origin == ArchiveOrigin::External {
                    // Archive rejected active-BP candidates into the quota-bounded
                    // rejected tier so cold followers can replay rejections without risking canonical storage.
                    self.put_rejected_archive_blocking(digest, bytes).await?;
                }
                let _ = self.resolve_temp_data_preimage(expected_tdh).await;
                return Ok(BlobOutcome::Invalid);
            }
            return match decode_batch(&bytes, &digest) {
                Ok(payload) => {
                    // Promote both external and previously-rejected blobs to canonical on acceptance.
                    let raw_for_canonical = (origin != ArchiveOrigin::LocalCanonical).then_some(bytes);
                    Ok(BlobOutcome::Valid(payload, raw_for_canonical))
                }
                Err(_) => {
                    if origin == ArchiveOrigin::External {
                        self.put_rejected_archive_blocking(digest, bytes).await?;
                    }
                    Ok(BlobOutcome::Invalid)
                }
            };
        }

        if let Some(td_preimage) = self.resolve_temp_data_preimage(expected_tdh).await? {
            if let Some(valid_blob_bytes) =
                extract_canonical_blob_from_temp_preimage(&td_preimage, &digest)
                && let Ok(payload) = decode_batch(&valid_blob_bytes, &digest)
            {
                return Ok(BlobOutcome::Valid(payload, Some(valid_blob_bytes)));
            }
            return Ok(BlobOutcome::Invalid);
        }

        let sha = hex::encode(digest);
        let reason = format!("awaiting archive sha256={sha}");
        self.runtime.write().sync_issue = Some(reason.clone());
        Err(eyre::eyre!(reason))
    }

    async fn fetch_local_bridge_blob(
        &self,
        digest: [u8; 32],
        max_bytes: usize,
    ) -> eyre::Result<Option<Vec<u8>>> {
        let sha = hex::encode(digest);
        let url =
            crate::bridge_client::endpoint(&self.opts.bridge_url, &format!("/blob/{sha}"), &[])?;
        let response = crate::bridge_client::get(url)
            .timeout(Duration::from_secs(5))
            .send()
            .await?;
        if response.status() == reqwest::StatusCode::NOT_FOUND {
            return Ok(None);
        }
        eyre::ensure!(
            response.status().is_success(),
            "local bridge /blob/{sha} returned status {}",
            response.status()
        );
        let raw = crate::http_util::read_reqwest_body_limited(
            response,
            max_bytes,
            "local bridge blob response",
        )
        .await
        .map_err(|e| eyre::eyre!(e))?;
        eyre::ensure!(
            <[u8; 32]>::from(Sha256::digest(&raw)) == digest,
            "local bridge /blob/{sha} returned mismatched digest"
        );
        Ok(Some(raw))
    }

    pub(super) async fn notify_bridge_blob_verified(&self, digest: [u8; 32]) {
        let sha = hex::encode(digest);
        let url = match crate::bridge_client::endpoint(&self.opts.bridge_url, "/blob/verify", &[]) {
            Ok(url) => url,
            Err(err) => {
                tracing::warn!(%sha, %err, "failed to construct bridge /blob/verify URL");
                return;
            }
        };
        #[cfg(test)]
        let test_req = TEST_BRIDGE_VERIFY_TOKEN
            .try_with(|tok| {
                self.http
                    .post(url.clone())
                    .header("x-ochain-bridge-read-token", tok)
            })
            .ok();
        #[cfg(not(test))]
        let test_req: Option<reqwest::RequestBuilder> = None;
        let req = if let Some(req) = test_req {
            req
        } else {
            match crate::bridge_client::post_verify(url.as_str()) {
                Ok(req) => req,
                Err(err) => {
                    tracing::warn!(%sha, %err, "failed to authorize bridge /blob/verify request");
                    return;
                }
            }
        };
        match req
            .timeout(Duration::from_secs(3))
            .json(&serde_json::json!({ "sha256": sha }))
            .send()
            .await
        {
            Ok(resp) if resp.status().is_success() => {}
            Ok(resp) => {
                tracing::warn!(
                    %sha,
                    status = %resp.status(),
                    "bridge /blob/verify returned non-success status"
                );
            }
            Err(err) => {
                let reason = crate::http_util::sanitize_reqwest_error(err);
                tracing::warn!(%sha, %reason, "bridge /blob/verify notification failed");
            }
        }
    }

    async fn get_archive_with_tier_blocking(
        &self,
        sha: String,
    ) -> eyre::Result<Option<(Vec<u8>, bool)>> {
        let db = self.archive_db.clone();
        tokio::task::spawn_blocking(move || db.get_with_tier(&sha)).await?
    }

    async fn try_archived_bytes(
        &self,
        digest: [u8; 32],
        inline: Option<Vec<u8>>,
    ) -> eyre::Result<Option<(Vec<u8>, ArchiveOrigin)>> {
        let sha = hex::encode(digest);
        let matching = |bytes: &[u8]| <[u8; 32]>::from(Sha256::digest(bytes)) == digest;
        let maybe_bytes = if let Some(raw) = inline.filter(|bytes| matching(bytes)) {
            Some((raw, ArchiveOrigin::External))
        } else if let Ok(Some((raw, is_canonical))) =
            self.get_archive_with_tier_blocking(sha.clone()).await
        {
            let origin = if is_canonical {
                ArchiveOrigin::LocalCanonical
            } else {
                ArchiveOrigin::LocalRejected
            };
            Some((raw, origin))
        } else {
            let sources = self.collect_archive_sources("archive/batch", &sha);
            self.fetch_from_archive_sources(
                sources,
                digest,
                MAX_ARCHIVE_BYTES,
                "archive batch response",
            )
            .await
            .map(|raw| (raw, ArchiveOrigin::External))
        };
        let Some((bytes, origin)) = maybe_bytes else {
            return Ok(None);
        };
        if bytes.len() > MAX_ARCHIVE_BYTES {
            return Err(eyre::eyre!("unsupported archival size for sha256={sha}"));
        }
        Ok(Some((bytes, origin)))
    }

    pub(super) async fn archived_bytes(
        &self,
        digest: [u8; 32],
        inline: Option<Vec<u8>>,
    ) -> eyre::Result<Vec<u8>> {
        if let Some((bytes, origin)) = self.try_archived_bytes(digest, inline).await? {
            if origin != ArchiveOrigin::LocalCanonical {
                self.put_archive_blocking(digest, bytes.clone()).await?;
            }
            return Ok(bytes);
        }
        let sha = hex::encode(digest);
        let reason = format!("awaiting archive sha256={sha}");
        self.runtime.write().sync_issue = Some(reason.clone());
        Err(eyre::eyre!(reason))
    }
}
