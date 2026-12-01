use std::io::Read;

use alloy_primitives::B256;
use base64::Engine;
use serde_json::Value;
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::types::{BatchManifest, BatchPayload};

pub const MAX_COMPRESSED_BATCH_BYTES: usize = 2 * 1024 * 1024;
pub const MAX_UNCOMPRESSED_BATCH_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_PEASANT_BLOB_BYTES: usize = 24 * 1024;
pub const MAX_BLOCKS_PER_BATCH: usize = 256;

const JS_MAX_SAFE_INTEGER_I64: i64 = 9_007_199_254_740_991;
const JS_MAX_SAFE_INTEGER_U64: u64 = 9_007_199_254_740_991;

#[derive(Debug, Error)]
pub enum BatchCodecError {
    #[error("compressed batch exceeds limit ({0} > {MAX_COMPRESSED_BATCH_BYTES})")]
    CompressedTooLarge(usize),
    #[error("uncompressed batch exceeds limit ({MAX_UNCOMPRESSED_BATCH_BYTES} bytes)")]
    UncompressedTooLarge,
    #[error("blob sha256 mismatch")]
    DigestMismatch,
    #[error("empty batch payload")]
    EmptyBatch,
    #[error("batch contains too many blocks ({0} > {MAX_BLOCKS_PER_BATCH})")]
    TooManyBlocks(usize),
    #[error("batch block #{0} contains no transactions")]
    EmptyBlock(u64),
    #[error("missing required temp_data_hash field")]
    MissingTempDataHash,
    #[error("bincode error: {0}")]
    Bincode(#[from] bincode::Error),
    #[error("trailing bytes in batch payload")]
    TrailingBytes,
    #[error("zstd i/o error: {0}")]
    Io(#[from] std::io::Error),
    #[error("invalid Obyte v4 object for canonical hashing: {0}")]
    ObyteHash(String),
    #[error("invalid canonical 32-byte base64 field: {0}")]
    InvalidBase64Field(&'static str),
}

pub fn encode_b64_32(bytes: &[u8; 32]) -> String {
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

pub fn decode_b64_32(s: &str, field: &'static str) -> Result<[u8; 32], BatchCodecError> {
    if s.len() != 44 {
        return Err(BatchCodecError::InvalidBase64Field(field));
    }
    let raw = base64::engine::general_purpose::STANDARD
        .decode(s.as_bytes())
        .map_err(|_| BatchCodecError::InvalidBase64Field(field))?;
    let arr: [u8; 32] = raw
        .try_into()
        .map_err(|_| BatchCodecError::InvalidBase64Field(field))?;
    if encode_b64_32(&arr) != s {
        return Err(BatchCodecError::InvalidBase64Field(field));
    }
    Ok(arr)
}

/// Computes `objectHash.getBase64Hash(blobBuf.toString('base64'), true)` in Ocore v4,
/// i.e. `base64(SHA256("\"" || base64(compressed_blob) || "\""))`.
pub fn obyte_temp_data_hash_bytes(compressed_blob: &[u8]) -> [u8; 32] {
    let b64 = base64::engine::general_purpose::STANDARD.encode(compressed_blob);
    let mut hasher = Sha256::new();
    hasher.update(b"\"");
    hasher.update(b64.as_bytes());
    hasher.update(b"\"");
    hasher.finalize().into()
}

pub fn obyte_temp_data_hash_b64(compressed_blob: &[u8]) -> String {
    encode_b64_32(&obyte_temp_data_hash_bytes(compressed_blob))
}

pub fn compress_zstd(raw: &[u8], level: i32) -> std::io::Result<Vec<u8>> {
    zstd::stream::compress_sized(raw, level, raw.len() as u64)
}

enum ZstdBoundedError {
    TooLarge,
    TrailingBytes,
    Io(std::io::Error),
}

fn decompress_zstd_bounded_typed<R: Read>(
    reader: R,
    max_bytes: usize,
) -> Result<Vec<u8>, ZstdBoundedError> {
    let window_log = max_bytes
        .clamp(1024, 1 << 27)
        .next_power_of_two()
        .trailing_zeros()
        .clamp(10, 27);
    let mut decoder = zstd::stream::read::Decoder::new(reader)
        .map_err(ZstdBoundedError::Io)?
        .single_frame();
    decoder
        .window_log_max(window_log)
        .map_err(ZstdBoundedError::Io)?;
    let mut out = Vec::new();
    {
        let mut limited = (&mut decoder).take(max_bytes.saturating_add(1) as u64);
        limited
            .read_to_end(&mut out)
            .map_err(ZstdBoundedError::Io)?;
    }
    if out.len() > max_bytes {
        return Err(ZstdBoundedError::TooLarge);
    }
    decoder.finish_frame().map_err(ZstdBoundedError::Io)?;
    let mut inner = decoder.into_inner();
    let mut trailing = [0u8; 1];
    if inner.read(&mut trailing).map_err(ZstdBoundedError::Io)? != 0 {
        return Err(ZstdBoundedError::TrailingBytes);
    }
    Ok(out)
}

pub fn decompress_zstd_bounded<R: Read>(reader: R, max_bytes: usize) -> std::io::Result<Vec<u8>> {
    match decompress_zstd_bounded_typed(reader, max_bytes) {
        Ok(out) => Ok(out),
        Err(ZstdBoundedError::TooLarge) => Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "decompressed stream exceeds maximum allowed size",
        )),
        Err(ZstdBoundedError::TrailingBytes) => Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "trailing bytes or concatenated zstd frames are not allowed",
        )),
        Err(ZstdBoundedError::Io(err)) => Err(err),
    }
}

impl BatchManifest {
    pub fn decode_blob_sha256(&self) -> Result<[u8; 32], BatchCodecError> {
        decode_b64_32(&self.blob_sha256, "blob_sha256")
    }

    pub fn decode_state_root(&self) -> Result<B256, BatchCodecError> {
        decode_b64_32(&self.state_root, "state_root").map(B256::from)
    }

    pub fn decode_required_temp_data_hash(&self) -> Result<[u8; 32], BatchCodecError> {
        let raw = self
            .temp_data_hash
            .as_deref()
            .ok_or(BatchCodecError::MissingTempDataHash)?;
        decode_b64_32(raw, "temp_data_hash")
    }
}

fn validate_batch_payload(payload: &BatchPayload) -> Result<(), BatchCodecError> {
    if payload.blocks.is_empty() {
        return Err(BatchCodecError::EmptyBatch);
    }
    if payload.blocks.len() > MAX_BLOCKS_PER_BATCH {
        return Err(BatchCodecError::TooManyBlocks(payload.blocks.len()));
    }
    for blk in &payload.blocks {
        if blk.raw_txs.is_empty() {
            return Err(BatchCodecError::EmptyBlock(blk.number));
        }
    }
    Ok(())
}

pub fn encode_batch(payload: &BatchPayload) -> Result<(Vec<u8>, [u8; 32]), BatchCodecError> {
    validate_batch_payload(payload)?;
    let raw = bincode::serialize(payload)?;
    if raw.len() > MAX_UNCOMPRESSED_BATCH_BYTES {
        return Err(BatchCodecError::UncompressedTooLarge);
    }
    let compressed = compress_zstd(&raw, 3)?;
    if compressed.len() > MAX_COMPRESSED_BATCH_BYTES {
        return Err(BatchCodecError::CompressedTooLarge(compressed.len()));
    }
    let digest: [u8; 32] = Sha256::digest(&compressed).into();
    Ok((compressed, digest))
}

pub fn decode_batch(
    compressed: &[u8],
    expected_sha256: &[u8; 32],
) -> Result<BatchPayload, BatchCodecError> {
    if compressed.len() > MAX_COMPRESSED_BATCH_BYTES {
        return Err(BatchCodecError::CompressedTooLarge(compressed.len()));
    }
    let actual: [u8; 32] = Sha256::digest(compressed).into();
    if &actual != expected_sha256 {
        return Err(BatchCodecError::DigestMismatch);
    }
    let raw = match decompress_zstd_bounded_typed(compressed, MAX_UNCOMPRESSED_BATCH_BYTES) {
        Ok(raw) => raw,
        Err(ZstdBoundedError::TooLarge) => return Err(BatchCodecError::UncompressedTooLarge),
        Err(ZstdBoundedError::TrailingBytes) => return Err(BatchCodecError::TrailingBytes),
        Err(ZstdBoundedError::Io(err)) => return Err(BatchCodecError::Io(err)),
    };
    use bincode::Options;
    let payload: BatchPayload = bincode::DefaultOptions::new()
        .with_fixint_encoding()
        .with_limit(MAX_UNCOMPRESSED_BATCH_BYTES as u64)
        .reject_trailing_bytes()
        .deserialize(&raw)
        .map_err(|err| match *err {
            bincode::ErrorKind::Custom(ref msg) if msg.contains("bytes remaining") => {
                BatchCodecError::TrailingBytes
            }
            _ => BatchCodecError::Bincode(err),
        })?;
    validate_batch_payload(&payload)?;
    Ok(payload)
}

pub fn obyte_v4_json_source_string(value: &Value) -> Result<String, BatchCodecError> {
    let mut out = String::new();
    write_v4_json(value, &mut out)?;
    Ok(out)
}

fn write_v4_string(s: &str, out: &mut String) -> Result<(), BatchCodecError> {
    let escaped =
        serde_json::to_string(s).map_err(|e| BatchCodecError::ObyteHash(e.to_string()))?;
    if s.chars().all(|c| (c as u32) <= 0xFFFF) {
        out.push_str(&escaped);
        return Ok(());
    }
    let mut buf = [0u16; 2];
    for ch in escaped.chars() {
        if (ch as u32) > 0xFFFF {
            for unit in ch.encode_utf16(&mut buf) {
                use std::fmt::Write;
                let _ = write!(out, "\\u{unit:04x}");
            }
        } else {
            out.push(ch);
        }
    }
    Ok(())
}

fn write_v4_json(value: &Value, out: &mut String) -> Result<(), BatchCodecError> {
    match value {
        Value::Null => Err(BatchCodecError::ObyteHash("null value not allowed".into())),
        Value::Bool(b) => {
            out.push_str(if *b { "true" } else { "false" });
            Ok(())
        }
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                if !(-JS_MAX_SAFE_INTEGER_I64..=JS_MAX_SAFE_INTEGER_I64).contains(&i) {
                    return Err(BatchCodecError::ObyteHash(format!(
                        "integer {i} exceeds JS MAX_SAFE_INTEGER"
                    )));
                }
                out.push_str(&i.to_string());
            } else if let Some(u) = n.as_u64() {
                if u > JS_MAX_SAFE_INTEGER_U64 {
                    return Err(BatchCodecError::ObyteHash(format!(
                        "integer {u} exceeds JS MAX_SAFE_INTEGER"
                    )));
                }
                out.push_str(&u.to_string());
            } else if let Some(f) = n.as_f64() {
                if !f.is_finite() {
                    return Err(BatchCodecError::ObyteHash("non-finite number".into()));
                }
                if f == 0.0 {
                    out.push('0');
                } else if f.fract() == 0.0 && f.abs() <= 9_007_199_254_740_991.0 {
                    out.push_str(&(f as i64).to_string());
                } else if f.abs() < 1e-6 || f.abs() >= 1e21 {
                    let s = format!("{f:e}");
                    if let Some((mantissa, exp)) = s.split_once('e') {
                        if exp.starts_with('-') {
                            out.push_str(&s);
                        } else {
                            out.push_str(mantissa);
                            out.push_str("e+");
                            out.push_str(exp);
                        }
                    } else {
                        out.push_str(&s);
                    }
                } else {
                    out.push_str(&f.to_string());
                }
            } else {
                out.push_str(&n.to_string());
            }
            Ok(())
        }
        Value::String(s) => write_v4_string(s, out),
        Value::Array(arr) => {
            if arr.is_empty() {
                return Err(BatchCodecError::ObyteHash("empty array not allowed".into()));
            }
            out.push('[');
            for (idx, item) in arr.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                write_v4_json(item, out)?;
            }
            out.push(']');
            Ok(())
        }
        Value::Object(map) => {
            if map.is_empty() {
                return Err(BatchCodecError::ObyteHash(
                    "empty object not allowed".into(),
                ));
            }
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort_by(|a, b| a.encode_utf16().cmp(b.encode_utf16()));
            out.push('{');
            for (idx, key) in keys.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                write_v4_string(key, out)?;
                out.push(':');
                write_v4_json(&map[*key], out)?;
            }
            out.push('}');
            Ok(())
        }
    }
}

pub fn obyte_v4_object_hash_b64(value: &Value) -> Result<String, BatchCodecError> {
    let src = obyte_v4_json_source_string(value)?;
    let digest = Sha256::digest(src.as_bytes());
    Ok(base64::engine::general_purpose::STANDARD.encode(digest))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{AuthorKind, MAX_TXS_PER_SOFT_BLOCK, SoftBlockWire};
    use alloy_primitives::{Address, B256};

    #[test]
    fn roundtrip_and_zip_bomb_guard() {
        let payload = BatchPayload {
            chain_id: 133701,
            epoch: 1,
            view: 0,
            author_kind: AuthorKind::Bp,
            version: "v1.0.0".into(),
            blocks: vec![SoftBlockWire {
                number: 1,
                hash: B256::repeat_byte(0x11),
                parent_hash: B256::ZERO,
                timestamp: 1_760_000_000,
                fee_recipient: Address::repeat_byte(0x22),
                version: "v1.0.0".into(),
                extra_data: b"v1.0.0".to_vec(),
                raw_txs: vec![vec![0x02, 0xf8, 0x01, 0x80]],
                state_root: B256::repeat_byte(0x33),
                gas_used: 21000,
                base_fee_per_gas: 1_000_000_000,
            }],
        };

        let (compressed, sha) = encode_batch(&payload).expect("encode");
        let decoded = decode_batch(&compressed, &sha).expect("decode");
        assert_eq!(decoded, payload);

        let bad_sha = [0u8; 32];
        assert!(matches!(
            decode_batch(&compressed, &bad_sha),
            Err(BatchCodecError::DigestMismatch)
        ));

        let mut trailing = bincode::serialize(&payload).unwrap();
        trailing.push(0x00);
        let trailing_zst = zstd::stream::encode_all(trailing.as_slice(), 3).unwrap();
        let trailing_sha: [u8; 32] = Sha256::digest(&trailing_zst).into();
        assert!(matches!(
            decode_batch(&trailing_zst, &trailing_sha),
            Err(BatchCodecError::TrailingBytes)
        ));

        let bomb_raw = vec![0u8; MAX_UNCOMPRESSED_BATCH_BYTES + 1024];
        let bomb_zst = zstd::stream::encode_all(bomb_raw.as_slice(), 3).unwrap();
        assert!(bomb_zst.len() < 4096);
        let bomb_sha: [u8; 32] = Sha256::digest(&bomb_zst).into();
        assert!(matches!(
            decode_batch(&bomb_zst, &bomb_sha),
            Err(BatchCodecError::UncompressedTooLarge)
        ));
    }

    #[test]
    fn obyte_v4_hash_matches_js_reference() {
        let manifest = BatchManifest {
            app: crate::types::BATCH_APP_TAG.to_string(),
            chain_id: 424242,
            epoch: 1,
            view: 0,
            from_height: 67,
            to_height: None,
            state_root: encode_b64_32(&[0xab; 32]),
            blob_sha256: encode_b64_32(&[0xcd; 32]),
            temp_data_hash: None,
            author_kind: AuthorKind::Bp,
            signers: 7,
            sigs: base64::engine::general_purpose::STANDARD.encode(vec![0xefu8; 192]),
        };
        let manifest_val = serde_json::to_value(&manifest).unwrap();
        let src = obyte_v4_json_source_string(&manifest_val).unwrap();
        assert_eq!(src.len(), 469);
        assert!(src.starts_with(r#"{"app":"ochain.batch.v1","#));
        assert!(!src.contains("\"view\""));
        assert!(!src.contains("\"to_height\""));
        assert!(!src.contains("\"temp_data_hash\""));
        assert!(!src.contains("\"author_kind\""));
        let h = obyte_v4_object_hash_b64(&manifest_val).unwrap();
        assert_eq!(h, "zqYtoGQ5DzacqifeUZ8f8QDCz5HhBACqKWpYcebZ81Q=");

        let sample_blob = b"compressed-batch-bytes";
        let expected_v4_str_hash = obyte_v4_object_hash_b64(&Value::String(
            base64::engine::general_purpose::STANDARD.encode(sample_blob),
        ))
        .unwrap();
        assert_eq!(obyte_temp_data_hash_b64(sample_blob), expected_v4_str_hash);
    }

    #[test]
    fn bounded_raw_txs_reject_empty_and_excessive_subarrays() {
        let mut base = serde_json::json!({
            "number": 1,
            "hash": B256::ZERO,
            "parent_hash": B256::ZERO,
            "timestamp": 1,
            "fee_recipient": Address::ZERO,
            "version": "v1.0.0",
            "extra_data": [],
            "raw_txs": [[]],
            "state_root": B256::ZERO,
            "gas_used": 0,
            "base_fee_per_gas": 1
        });
        assert!(serde_json::from_value::<SoftBlockWire>(base.clone()).is_err());

        base["raw_txs"] = Value::Array(vec![serde_json::json!([2]); MAX_TXS_PER_SOFT_BLOCK + 1]);
        assert!(serde_json::from_value::<SoftBlockWire>(base).is_err());
    }

    #[test]
    fn protocol_constants_json_matches_rust_constants() {
        let raw: Value =
            serde_json::from_str(include_str!("../../../contracts/protocol-constants.json"))
                .expect("protocol-constants.json");
        assert_eq!(raw["batch_app_tag"], crate::types::BATCH_APP_TAG);
        assert_eq!(raw["force_app_tag"], crate::types::FORCE_APP_TAG);
        assert_eq!(raw["max_chain_id"], crate::governance::MAX_CHAIN_ID);
        assert_eq!(raw["max_batch_blob_bytes"], MAX_UNCOMPRESSED_BATCH_BYTES);
        assert_eq!(
            raw["max_compressed_batch_bytes"],
            MAX_COMPRESSED_BATCH_BYTES
        );
        assert_eq!(raw["max_peasant_blob_bytes"], MAX_PEASANT_BLOB_BYTES);
        assert_eq!(raw["max_blocks_per_batch"], MAX_BLOCKS_PER_BATCH);
        assert_eq!(raw["max_raw_tx_bytes"], crate::force::MAX_RAW_TX_BYTES);
        assert_eq!(
            raw["max_force_raw_tx_bytes"],
            crate::force::MAX_FORCE_RAW_TX_BYTES
        );
        assert_eq!(
            raw["max_gov_cosigners"],
            crate::governance::MAX_GOV_COSIGNERS
        );
        assert_eq!(
            raw["max_fee_policy_gwei"],
            crate::governance::MAX_FEE_POLICY_GWEI
        );
        assert_eq!(
            raw["gov_max_version_len"],
            crate::governance::MAX_VERSION_LEN
        );
        assert_eq!(
            raw["gov_max_challenge_seconds"],
            crate::governance::MAX_CHALLENGE_SECONDS
        );
        assert_eq!(
            raw["gov_proposal_activation_window_seconds"],
            crate::governance::PROPOSAL_ACTIVATION_WINDOW_SECONDS
        );
    }

    #[test]
    fn obyte_v4_json_handles_utf16_order_surrogates_and_floats() {
        let val = serde_json::json!({
            "\u{e000}": 1,
            "\u{10000}": "😀",
            "f": 1.0,
            "z": -0.0,
        });
        let src = obyte_v4_json_source_string(&val).unwrap();
        assert_eq!(
            src,
            "{\"f\":1,\"z\":0,\"\\ud800\\udc00\":\"\\ud83d\\ude00\",\"\u{e000}\":1}"
        );
        assert_eq!(
            obyte_v4_object_hash_b64(&val).unwrap(),
            "mtFiYzdW+grA11oL4N19lOU1ZNEagO2a9Z22HkfIVBk="
        );
        let sci = serde_json::json!([1e-7, 1e-6, 1e20, 1e21, 1.23e21]);
        assert_eq!(
            obyte_v4_json_source_string(&sci).unwrap(),
            "[1e-7,0.000001,100000000000000000000,1e+21,1.23e+21]"
        );
        assert_eq!(
            obyte_v4_json_source_string(&serde_json::json!("a\0b")).unwrap(),
            "\"a\\u0000b\""
        );
        assert_eq!(
            obyte_v4_json_source_string(&serde_json::json!(JS_MAX_SAFE_INTEGER_I64)).unwrap(),
            "9007199254740991"
        );
        assert_eq!(
            obyte_v4_json_source_string(&serde_json::json!(-JS_MAX_SAFE_INTEGER_I64)).unwrap(),
            "-9007199254740991"
        );
        assert!(matches!(
            obyte_v4_json_source_string(&serde_json::json!(JS_MAX_SAFE_INTEGER_I64 + 1)),
            Err(BatchCodecError::ObyteHash(_))
        ));
        assert!(matches!(
            obyte_v4_json_source_string(&serde_json::json!(-JS_MAX_SAFE_INTEGER_I64 - 1)),
            Err(BatchCodecError::ObyteHash(_))
        ));
        assert!(matches!(
            obyte_v4_json_source_string(&serde_json::json!(u64::MAX)),
            Err(BatchCodecError::ObyteHash(_))
        ));
        assert!(matches!(
            obyte_v4_json_source_string(&serde_json::json!(i64::MIN)),
            Err(BatchCodecError::ObyteHash(_))
        ));
    }

    #[test]
    fn encode_and_decode_reject_empty_blocks_and_excessive_block_counts() {
        let mk_block = |number: u64, raw_txs: Vec<Vec<u8>>| SoftBlockWire {
            number,
            hash: B256::repeat_byte(number as u8),
            parent_hash: B256::ZERO,
            timestamp: 1_760_000_000 + number,
            fee_recipient: Address::repeat_byte(0x22),
            version: "v1.0.0".into(),
            extra_data: b"v1.0.0".to_vec(),
            raw_txs,
            state_root: B256::repeat_byte(0x33),
            gas_used: 21000,
            base_fee_per_gas: 1_000_000_000,
        };

        // Empty batch rejected by both encode_batch and decode_batch.
        let empty_payload = BatchPayload {
            chain_id: 133701,
            epoch: 1,
            view: 0,
            author_kind: AuthorKind::Bp,
            version: "v1.0.0".into(),
            blocks: vec![],
        };
        assert!(matches!(
            encode_batch(&empty_payload),
            Err(BatchCodecError::EmptyBatch)
        ));
        let empty_zst = compress_zstd(&bincode::serialize(&empty_payload).unwrap(), 3).unwrap();
        let empty_sha: [u8; 32] = Sha256::digest(&empty_zst).into();
        assert!(matches!(
            decode_batch(&empty_zst, &empty_sha),
            Err(BatchCodecError::EmptyBatch)
        ));

        // Block with empty raw_txs rejected by both encode_batch and decode_batch.
        let empty_block_payload = BatchPayload {
            chain_id: 133701,
            epoch: 1,
            view: 0,
            author_kind: AuthorKind::Bp,
            version: "v1.0.0".into(),
            blocks: vec![mk_block(7, vec![])],
        };
        assert!(matches!(
            encode_batch(&empty_block_payload),
            Err(BatchCodecError::EmptyBlock(7))
        ));
        let empty_blk_zst =
            compress_zstd(&bincode::serialize(&empty_block_payload).unwrap(), 3).unwrap();
        let empty_blk_sha: [u8; 32] = Sha256::digest(&empty_blk_zst).into();
        assert!(matches!(
            decode_batch(&empty_blk_zst, &empty_blk_sha),
            Err(BatchCodecError::EmptyBlock(7))
        ));

        // Batch with > MAX_BLOCKS_PER_BATCH blocks rejected by both encode_batch and decode_batch.
        let too_many_payload = BatchPayload {
            chain_id: 133701,
            epoch: 1,
            view: 0,
            author_kind: AuthorKind::Bp,
            version: "v1.0.0".into(),
            blocks: (1..=(MAX_BLOCKS_PER_BATCH as u64 + 1))
                .map(|n| mk_block(n, vec![vec![0x02, 0xf8, 0x01, 0x80]]))
                .collect(),
        };
        assert!(matches!(
            encode_batch(&too_many_payload),
            Err(BatchCodecError::TooManyBlocks(n)) if n == MAX_BLOCKS_PER_BATCH + 1
        ));
        let too_many_zst =
            compress_zstd(&bincode::serialize(&too_many_payload).unwrap(), 3).unwrap();
        let too_many_sha: [u8; 32] = Sha256::digest(&too_many_zst).into();
        assert!(matches!(
            decode_batch(&too_many_zst, &too_many_sha),
            Err(BatchCodecError::TooManyBlocks(n)) if n == MAX_BLOCKS_PER_BATCH + 1
        ));

        // Exact MAX_BLOCKS_PER_BATCH succeeds.
        let exact_max_payload = BatchPayload {
            chain_id: 133701,
            epoch: 1,
            view: 0,
            author_kind: AuthorKind::Bp,
            version: "v1.0.0".into(),
            blocks: (1..=(MAX_BLOCKS_PER_BATCH as u64))
                .map(|n| mk_block(n, vec![vec![0x02, 0xf8, 0x01, 0x80]]))
                .collect(),
        };
        let (compressed, sha) = encode_batch(&exact_max_payload).unwrap();
        assert_eq!(decode_batch(&compressed, &sha).unwrap().blocks.len(), MAX_BLOCKS_PER_BATCH);
    }

    #[test]
    fn decompress_zstd_bounded_rejects_high_window_log_and_concatenated_frames() {
        use std::io::Write;

        // 1. Frame with windowLog = 24 (16 MiB) must be rejected when max_bytes = 4 MiB (windowLog = 22).
        let mut enc = zstd::stream::write::Encoder::new(Vec::new(), 1).unwrap();
        enc.window_log(24).unwrap();
        enc.write_all(&vec![0x5au8; 64 * 1024]).unwrap();
        let high_wlog = enc.finish().unwrap();
        let err = decompress_zstd_bounded(high_wlog.as_slice(), MAX_UNCOMPRESSED_BATCH_BYTES)
            .unwrap_err();
        assert!(
            err.to_string().to_lowercase().contains("memory")
                || err.to_string().to_lowercase().contains("window"),
            "unexpected error for high windowLog frame: {err}"
        );

        // 2. Concatenated zstd frames and trailing garbage bytes must be rejected.
        let frame_a = compress_zstd(b"hello", 3).unwrap();
        let frame_b = compress_zstd(b"world", 3).unwrap();
        let mut concat = frame_a.clone();
        concat.extend_from_slice(&frame_b);
        let concat_err = decompress_zstd_bounded(concat.as_slice(), 1024).unwrap_err();
        assert_eq!(concat_err.kind(), std::io::ErrorKind::InvalidData);
        assert!(concat_err.to_string().contains("trailing"));

        let mut with_garbage = frame_a;
        with_garbage.push(0xde);
        let garbage_err = decompress_zstd_bounded(with_garbage.as_slice(), 1024).unwrap_err();
        assert_eq!(garbage_err.kind(), std::io::ErrorKind::InvalidData);

        // 2b. `compress_zstd` pledges exact srcSize so inputs >= 128 KiB stay within `window_log_max`.
        let medium: Vec<u8> = (0..(200 * 1024)).map(|i| (i % 251) as u8).collect();
        let medium_zst = compress_zstd(&medium, 3).unwrap();
        let medium_dec = decompress_zstd_bounded(medium_zst.as_slice(), 256 * 1024).unwrap();
        assert_eq!(medium_dec, medium);

        // 3. BatchManifest::decode_required_temp_data_hash rejects None and decodes valid hash.
        let mut manifest = BatchManifest {
            app: crate::types::BATCH_APP_TAG.to_string(),
            chain_id: 424242,
            epoch: 1,
            view: 0,
            from_height: 1,
            to_height: None,
            state_root: encode_b64_32(&[0xab; 32]),
            blob_sha256: encode_b64_32(&[0xcd; 32]),
            temp_data_hash: None,
            author_kind: AuthorKind::Bp,
            signers: 1,
            sigs: String::new(),
        };
        assert!(matches!(
            manifest.decode_required_temp_data_hash(),
            Err(BatchCodecError::MissingTempDataHash)
        ));
        let tdh = [0x42u8; 32];
        manifest.temp_data_hash = Some(encode_b64_32(&tdh));
        assert_eq!(manifest.decode_required_temp_data_hash().unwrap(), tdh);
    }

    #[test]
    fn decode_batch_rejects_huge_bincode_length_prefix_without_oom() {
        // Craft a ~40-byte bincode payload for BatchPayload where `version: String` claims
        // length = 1 << 40. Slice-based bincode with `with_limit` must reject cleanly without OOM.
        let mut raw = Vec::new();
        raw.extend_from_slice(&424242u64.to_le_bytes()); // chain_id
        raw.extend_from_slice(&1u64.to_le_bytes()); // epoch
        raw.extend_from_slice(&0u64.to_le_bytes()); // view
        raw.extend_from_slice(&0u32.to_le_bytes()); // AuthorKind::Bp
        raw.extend_from_slice(&(1u64 << 40).to_le_bytes()); // malicious version string length
        let compressed = compress_zstd(&raw, 3).unwrap();
        let sha: [u8; 32] = Sha256::digest(&compressed).into();
        let err = decode_batch(&compressed, &sha).unwrap_err();
        assert!(matches!(err, BatchCodecError::Bincode(_)), "{err:?}");
    }
}
