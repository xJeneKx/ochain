//! Compact, backward-compatible and allocation-bounded serialization helpers for
//! raw transactions and compressed batch blobs.

use std::fmt;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde::de::{self, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer, Serializer};

use crate::batch::{MAX_COMPRESSED_BATCH_BYTES, MAX_UNCOMPRESSED_BATCH_BYTES};
use crate::force::MAX_RAW_TX_BYTES;
use crate::types::MAX_TXS_PER_SOFT_BLOCK;

fn decode_bounded_bytes<'de, D: Deserializer<'de>>(
    deserializer: D,
    max_len: usize,
    allow_empty: bool,
    label: &'static str,
) -> Result<Vec<u8>, D::Error> {
    struct BoundedBytesVisitor {
        max_len: usize,
        allow_empty: bool,
        label: &'static str,
    }

    impl<'de> Visitor<'de> for BoundedBytesVisitor {
        type Value = Vec<u8>;

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            write!(f, "base64 string or byte sequence for {}", self.label)
        }

        fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
            let max_b64 = max_base64_len(self.max_len);
            if v.len() > max_b64 {
                return Err(E::custom(format!("{} exceeds {} bytes", self.label, self.max_len)));
            }
            let out = STANDARD.decode(v.as_bytes()).map_err(E::custom)?;
            if (!self.allow_empty && out.is_empty()) || out.len() > self.max_len {
                return Err(E::custom(format!(
                    "{} length {} out of bounds",
                    self.label,
                    out.len()
                )));
            }
            Ok(out)
        }

        fn visit_bytes<E: de::Error>(self, v: &[u8]) -> Result<Self::Value, E> {
            if (!self.allow_empty && v.is_empty()) || v.len() > self.max_len {
                return Err(E::custom(format!(
                    "{} length {} out of bounds",
                    self.label,
                    v.len()
                )));
            }
            Ok(v.to_vec())
        }

        fn visit_byte_buf<E: de::Error>(self, v: Vec<u8>) -> Result<Self::Value, E> {
            if (!self.allow_empty && v.is_empty()) || v.len() > self.max_len {
                return Err(E::custom(format!(
                    "{} length {} out of bounds",
                    self.label,
                    v.len()
                )));
            }
            Ok(v)
        }

        fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
            let cap = seq.size_hint().unwrap_or(0).min(self.max_len).min(16 * 1024);
            let mut out = Vec::with_capacity(cap);
            while let Some(byte) = seq.next_element::<u8>()? {
                if out.len() >= self.max_len {
                    return Err(de::Error::custom(format!(
                        "{} exceeds {} bytes",
                        self.label, self.max_len
                    )));
                }
                out.push(byte);
            }
            if !self.allow_empty && out.is_empty() {
                return Err(de::Error::custom(format!("empty {}", self.label)));
            }
            Ok(out)
        }
    }

    deserializer.deserialize_any(BoundedBytesVisitor {
        max_len,
        allow_empty,
        label,
    })
}

const fn max_base64_len(max_bytes: usize) -> usize {
    max_bytes.div_ceil(3) * 4
}

#[derive(Debug)]
struct SingleRawTx(Vec<u8>);

impl<'de> Deserialize<'de> for SingleRawTx {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        // Note: bincode is non-self-describing and does not support deserialize_any.
        if deserializer.is_human_readable() {
            decode_bounded_bytes(deserializer, MAX_RAW_TX_BYTES, false, "raw_tx").map(Self)
        } else {
            struct BincodeTxVisitor;
            impl<'de> Visitor<'de> for BincodeTxVisitor {
                type Value = Vec<u8>;
                fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                    f.write_str("bounded raw_tx byte sequence")
                }
                fn visit_bytes<E: de::Error>(self, v: &[u8]) -> Result<Self::Value, E> {
                    if v.is_empty() || v.len() > MAX_RAW_TX_BYTES {
                        return Err(E::custom("raw_tx length out of bounds"));
                    }
                    Ok(v.to_vec())
                }
                fn visit_byte_buf<E: de::Error>(self, v: Vec<u8>) -> Result<Self::Value, E> {
                    if v.is_empty() || v.len() > MAX_RAW_TX_BYTES {
                        return Err(E::custom("raw_tx length out of bounds"));
                    }
                    Ok(v)
                }
                fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                    let cap = seq.size_hint().unwrap_or(0).min(MAX_RAW_TX_BYTES).min(4096);
                    let mut out = Vec::with_capacity(cap);
                    while let Some(b) = seq.next_element::<u8>()? {
                        if out.len() >= MAX_RAW_TX_BYTES {
                            return Err(de::Error::custom("raw_tx exceeds MAX_RAW_TX_BYTES"));
                        }
                        out.push(b);
                    }
                    if out.is_empty() {
                        return Err(de::Error::custom("empty raw_tx in soft block"));
                    }
                    Ok(out)
                }
            }
            deserializer.deserialize_seq(BincodeTxVisitor).map(Self)
        }
    }
}

pub(crate) fn deserialize_bounded_raw_txs<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Vec<Vec<u8>>, D::Error> {
    struct RawTxsVisitor;

    impl<'de> Visitor<'de> for RawTxsVisitor {
        type Value = Vec<Vec<u8>>;

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("bounded list of raw transactions")
        }

        fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
            let cap = seq.size_hint().unwrap_or(0).min(MAX_TXS_PER_SOFT_BLOCK).min(256);
            let mut txs = Vec::with_capacity(cap);
            let mut total_bytes = 0usize;
            while let Some(SingleRawTx(tx)) = seq.next_element::<SingleRawTx>()? {
                if txs.len() >= MAX_TXS_PER_SOFT_BLOCK {
                    return Err(de::Error::custom(format!(
                        "soft block exceeds {MAX_TXS_PER_SOFT_BLOCK} transactions"
                    )));
                }
                total_bytes = total_bytes.saturating_add(tx.len());
                if total_bytes > MAX_UNCOMPRESSED_BATCH_BYTES {
                    return Err(de::Error::custom(format!(
                        "soft block raw_txs exceed {MAX_UNCOMPRESSED_BATCH_BYTES} bytes"
                    )));
                }
                txs.push(tx);
            }
            Ok(txs)
        }
    }

    deserializer.deserialize_seq(RawTxsVisitor)
}

pub(crate) fn deserialize_bounded_compressed_blob<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Vec<u8>, D::Error> {
    if deserializer.is_human_readable() {
        decode_bounded_bytes(
            deserializer,
            MAX_COMPRESSED_BATCH_BYTES,
            false,
            "compressed_blob",
        )
    } else {
        struct BincodeBlobVisitor;
        impl<'de> Visitor<'de> for BincodeBlobVisitor {
            type Value = Vec<u8>;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("bounded compressed_blob")
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                let cap = seq
                    .size_hint()
                    .unwrap_or(0)
                    .min(MAX_COMPRESSED_BATCH_BYTES)
                    .min(32 * 1024);
                let mut out = Vec::with_capacity(cap);
                while let Some(b) = seq.next_element::<u8>()? {
                    if out.len() >= MAX_COMPRESSED_BATCH_BYTES {
                        return Err(de::Error::custom(
                            "compressed_blob exceeds MAX_COMPRESSED_BATCH_BYTES",
                        ));
                    }
                    out.push(b);
                }
                if out.is_empty() {
                    return Err(de::Error::custom("empty compressed_blob"));
                }
                Ok(out)
            }
        }
        deserializer.deserialize_seq(BincodeBlobVisitor)
    }
}

pub(crate) mod base64_bytes {
    use super::*;

    pub fn serialize<S: Serializer>(value: &Vec<u8>, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&STANDARD.encode(value))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Vec<u8>, D::Error> {
        decode_bounded_bytes(deserializer, MAX_RAW_TX_BYTES, true, "raw_tx")
    }
}

pub(crate) mod base64_bytes_vec {
    use super::*;
    use crate::state::{MAX_CHECKPOINT_REINJECT_BYTES, MAX_CHECKPOINT_REINJECT_TXS};

    pub fn serialize<S: Serializer>(value: &[Vec<u8>], serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_seq(value.iter().map(|bytes| STANDARD.encode(bytes)))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Vec<Vec<u8>>, D::Error> {
        struct BoundedRawTx(Vec<u8>);

        impl<'de> Deserialize<'de> for BoundedRawTx {
            fn deserialize<D2: Deserializer<'de>>(deserializer: D2) -> Result<Self, D2::Error> {
                decode_bounded_bytes(deserializer, MAX_RAW_TX_BYTES, true, "reinject raw_tx")
                    .map(Self)
            }
        }

        struct ReinjectVisitor;

        impl<'de> Visitor<'de> for ReinjectVisitor {
            type Value = Vec<Vec<u8>>;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("bounded list of checkpoint reinject transactions")
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                let max_total = MAX_CHECKPOINT_REINJECT_BYTES;
                let cap = seq
                    .size_hint()
                    .unwrap_or(0)
                    .min(MAX_CHECKPOINT_REINJECT_TXS)
                    .min(256);
                let mut txs = Vec::with_capacity(cap);
                let mut total_bytes = 0usize;
                while let Some(BoundedRawTx(tx)) = seq.next_element::<BoundedRawTx>()? {
                    if txs.len() >= MAX_CHECKPOINT_REINJECT_TXS {
                        return Err(de::Error::custom(format!(
                            "reinject list exceeds {MAX_CHECKPOINT_REINJECT_TXS} transactions"
                        )));
                    }
                    total_bytes = total_bytes.saturating_add(tx.len());
                    if total_bytes > max_total {
                        return Err(de::Error::custom(format!(
                            "reinject byte budget exceeds {max_total} bytes"
                        )));
                    }
                    txs.push(tx);
                }
                Ok(txs)
            }
        }

        deserializer.deserialize_seq(ReinjectVisitor)
    }
}
