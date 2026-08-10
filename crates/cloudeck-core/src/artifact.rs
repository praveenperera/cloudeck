//! Immutable content-addressed references to out-of-band work artifacts
//!
//! [`ArtifactRef`] carries a content digest, byte length, media type, opaque
//! storage location, and optional compression identity. CloudDeck transports
//! and compares the reference without fetching or interpreting its bytes
//!
//! The digest and byte length describe the stored bytes, including compression
//! when present
//!
//! The location is an opaque value that only the workload and its storage
//! backend interpret

use std::{fmt, str::FromStr};

use serde::{Deserialize, Deserializer, Serialize, Serializer, de};
use thiserror::Error;

use crate::digest::Sha256Digest;

/// The maximum UTF-8 bytes in an artifact media type
pub const MAX_MEDIA_TYPE_BYTES: usize = 255;
/// The maximum UTF-8 bytes in an artifact storage location
pub const MAX_ARTIFACT_LOCATION_BYTES: usize = 2048;
/// The hard ceiling on a referenced artifact's byte length
///
/// The ceiling rejects nonsensical lengths while it permits large artifacts
pub const MAX_ARTIFACT_BYTES: u64 = 1 << 40;

/// A bounded IANA-style media type describing an artifact's byte content
///
/// The value is opaque apart from its bounded `type/subtype` syntax
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MediaType(String);

impl MediaType {
    /// Validates a media type string
    pub fn new(value: impl Into<String>) -> Result<Self, ArtifactError> {
        let value = value.into();
        let valid = !value.is_empty()
            && value.len() <= MAX_MEDIA_TYPE_BYTES
            && value.contains('/')
            && value
                .bytes()
                .all(|byte| byte.is_ascii() && !byte.is_ascii_control());
        if !valid {
            return Err(ArtifactError::InvalidMediaType);
        }
        Ok(Self(value))
    }

    /// Returns the media type string
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

artifact_string_impls!(MediaType, |value: &str| MediaType::new(value));

/// A bounded opaque reference to where an artifact's bytes are stored
///
/// CloudDeck does not dereference or interpret this value
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ArtifactLocation(String);

impl ArtifactLocation {
    /// Validates an artifact storage location
    pub fn new(value: impl Into<String>) -> Result<Self, ArtifactError> {
        let value = value.into();
        let valid = !value.is_empty()
            && value.len() <= MAX_ARTIFACT_LOCATION_BYTES
            && !value.chars().any(char::is_control);
        if !valid {
            return Err(ArtifactError::InvalidLocation);
        }
        Ok(Self(value))
    }

    /// Returns the location string
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

artifact_string_impls!(ArtifactLocation, |value: &str| ArtifactLocation::new(value));

/// The compression codec applied to an artifact's stored bytes
///
/// The content digest and byte length describe the compressed bytes when this
/// value is present
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ArtifactCompression {
    /// RFC 1952 gzip
    Gzip,
    /// Zstandard
    Zstd,
    /// Brotli
    Brotli,
}

impl ArtifactCompression {
    /// Returns the stable wire label
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Gzip => "gzip",
            Self::Zstd => "zstd",
            Self::Brotli => "brotli",
        }
    }
}

/// An immutable content-addressed reference to one out-of-band work artifact
///
/// Two references with the same digest identify the same stored bytes even when
/// their locations differ
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ArtifactRef {
    content_digest: Sha256Digest,
    byte_length: u64,
    media_type: MediaType,
    location: ArtifactLocation,
    compression: Option<ArtifactCompression>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ArtifactRefWire {
    content_digest: Sha256Digest,
    byte_length: u64,
    media_type: MediaType,
    location: ArtifactLocation,
    #[serde(default)]
    compression: Option<ArtifactCompression>,
}

impl<'de> Deserialize<'de> for ArtifactRef {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let wire = ArtifactRefWire::deserialize(deserializer)?;
        Self::new(
            wire.content_digest,
            wire.byte_length,
            wire.media_type,
            wire.location,
            wire.compression,
        )
        .map_err(de::Error::custom)
    }
}

impl ArtifactRef {
    /// Constructs a validated artifact reference
    ///
    /// The byte length must not exceed [`MAX_ARTIFACT_BYTES`]
    pub fn new(
        content_digest: Sha256Digest,
        byte_length: u64,
        media_type: MediaType,
        location: ArtifactLocation,
        compression: Option<ArtifactCompression>,
    ) -> Result<Self, ArtifactError> {
        if byte_length > MAX_ARTIFACT_BYTES {
            return Err(ArtifactError::ByteLengthTooLarge {
                maximum: MAX_ARTIFACT_BYTES,
                actual: byte_length,
            });
        }
        Ok(Self {
            content_digest,
            byte_length,
            media_type,
            location,
            compression,
        })
    }

    /// Returns the SHA-256 digest of the stored bytes
    #[must_use]
    pub fn content_digest(&self) -> &Sha256Digest {
        &self.content_digest
    }

    /// Returns the exact stored byte length
    #[must_use]
    pub const fn byte_length(&self) -> u64 {
        self.byte_length
    }

    /// Returns the artifact media type
    #[must_use]
    pub fn media_type(&self) -> &MediaType {
        &self.media_type
    }

    /// Returns the opaque storage location
    #[must_use]
    pub fn location(&self) -> &ArtifactLocation {
        &self.location
    }

    /// Returns the compression codec, when the bytes are stored compressed
    #[must_use]
    pub const fn compression(&self) -> Option<ArtifactCompression> {
        self.compression
    }
}

/// An artifact reference value violates its contract
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ArtifactError {
    /// A media type is empty, too long, or not `type/subtype` ASCII syntax
    #[error(
        "artifact media type must be 1 to {MAX_MEDIA_TYPE_BYTES} ASCII bytes containing `type/subtype`"
    )]
    InvalidMediaType,
    /// A storage location is empty, too long, or contains control characters
    #[error(
        "artifact location must contain 1 to {MAX_ARTIFACT_LOCATION_BYTES} bytes without control characters"
    )]
    InvalidLocation,
    /// A byte length exceeds the compiled artifact ceiling
    #[error("artifact byte length must not exceed {maximum}, got {actual}")]
    ByteLengthTooLarge {
        /// Compiled artifact byte ceiling
        maximum: u64,
        /// Supplied byte length
        actual: u64,
    },
}

macro_rules! artifact_string_impls {
    ($type:ty, $parse:expr) => {
        impl fmt::Display for $type {
            fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str(self.as_str())
            }
        }

        impl FromStr for $type {
            type Err = ArtifactError;

            fn from_str(value: &str) -> Result<Self, Self::Err> {
                ($parse)(value)
            }
        }

        impl Serialize for $type {
            fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
            where
                S: Serializer,
            {
                serializer.serialize_str(self.as_str())
            }
        }

        impl<'de> Deserialize<'de> for $type {
            fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
            where
                D: Deserializer<'de>,
            {
                String::deserialize(deserializer)?
                    .parse()
                    .map_err(de::Error::custom)
            }
        }
    };
}

use artifact_string_impls;

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::{
        ArtifactCompression, ArtifactError, ArtifactLocation, ArtifactRef, MAX_ARTIFACT_BYTES,
        MediaType,
    };
    use crate::digest::Sha256Digest;

    fn example() -> ArtifactRef {
        ArtifactRef::new(
            Sha256Digest::from_bytes([0xab; 32]),
            1_048_576,
            MediaType::new("application/octet-stream").unwrap(),
            ArtifactLocation::new("s3://cloudeck-artifacts/run-42/output.bin").unwrap(),
            Some(ArtifactCompression::Zstd),
        )
        .unwrap()
    }

    #[test]
    fn artifact_references_round_trip_through_serde() {
        let artifact = example();
        let encoded = serde_json::to_string(&artifact).unwrap();
        assert_eq!(
            serde_json::from_str::<ArtifactRef>(&encoded).unwrap(),
            artifact
        );
    }

    #[test]
    fn absent_compression_defaults_to_uncompressed() {
        let uncompressed = json!({
            "content_digest": example().content_digest().as_str(),
            "byte_length": 0,
            "media_type": "text/plain",
            "location": "file:///tmp/empty"
        });
        let artifact = serde_json::from_value::<ArtifactRef>(uncompressed).unwrap();
        assert_eq!(artifact.compression(), None);
        assert_eq!(artifact.byte_length(), 0);
    }

    #[test]
    fn artifact_references_reject_unknown_fields() {
        let mut surprising = serde_json::to_value(example()).unwrap();
        surprising["surprise"] = json!(true);
        assert!(serde_json::from_value::<ArtifactRef>(surprising).is_err());
    }

    #[test]
    fn byte_length_is_bounded_by_the_compiled_ceiling() {
        assert!(matches!(
            ArtifactRef::new(
                example().content_digest().clone(),
                MAX_ARTIFACT_BYTES + 1,
                MediaType::new("application/octet-stream").unwrap(),
                ArtifactLocation::new("s3://bucket/key").unwrap(),
                None,
            ),
            Err(ArtifactError::ByteLengthTooLarge { .. })
        ));

        let mut oversized = serde_json::to_value(example()).unwrap();
        oversized["byte_length"] = json!(MAX_ARTIFACT_BYTES + 1);
        assert!(serde_json::from_value::<ArtifactRef>(oversized).is_err());
    }

    #[test]
    fn media_types_and_locations_enforce_their_syntax() {
        assert!(MediaType::new("application/json").is_ok());
        assert!(MediaType::new("no-slash").is_err());
        assert!(MediaType::new("").is_err());
        assert!(MediaType::new(format!("text/{}", "x".repeat(255))).is_err());
        assert!(MediaType::new("text/plain\n").is_err());

        assert!(ArtifactLocation::new("https://host/path?query=1").is_ok());
        assert!(ArtifactLocation::new("").is_err());
        assert!(ArtifactLocation::new("bad\u{7f}control").is_err());
        assert!(ArtifactLocation::new("x".repeat(2049)).is_err());
    }

    #[test]
    fn compression_labels_use_stable_snake_case_wire_values() {
        assert_eq!(
            serde_json::to_value(ArtifactCompression::Gzip).unwrap(),
            json!("gzip")
        );
        assert_eq!(ArtifactCompression::Brotli.as_str(), "brotli");
    }
}
