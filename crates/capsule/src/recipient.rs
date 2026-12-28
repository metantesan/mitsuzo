//! Portable recipient public-key files for offline recipient selection.
//! These files contain public keys and optional display names only.

use crate::error::CapsuleError;
use base64::{Engine as _, engine::general_purpose::STANDARD};
use mitsuzo_core::{KeyEncapsulation, XWingKeyEncapsulation, kid_from_xwing_pubkey};
use serde::{Deserialize, Serialize};

pub const RECIPIENT_FILE_FORMAT: &str = "mitsuzo-recipient-public-key";
pub const RECIPIENT_FILE_VERSION: u16 = 1;
const MAX_RECIPIENT_NAME_LEN: usize = 128;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecipientPublicKey {
    pub kid: [u8; 32],
    pub name: Option<String>,
    pub xwing_public_key: Vec<u8>,
    pub x25519_public_key: Option<[u8; 32]>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RecipientKeyFile {
    format: String,
    version: u16,
    kid: String,
    name: Option<String>,
    xwing_public_key: String,
    x25519_public_key: Option<String>,
}

impl RecipientPublicKey {
    pub fn new(
        name: Option<String>,
        xwing_public_key: Vec<u8>,
        x25519_public_key: Option<[u8; 32]>,
    ) -> Result<Self, CapsuleError> {
        let kid = kid_from_xwing_pubkey(&xwing_public_key);
        let key = Self {
            kid,
            name,
            xwing_public_key,
            x25519_public_key,
        };
        key.validate()?;
        Ok(key)
    }

    pub fn validate(&self) -> Result<(), CapsuleError> {
        XWingKeyEncapsulation::validate_public_key(&self.xwing_public_key)
            .map_err(CapsuleError::InvalidRecipient)?;
        if kid_from_xwing_pubkey(&self.xwing_public_key) != self.kid {
            return Err(CapsuleError::InvalidRecipient(
                "account ID does not match the X-Wing public key".to_string(),
            ));
        }
        if let Some(name) = &self.name
            && (name.len() > MAX_RECIPIENT_NAME_LEN
                || name.chars().any(|character| character.is_control()))
        {
            return Err(CapsuleError::InvalidRecipient(
                "invalid recipient display name".to_string(),
            ));
        }
        Ok(())
    }

    pub fn kid_hex(&self) -> String {
        self.kid.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    pub fn to_json(&self) -> Result<String, CapsuleError> {
        self.validate()?;
        let file = RecipientKeyFile {
            format: RECIPIENT_FILE_FORMAT.to_string(),
            version: RECIPIENT_FILE_VERSION,
            kid: self.kid_hex(),
            name: self.name.clone(),
            xwing_public_key: STANDARD.encode(&self.xwing_public_key),
            x25519_public_key: self.x25519_public_key.map(|key| STANDARD.encode(key)),
        };
        serde_json::to_string_pretty(&file)
            .map_err(|error| CapsuleError::InvalidRecipient(error.to_string()))
    }

    pub fn from_json(text: &str) -> Result<Self, CapsuleError> {
        let file: RecipientKeyFile = serde_json::from_str(text)
            .map_err(|error| CapsuleError::InvalidRecipient(error.to_string()))?;
        if file.format != RECIPIENT_FILE_FORMAT {
            return Err(CapsuleError::InvalidRecipient(
                "unsupported recipient key file format".to_string(),
            ));
        }
        if file.version != RECIPIENT_FILE_VERSION {
            return Err(CapsuleError::InvalidRecipient(format!(
                "unsupported recipient key file version {}",
                file.version
            )));
        }
        let kid_bytes = decode_hex(&file.kid)?;
        let kid: [u8; 32] = kid_bytes
            .try_into()
            .map_err(|_| CapsuleError::InvalidRecipient("invalid account ID length".to_string()))?;
        let xwing_public_key = STANDARD
            .decode(&file.xwing_public_key)
            .map_err(|_| CapsuleError::InvalidRecipient("invalid X-Wing public key".to_string()))?;
        let x25519_public_key = match file.x25519_public_key {
            Some(encoded) => {
                let bytes = STANDARD.decode(&encoded).map_err(|_| {
                    CapsuleError::InvalidRecipient("invalid X25519 public key".to_string())
                })?;
                Some(bytes.try_into().map_err(|_| {
                    CapsuleError::InvalidRecipient("invalid X25519 public key length".to_string())
                })?)
            }
            None => None,
        };
        let recipient = Self {
            kid,
            name: file.name,
            xwing_public_key,
            x25519_public_key,
        };
        recipient.validate()?;
        Ok(recipient)
    }
}

fn decode_hex(value: &str) -> Result<Vec<u8>, CapsuleError> {
    if !value.len().is_multiple_of(2) || value.len() > 128 {
        return Err(CapsuleError::InvalidRecipient(
            "invalid hex account ID".to_string(),
        ));
    }
    let mut bytes = Vec::with_capacity(value.len() / 2);
    let raw = value.as_bytes();
    let mut index = 0;
    while index < raw.len() {
        let pair = std::str::from_utf8(&raw[index..index + 2])
            .map_err(|_| CapsuleError::InvalidRecipient("invalid hex account ID".to_string()))?;
        bytes.push(
            u8::from_str_radix(pair, 16).map_err(|_| {
                CapsuleError::InvalidRecipient("invalid hex account ID".to_string())
            })?,
        );
        index += 2;
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use mitsuzo_core::{derive_xwing_account_public_key, pubkey_from_scalar};

    #[test]
    fn recipient_public_key_round_trips_without_private_material() {
        let scalar = [12u8; 32];
        let xwing = derive_xwing_account_public_key(&scalar).unwrap();
        let recipient = RecipientPublicKey::new(
            Some("Alice".to_string()),
            xwing,
            Some(pubkey_from_scalar(&scalar)),
        )
        .unwrap();
        let json = recipient.to_json().unwrap();
        assert!(!json.contains("scalar"));
        let imported = RecipientPublicKey::from_json(&json).unwrap();
        assert_eq!(imported, recipient);
        assert!(RecipientPublicKey::from_json(&json.replace("Alice", "Bob")).is_ok());
        let truncated = json.replace(&recipient.kid_hex(), &"00".repeat(32));
        assert!(RecipientPublicKey::from_json(&truncated).is_err());
    }
}
