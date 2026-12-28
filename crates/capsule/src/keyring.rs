//! Mutable authenticated keyring with algorithm-agile protection slots.
//!
//! Each slot wraps the same content encryption key (CEK) under an explicit
//! scheme identifier. The keyring itself is authenticated separately from the
//! immutable content descriptor and encrypted payload with an HMAC-SHA256 tag
//! keyed by a domain-separated subkey of the CEK. Modifying a keyring always
//! rotates its authentication nonce and revision, and newly wrapped slots
//! always use fresh salts, encapsulation, and AEAD nonces.

use crate::error::CapsuleError;
use crate::recipient::RecipientPublicKey;
use mitsuzo_core::{
    KeyEncapsulation, XWingAccountKeyEncapsulation, XWingKeyEncapsulation, constant_time_eq,
    derive_dual_key, derive_keys, derive_subkey, derive_xwing_account_public_key, hmac_sha256_auth,
    kid_from_xwing_pubkey, unwrap_content_key, wrap_content_key, xchacha_open, xchacha_seal,
};
use zeroize::Zeroize;

pub const KEYRING_MAGIC: &[u8; 8] = b"MITSUKEY";
pub const KEYRING_VERSION: u16 = 1;
pub const SLOT_SCHEME_PASSWORD: u16 = 1;
pub const SLOT_SCHEME_RECIPIENT_XWING: u16 = 2;
pub const SLOT_SCHEME_RECIPIENT_XWING_PASSWORD: u16 = 3;
pub const MAX_KEY_SLOTS: usize = 1024;
pub const MAX_PASSWORD_LEN: usize = 1024;
pub const MAX_HINT_LEN: usize = 256;
const MAX_PRIVATE_HINT_CIPHERTEXT_LEN: usize = MAX_HINT_LEN + 16;
const KEYRING_MAC_INFO: &[u8] = b"mitsuzo-capsule-keyring-mac-key-v1";
const KEYRING_MAC_DOMAIN: &[u8] = b"mitsuzo-capsule-keyring-record-v1";
const RECIPIENT_WRAP_INFO: &[u8] = b"mitsuzo-capsule-recipient-slot-key-v1";
const RECIPIENT_PASSWORD_WRAP_INFO: &[u8] = b"mitsuzo-capsule-recipient-password-slot-key-v1";
const PRIVATE_HINT_KEY_INFO: &[u8] = b"mitsuzo-capsule-private-hint-key-v1";
const PRIVATE_HINT_AAD_PREFIX: &[u8] = b"mitsuzo-capsule-private-hint-v1";

fn random_bytes<const N: usize>() -> Result<[u8; N], CapsuleError> {
    let mut bytes = [0u8; N];
    getrandom::fill(&mut bytes)
        .map_err(|error| CapsuleError::Runtime(format!("randomness unavailable: {error}")))?;
    Ok(bytes)
}

fn random_nonzero_slot_id() -> Result<[u8; 16], CapsuleError> {
    for _ in 0..8 {
        let id = random_bytes::<16>()?;
        if id != [0u8; 16] {
            return Ok(id);
        }
    }
    Err(CapsuleError::Runtime(
        "could not generate a non-zero slot ID".to_string(),
    ))
}

fn validate_password(password: &str) -> Result<(), CapsuleError> {
    if password.is_empty() || password.len() > MAX_PASSWORD_LEN {
        return Err(CapsuleError::InvalidKeySlot(
            "password must be non-empty and within the length limit".to_string(),
        ));
    }
    Ok(())
}

fn validate_hint(hint: &str, label: &str) -> Result<(), CapsuleError> {
    if hint.len() > MAX_HINT_LEN || hint.chars().any(|character| character.is_control()) {
        return Err(CapsuleError::InvalidHint(format!(
            "{label} is invalid or too long"
        )));
    }
    Ok(())
}

fn validate_optional_hint(hint: &Option<String>, label: &str) -> Result<(), CapsuleError> {
    if let Some(hint) = hint {
        validate_hint(hint, label)?;
    }
    Ok(())
}

#[derive(Clone, bitcode::Encode, bitcode::Decode, Debug, PartialEq, Eq)]
pub struct SealedPrivateHint {
    pub nonce: [u8; 24],
    pub ciphertext: Vec<u8>,
}

#[derive(Clone, bitcode::Encode, bitcode::Decode, Debug, PartialEq, Eq)]
pub struct KeySlot {
    pub scheme: u16,
    pub slot_id: [u8; 16],
    pub recipient_kid: Option<[u8; 32]>,
    pub public_hint: Option<String>,
    pub private_hint: Option<SealedPrivateHint>,
    pub salt: Option<[u8; 16]>,
    pub kem_ciphertext: Option<Vec<u8>>,
    pub wrap_nonce: [u8; 12],
    pub wrapped_key: [u8; 48],
}

fn validate_slot_shape(slot: &KeySlot) -> Result<(), CapsuleError> {
    if slot.slot_id == [0u8; 16] {
        return Err(CapsuleError::InvalidKeySlot(
            "slot ID must not be zero".to_string(),
        ));
    }
    validate_optional_hint(&slot.public_hint, "public hint")?;
    if let Some(hint) = &slot.private_hint
        && (hint.nonce == [0u8; 24]
            || hint.ciphertext.is_empty()
            || hint.ciphertext.len() > MAX_PRIVATE_HINT_CIPHERTEXT_LEN)
    {
        return Err(CapsuleError::InvalidHint(
            "private hint is malformed".to_string(),
        ));
    }
    match slot.scheme {
        SLOT_SCHEME_PASSWORD => {
            if slot.salt.is_none()
                || slot.kem_ciphertext.is_some()
                || slot.recipient_kid.is_some()
                || slot.private_hint.is_some()
            {
                return Err(CapsuleError::InvalidKeySlot(
                    "password slot shape is invalid".to_string(),
                ));
            }
        }
        SLOT_SCHEME_RECIPIENT_XWING => {
            if slot.salt.is_some()
                || slot.recipient_kid.is_none()
                || slot
                    .kem_ciphertext
                    .as_ref()
                    .is_none_or(|ct| ct.len() != XWingKeyEncapsulation::CIPHERTEXT_SIZE)
            {
                return Err(CapsuleError::InvalidKeySlot(
                    "recipient slot shape is invalid".to_string(),
                ));
            }
        }
        SLOT_SCHEME_RECIPIENT_XWING_PASSWORD => {
            if slot.salt.is_none()
                || slot.recipient_kid.is_none()
                || slot
                    .kem_ciphertext
                    .as_ref()
                    .is_none_or(|ct| ct.len() != XWingKeyEncapsulation::CIPHERTEXT_SIZE)
            {
                return Err(CapsuleError::InvalidKeySlot(
                    "recipient-plus-password slot shape is invalid".to_string(),
                ));
            }
        }
        other => return Err(CapsuleError::UnsupportedScheme(other)),
    }
    Ok(())
}

fn private_hint_aad(content_id: &[u8; 16], slot_id: &[u8; 16]) -> Vec<u8> {
    let mut aad = Vec::with_capacity(PRIVATE_HINT_AAD_PREFIX.len() + 32);
    aad.extend_from_slice(PRIVATE_HINT_AAD_PREFIX);
    aad.extend_from_slice(content_id);
    aad.extend_from_slice(slot_id);
    aad
}

fn seal_private_hint(
    shared_secret: &[u8; 32],
    content_id: &[u8; 16],
    slot_id: &[u8; 16],
    hint: &str,
) -> Result<SealedPrivateHint, CapsuleError> {
    validate_hint(hint, "recipient-private hint")?;
    let nonce = random_bytes::<24>()?;
    let mut key = derive_subkey(shared_secret, PRIVATE_HINT_KEY_INFO);
    let aad = private_hint_aad(content_id, slot_id);
    let result =
        xchacha_seal(&key, &nonce, &aad, hint.as_bytes()).map_err(CapsuleError::Integrity)?;
    key.zeroize();
    Ok(SealedPrivateHint {
        nonce,
        ciphertext: result,
    })
}

fn open_private_hint(
    shared_secret: &[u8; 32],
    content_id: &[u8; 16],
    slot_id: &[u8; 16],
    sealed: &SealedPrivateHint,
) -> Result<String, CapsuleError> {
    if sealed.ciphertext.is_empty() || sealed.ciphertext.len() > MAX_PRIVATE_HINT_CIPHERTEXT_LEN {
        return Err(CapsuleError::InvalidHint(
            "private hint ciphertext is malformed".to_string(),
        ));
    }
    let mut key = derive_subkey(shared_secret, PRIVATE_HINT_KEY_INFO);
    let aad = private_hint_aad(content_id, slot_id);
    let opened = xchacha_open(&key, &sealed.nonce, &aad, &sealed.ciphertext)
        .map_err(|_| CapsuleError::AuthenticationFailed);
    key.zeroize();
    let mut plaintext = opened?;
    let text = std::str::from_utf8(&plaintext)
        .map_err(|_| CapsuleError::InvalidHint("private hint is not UTF-8".to_string()))?
        .to_string();
    plaintext.zeroize();
    validate_hint(&text, "recipient-private hint")?;
    Ok(text)
}

#[derive(Clone, bitcode::Encode, bitcode::Decode)]
struct KeyringBody {
    magic: [u8; 8],
    version: u16,
    content_id: [u8; 16],
    descriptor_hash: [u8; 32],
    revision: u64,
    auth_nonce: [u8; 16],
    extensions: Vec<u16>,
    slots: Vec<KeySlot>,
}

#[derive(Clone, bitcode::Encode, bitcode::Decode)]
struct KeyringWire {
    body: KeyringBody,
    mac: [u8; 32],
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Keyring {
    content_id: [u8; 16],
    descriptor_hash: [u8; 32],
    revision: u64,
    auth_nonce: [u8; 16],
    extensions: Vec<u16>,
    slots: Vec<KeySlot>,
    mac: [u8; 32],
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeySlotInfo {
    pub scheme: u16,
    pub slot_id: [u8; 16],
    pub recipient_kid: Option<[u8; 32]>,
    pub public_hint: Option<String>,
    pub has_private_hint: bool,
}

impl Keyring {
    pub fn new(content_id: [u8; 16], descriptor_hash: [u8; 32]) -> Self {
        Self {
            content_id,
            descriptor_hash,
            revision: 0,
            auth_nonce: [0u8; 16],
            extensions: Vec::new(),
            slots: Vec::new(),
            mac: [0u8; 32],
        }
    }

    pub fn content_id(&self) -> &[u8; 16] {
        &self.content_id
    }

    pub fn descriptor_hash(&self) -> &[u8; 32] {
        &self.descriptor_hash
    }

    pub fn revision(&self) -> u64 {
        self.revision
    }

    pub fn slot_count(&self) -> usize {
        self.slots.len()
    }

    pub fn slots(&self) -> &[KeySlot] {
        &self.slots
    }

    pub fn slot_infos(&self) -> Vec<KeySlotInfo> {
        self.slots
            .iter()
            .map(|slot| KeySlotInfo {
                scheme: slot.scheme,
                slot_id: slot.slot_id,
                recipient_kid: slot.recipient_kid,
                public_hint: slot.public_hint.clone(),
                has_private_hint: slot.private_hint.is_some(),
            })
            .collect()
    }

    fn body(&self) -> KeyringBody {
        KeyringBody {
            magic: *KEYRING_MAGIC,
            version: KEYRING_VERSION,
            content_id: self.content_id,
            descriptor_hash: self.descriptor_hash,
            revision: self.revision,
            auth_nonce: self.auth_nonce,
            extensions: self.extensions.clone(),
            slots: self.slots.clone(),
        }
    }

    fn mac_for_body(content_key: &[u8; 32], body: &KeyringBody) -> [u8; 32] {
        let mut key = derive_subkey(content_key, KEYRING_MAC_INFO);
        let encoded = bitcode::encode(body);
        let mut input = Vec::with_capacity(KEYRING_MAC_DOMAIN.len() + encoded.len());
        input.extend_from_slice(KEYRING_MAC_DOMAIN);
        input.extend_from_slice(&encoded);
        let tag = hmac_sha256_auth(&key, &input);
        key.zeroize();
        tag
    }

    fn validate_structure(&self) -> Result<(), CapsuleError> {
        if !self.extensions.is_empty() {
            return Err(CapsuleError::UnsupportedExtension(self.extensions[0]));
        }
        if self.content_id == [0u8; 16] {
            return Err(CapsuleError::InvalidKeyring(
                "content ID must not be zero".to_string(),
            ));
        }
        if self.slots.is_empty() || self.slots.len() > MAX_KEY_SLOTS {
            return Err(CapsuleError::InvalidKeyring(
                "keyring must contain between 1 and 1024 slots".to_string(),
            ));
        }
        let mut seen = std::collections::HashSet::new();
        for slot in &self.slots {
            validate_slot_shape(slot)?;
            if !seen.insert(slot.slot_id) {
                return Err(CapsuleError::InvalidKeyring(
                    "duplicate key slot ID".to_string(),
                ));
            }
        }
        Ok(())
    }

    fn replace_slots_and_seal(
        &mut self,
        content_key: &[u8; 32],
        slots: Vec<KeySlot>,
    ) -> Result<(), CapsuleError> {
        if slots.is_empty() || slots.len() > MAX_KEY_SLOTS {
            return Err(CapsuleError::InvalidKeyring(
                "keyring must contain between 1 and 1024 slots".to_string(),
            ));
        }
        let mut seen = std::collections::HashSet::new();
        for slot in &slots {
            validate_slot_shape(slot)?;
            if !seen.insert(slot.slot_id) {
                return Err(CapsuleError::InvalidKeyring(
                    "duplicate key slot ID".to_string(),
                ));
            }
        }
        let revision = self
            .revision
            .checked_add(1)
            .ok_or_else(|| CapsuleError::InvalidKeyring("revision overflow".to_string()))?;
        let auth_nonce = random_bytes::<16>()?;
        let mut next = Self {
            content_id: self.content_id,
            descriptor_hash: self.descriptor_hash,
            revision,
            auth_nonce,
            extensions: Vec::new(),
            slots,
            mac: [0u8; 32],
        };
        let body = next.body();
        next.mac = Self::mac_for_body(content_key, &body);
        *self = next;
        Ok(())
    }

    fn new_slot_id(&self) -> Result<[u8; 16], CapsuleError> {
        for _ in 0..16 {
            let id = random_nonzero_slot_id()?;
            if self.slots.iter().all(|slot| slot.slot_id != id) {
                return Ok(id);
            }
        }
        Err(CapsuleError::Runtime(
            "could not generate a unique slot ID".to_string(),
        ))
    }

    pub fn add_password_slot(
        &mut self,
        content_key: &[u8; 32],
        password: &str,
        public_hint: Option<String>,
    ) -> Result<(), CapsuleError> {
        validate_password(password)?;
        validate_optional_hint(&public_hint, "public hint")?;
        let slot_id = self.new_slot_id()?;
        let salt = random_bytes::<16>()?;
        let (mut kek, _) = derive_keys(password, &salt).map_err(CapsuleError::Runtime)?;
        let (wrap_nonce, wrapped_key) =
            wrap_content_key(content_key, &kek).map_err(CapsuleError::Runtime)?;
        kek.zeroize();
        let slot = KeySlot {
            scheme: SLOT_SCHEME_PASSWORD,
            slot_id,
            recipient_kid: None,
            public_hint,
            private_hint: None,
            salt: Some(salt),
            kem_ciphertext: None,
            wrap_nonce,
            wrapped_key,
        };
        let mut slots = self.slots.clone();
        slots.push(slot);
        self.replace_slots_and_seal(content_key, slots)
    }

    pub fn add_recipient_slot(
        &mut self,
        content_key: &[u8; 32],
        recipient: &RecipientPublicKey,
        public_hint: Option<String>,
        private_hint: Option<String>,
    ) -> Result<(), CapsuleError> {
        recipient.validate()?;
        validate_optional_hint(&public_hint, "public hint")?;
        validate_optional_hint(&private_hint, "recipient-private hint")?;
        let slot_id = self.new_slot_id()?;
        let (mut shared_secret, kem_ciphertext) =
            XWingKeyEncapsulation::encapsulate(&recipient.xwing_public_key)
                .map_err(CapsuleError::InvalidRecipient)?;
        let mut wrap_key = derive_subkey(&shared_secret, RECIPIENT_WRAP_INFO);
        let (wrap_nonce, wrapped_key) =
            wrap_content_key(content_key, &wrap_key).map_err(CapsuleError::Runtime)?;
        wrap_key.zeroize();
        let private_hint = match private_hint {
            Some(hint) => Some(seal_private_hint(
                &shared_secret,
                &self.content_id,
                &slot_id,
                &hint,
            )?),
            None => None,
        };
        shared_secret.zeroize();
        let slot = KeySlot {
            scheme: SLOT_SCHEME_RECIPIENT_XWING,
            slot_id,
            recipient_kid: Some(recipient.kid),
            public_hint,
            private_hint,
            salt: None,
            kem_ciphertext: Some(kem_ciphertext),
            wrap_nonce,
            wrapped_key,
        };
        let mut slots = self.slots.clone();
        slots.push(slot);
        self.replace_slots_and_seal(content_key, slots)
    }

    pub fn add_recipient_password_slot(
        &mut self,
        content_key: &[u8; 32],
        recipient: &RecipientPublicKey,
        password: &str,
        public_hint: Option<String>,
        private_hint: Option<String>,
    ) -> Result<(), CapsuleError> {
        recipient.validate()?;
        validate_password(password)?;
        validate_optional_hint(&public_hint, "public hint")?;
        validate_optional_hint(&private_hint, "recipient-private hint")?;
        let slot_id = self.new_slot_id()?;
        let salt = random_bytes::<16>()?;
        let (mut password_key, _) = derive_keys(password, &salt).map_err(CapsuleError::Runtime)?;
        let (mut shared_secret, kem_ciphertext) =
            XWingKeyEncapsulation::encapsulate(&recipient.xwing_public_key)
                .map_err(CapsuleError::InvalidRecipient)?;
        let mut combined =
            derive_dual_key(&shared_secret, &password_key, RECIPIENT_PASSWORD_WRAP_INFO);
        let (wrap_nonce, wrapped_key) =
            wrap_content_key(content_key, &combined).map_err(CapsuleError::Runtime)?;
        combined.zeroize();
        password_key.zeroize();
        let private_hint = match private_hint {
            Some(hint) => Some(seal_private_hint(
                &shared_secret,
                &self.content_id,
                &slot_id,
                &hint,
            )?),
            None => None,
        };
        shared_secret.zeroize();
        let slot = KeySlot {
            scheme: SLOT_SCHEME_RECIPIENT_XWING_PASSWORD,
            slot_id,
            recipient_kid: Some(recipient.kid),
            public_hint,
            private_hint,
            salt: Some(salt),
            kem_ciphertext: Some(kem_ciphertext),
            wrap_nonce,
            wrapped_key,
        };
        let mut slots = self.slots.clone();
        slots.push(slot);
        self.replace_slots_and_seal(content_key, slots)
    }

    pub fn rewrap_password_slot(
        &mut self,
        content_key: &[u8; 32],
        slot_id: [u8; 16],
        new_password: &str,
        public_hint: Option<String>,
    ) -> Result<(), CapsuleError> {
        validate_password(new_password)?;
        validate_optional_hint(&public_hint, "public hint")?;
        let mut slots = self.slots.clone();
        let slot = slots
            .iter_mut()
            .find(|slot| slot.slot_id == slot_id)
            .ok_or_else(|| CapsuleError::InvalidKeySlot("slot not found".to_string()))?;
        if slot.scheme != SLOT_SCHEME_PASSWORD {
            return Err(CapsuleError::UnsupportedScheme(slot.scheme));
        }
        let salt = random_bytes::<16>()?;
        let (mut kek, _) = derive_keys(new_password, &salt).map_err(CapsuleError::Runtime)?;
        let (wrap_nonce, wrapped_key) =
            wrap_content_key(content_key, &kek).map_err(CapsuleError::Runtime)?;
        kek.zeroize();
        slot.salt = Some(salt);
        slot.wrap_nonce = wrap_nonce;
        slot.wrapped_key = wrapped_key;
        slot.public_hint = public_hint;
        slot.private_hint = None;
        self.replace_slots_and_seal(content_key, slots)
    }

    pub fn remove_slot(
        &mut self,
        content_key: &[u8; 32],
        slot_id: [u8; 16],
    ) -> Result<(), CapsuleError> {
        if self.slots.len() <= 1 {
            return Err(CapsuleError::InvalidKeyring(
                "cannot remove the last key slot".to_string(),
            ));
        }
        let mut slots = self.slots.clone();
        let previous_len = slots.len();
        slots.retain(|slot| slot.slot_id != slot_id);
        if slots.len() == previous_len {
            return Err(CapsuleError::InvalidKeySlot("slot not found".to_string()));
        }
        self.replace_slots_and_seal(content_key, slots)
    }

    pub fn encode(&self) -> Result<Vec<u8>, CapsuleError> {
        if self.revision == 0 || self.mac == [0u8; 32] {
            return Err(CapsuleError::InvalidKeyring(
                "keyring is not sealed".to_string(),
            ));
        }
        self.validate_structure()?;
        let wire = KeyringWire {
            body: self.body(),
            mac: self.mac,
        };
        let encoded = bitcode::encode(&wire);
        if encoded.len() > 4 * 1024 * 1024 {
            return Err(CapsuleError::InvalidKeyring(
                "keyring is too large".to_string(),
            ));
        }
        Ok(encoded)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, CapsuleError> {
        if bytes.len() < 32 || bytes.len() > 4 * 1024 * 1024 {
            return Err(CapsuleError::InvalidKeyring(
                "keyring length is out of bounds".to_string(),
            ));
        }
        let wire: KeyringWire = bitcode::decode(bytes)
            .map_err(|error| CapsuleError::InvalidKeyring(error.to_string()))?;
        if &wire.body.magic != KEYRING_MAGIC {
            return Err(CapsuleError::InvalidKeyring(
                "invalid keyring magic".to_string(),
            ));
        }
        if wire.body.version != KEYRING_VERSION {
            return Err(CapsuleError::UnsupportedKeyringVersion(wire.body.version));
        }
        if !wire.body.extensions.is_empty() {
            return Err(CapsuleError::UnsupportedExtension(wire.body.extensions[0]));
        }
        if wire.body.revision == 0 {
            return Err(CapsuleError::InvalidKeyring(
                "keyring revision must be non-zero".to_string(),
            ));
        }
        let keyring = Self {
            content_id: wire.body.content_id,
            descriptor_hash: wire.body.descriptor_hash,
            revision: wire.body.revision,
            auth_nonce: wire.body.auth_nonce,
            extensions: wire.body.extensions,
            slots: wire.body.slots,
            mac: wire.mac,
        };
        keyring.validate_structure()?;
        if keyring.mac == [0u8; 32] {
            return Err(CapsuleError::InvalidKeyring(
                "keyring MAC is missing".to_string(),
            ));
        }
        Ok(keyring)
    }

    pub fn validate_for_descriptor(
        &self,
        descriptor: &crate::descriptor::CapsuleDescriptor,
        descriptor_hash: &[u8; 32],
    ) -> Result<(), CapsuleError> {
        self.validate_structure()?;
        if self.content_id != descriptor.content_id || self.descriptor_hash != *descriptor_hash {
            return Err(CapsuleError::InvalidKeyring(
                "keyring binding does not match capsule descriptor".to_string(),
            ));
        }
        Ok(())
    }

    pub fn verify_mac(&self, content_key: &[u8; 32]) -> bool {
        let body = self.body();
        let expected = Self::mac_for_body(content_key, &body);
        constant_time_eq(&expected, &self.mac)
    }

    fn find_recipient_shared_secret(
        &self,
        slot: &KeySlot,
        credentials: &CredentialSet,
    ) -> Result<Option<[u8; 32]>, CapsuleError> {
        let Some(recipient_kid) = slot.recipient_kid else {
            return Ok(None);
        };
        let Some(kem_ciphertext) = slot.kem_ciphertext.as_deref() else {
            return Ok(None);
        };
        for seed in credentials.recipient_seeds() {
            let public_key =
                derive_xwing_account_public_key(seed).map_err(CapsuleError::Runtime)?;
            if kid_from_xwing_pubkey(&public_key) != recipient_kid {
                continue;
            }
            match XWingAccountKeyEncapsulation::decapsulate(seed, kem_ciphertext) {
                Ok(shared_secret) => return Ok(Some(shared_secret)),
                Err(_) => continue,
            }
        }
        Ok(None)
    }

    fn unwrap_slot(
        &self,
        slot: &KeySlot,
        credentials: &CredentialSet,
    ) -> Result<Option<[u8; 32]>, CapsuleError> {
        match slot.scheme {
            SLOT_SCHEME_PASSWORD => {
                let Some(salt) = slot.salt.as_ref() else {
                    return Ok(None);
                };
                for password in credentials.passwords() {
                    let (mut kek, _) =
                        derive_keys(password, salt).map_err(CapsuleError::Runtime)?;
                    let result = unwrap_content_key(&slot.wrapped_key, &slot.wrap_nonce, &kek).ok();
                    kek.zeroize();
                    if let Some(cek) = result {
                        return Ok(Some(cek));
                    }
                }
                Ok(None)
            }
            SLOT_SCHEME_RECIPIENT_XWING => {
                let Some(mut shared_secret) =
                    self.find_recipient_shared_secret(slot, credentials)?
                else {
                    return Ok(None);
                };
                let mut wrap_key = derive_subkey(&shared_secret, RECIPIENT_WRAP_INFO);
                let result =
                    unwrap_content_key(&slot.wrapped_key, &slot.wrap_nonce, &wrap_key).ok();
                wrap_key.zeroize();
                shared_secret.zeroize();
                Ok(result)
            }
            SLOT_SCHEME_RECIPIENT_XWING_PASSWORD => {
                let Some(mut shared_secret) =
                    self.find_recipient_shared_secret(slot, credentials)?
                else {
                    return Ok(None);
                };
                let Some(salt) = slot.salt.as_ref() else {
                    shared_secret.zeroize();
                    return Ok(None);
                };
                let mut found = None;
                for password in credentials.passwords() {
                    let (mut password_key, _) =
                        derive_keys(password, salt).map_err(CapsuleError::Runtime)?;
                    let mut combined = derive_dual_key(
                        &shared_secret,
                        &password_key,
                        RECIPIENT_PASSWORD_WRAP_INFO,
                    );
                    let result =
                        unwrap_content_key(&slot.wrapped_key, &slot.wrap_nonce, &combined).ok();
                    combined.zeroize();
                    password_key.zeroize();
                    if let Some(cek) = result {
                        found = Some(cek);
                        break;
                    }
                }
                shared_secret.zeroize();
                Ok(found)
            }
            other => Err(CapsuleError::UnsupportedScheme(other)),
        }
    }

    pub fn open_content_key(&self, credentials: &CredentialSet) -> Result<[u8; 32], CapsuleError> {
        if credentials.is_empty() {
            return Err(CapsuleError::MissingCredentials);
        }
        for slot in &self.slots {
            if let Some(cek) = self.unwrap_slot(slot, credentials)? {
                if self.verify_mac(&cek) {
                    return Ok(cek);
                }
                return Err(CapsuleError::AuthenticationFailed);
            }
        }
        Err(CapsuleError::WrongCredentials)
    }

    pub fn decrypt_private_hint(
        &self,
        slot_id: [u8; 16],
        credentials: &CredentialSet,
    ) -> Result<Option<String>, CapsuleError> {
        let slot = self
            .slots
            .iter()
            .find(|slot| slot.slot_id == slot_id)
            .ok_or_else(|| CapsuleError::InvalidKeySlot("slot not found".to_string()))?;
        if slot.scheme != SLOT_SCHEME_RECIPIENT_XWING
            && slot.scheme != SLOT_SCHEME_RECIPIENT_XWING_PASSWORD
        {
            return Err(CapsuleError::InvalidHint(
                "slot has no recipient-private hint".to_string(),
            ));
        }
        let Some(hint) = slot.private_hint.as_ref() else {
            return Ok(None);
        };
        let Some(mut shared_secret) = self.find_recipient_shared_secret(slot, credentials)? else {
            return Err(CapsuleError::WrongCredentials);
        };
        let result = open_private_hint(&shared_secret, &self.content_id, &slot.slot_id, hint);
        shared_secret.zeroize();
        result.map(Some)
    }
}

#[derive(Clone, Debug, Default)]
pub struct CredentialSet {
    passwords: Vec<String>,
    recipients: Vec<[u8; 32]>,
}

impl CredentialSet {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn add_password(mut self, password: impl Into<String>) -> Self {
        self.passwords.push(password.into());
        self
    }

    pub fn add_recipient_seed(mut self, seed: [u8; 32]) -> Self {
        self.recipients.push(seed);
        self
    }

    pub fn is_empty(&self) -> bool {
        self.passwords.is_empty() && self.recipients.is_empty()
    }

    pub fn credential_count(&self) -> usize {
        self.passwords.len() + self.recipients.len()
    }

    pub fn passwords(&self) -> impl Iterator<Item = &str> {
        self.passwords.iter().map(String::as_str)
    }

    pub fn recipient_seeds(&self) -> impl Iterator<Item = &[u8; 32]> {
        self.recipients.iter()
    }
}

impl Drop for CredentialSet {
    fn drop(&mut self) {
        for password in &mut self.passwords {
            password.zeroize();
        }
        for seed in &mut self.recipients {
            seed.zeroize();
        }
    }
}

pub enum ProtectionSpec {
    Password {
        password: String,
        public_hint: Option<String>,
    },
    Recipient {
        recipient: RecipientPublicKey,
        public_hint: Option<String>,
        private_hint: Option<String>,
    },
    RecipientPassword {
        recipient: RecipientPublicKey,
        password: String,
        public_hint: Option<String>,
        private_hint: Option<String>,
    },
}

pub fn build_keyring(
    descriptor: &crate::descriptor::CapsuleDescriptor,
    descriptor_hash: &[u8; 32],
    content_key: &[u8; 32],
    protections: Vec<ProtectionSpec>,
) -> Result<Keyring, CapsuleError> {
    if protections.is_empty() {
        return Err(CapsuleError::InvalidKeyring(
            "at least one key protection is required".to_string(),
        ));
    }
    let mut keyring = Keyring::new(descriptor.content_id, *descriptor_hash);
    for protection in &protections {
        match protection {
            ProtectionSpec::Password {
                password,
                public_hint,
            } => keyring.add_password_slot(content_key, password, public_hint.clone())?,
            ProtectionSpec::Recipient {
                recipient,
                public_hint,
                private_hint,
            } => keyring.add_recipient_slot(
                content_key,
                recipient,
                public_hint.clone(),
                private_hint.clone(),
            )?,
            ProtectionSpec::RecipientPassword {
                recipient,
                password,
                public_hint,
                private_hint,
            } => keyring.add_recipient_password_slot(
                content_key,
                recipient,
                password,
                public_hint.clone(),
                private_hint.clone(),
            )?,
        }
    }
    drop(protections);
    Ok(keyring)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::descriptor::{CapsuleDescriptor, descriptor_hash};
    use crate::recipient::RecipientPublicKey;
    use mitsuzo_core::{derive_xwing_account_public_key, pubkey_from_scalar};
    use mitsuzo_types::CipherSuite;

    fn descriptor(id: [u8; 16]) -> CapsuleDescriptor {
        CapsuleDescriptor {
            version: 1,
            content_id: id,
            cipher: CipherSuite::XChaCha20Poly1305,
            nonce: vec![1u8; 24],
            content_framing_version: 1,
            bundle_format_version: 1,
            encryption_chunk_size: 65536,
            chunk_count: 1,
            ciphertext_length: 16,
            extensions: Vec::new(),
        }
    }

    fn digest(descriptor: &CapsuleDescriptor) -> [u8; 32] {
        descriptor_hash(&descriptor.encode().unwrap())
    }

    #[test]
    fn password_recipient_and_combined_slots_require_their_credentials() {
        let content_key = [9u8; 32];
        let desc = descriptor([4u8; 16]);
        let hash = digest(&desc);
        let recipient_scalar = [21u8; 32];
        let recipient = RecipientPublicKey::new(
            Some("Bob".to_string()),
            derive_xwing_account_public_key(&recipient_scalar).unwrap(),
            Some(pubkey_from_scalar(&recipient_scalar)),
        )
        .unwrap();
        let keyring = build_keyring(
            &desc,
            &hash,
            &content_key,
            vec![
                ProtectionSpec::Password {
                    password: "pw-one".to_string(),
                    public_hint: Some("public hint".to_string()),
                },
                ProtectionSpec::Recipient {
                    recipient: recipient.clone(),
                    public_hint: None,
                    private_hint: Some("recipient hint".to_string()),
                },
                ProtectionSpec::RecipientPassword {
                    recipient,
                    password: "pw-two".to_string(),
                    public_hint: None,
                    private_hint: None,
                },
            ],
        )
        .unwrap();
        assert_eq!(keyring.slot_count(), 3);
        let encoded = keyring.encode().unwrap();
        let parsed = Keyring::decode(&encoded).unwrap();
        assert_eq!(parsed, keyring);
        assert!(parsed.verify_mac(&content_key));
        assert!(!parsed.verify_mac(&[8u8; 32]));

        let cek = parsed
            .open_content_key(&CredentialSet::new().add_password("pw-one"))
            .unwrap();
        assert_eq!(cek, content_key);
        let cek = parsed
            .open_content_key(&CredentialSet::new().add_recipient_seed(recipient_scalar))
            .unwrap();
        assert_eq!(cek, content_key);
        assert!(matches!(
            parsed.open_content_key(&CredentialSet::new()),
            Err(CapsuleError::MissingCredentials)
        ));
        assert!(matches!(
            parsed.open_content_key(&CredentialSet::new().add_password("wrong")),
            Err(CapsuleError::WrongCredentials)
        ));
        // Combined slot requires both credentials; neither alone may open it.
        let only_recipient_slot = {
            let desc2 = descriptor([5u8; 16]);
            let hash2 = digest(&desc2);
            let recipient2 = parsed
                .slots()
                .iter()
                .find(|slot| slot.scheme == SLOT_SCHEME_RECIPIENT_XWING_PASSWORD)
                .and_then(|slot| slot.recipient_kid)
                .map(|kid| {
                    let scalar = recipient_scalar;
                    RecipientPublicKey {
                        kid,
                        name: None,
                        xwing_public_key: derive_xwing_account_public_key(&scalar).unwrap(),
                        x25519_public_key: None,
                    }
                })
                .unwrap();
            build_keyring(
                &desc2,
                &hash2,
                &content_key,
                vec![ProtectionSpec::RecipientPassword {
                    recipient: recipient2,
                    password: "both".to_string(),
                    public_hint: None,
                    private_hint: None,
                }],
            )
            .unwrap()
        };
        assert!(matches!(
            only_recipient_slot
                .open_content_key(&CredentialSet::new().add_recipient_seed(recipient_scalar)),
            Err(CapsuleError::WrongCredentials)
        ));
        assert!(matches!(
            only_recipient_slot.open_content_key(&CredentialSet::new().add_password("both")),
            Err(CapsuleError::WrongCredentials)
        ));
        let cek = only_recipient_slot
            .open_content_key(
                &CredentialSet::new()
                    .add_recipient_seed(recipient_scalar)
                    .add_password("both"),
            )
            .unwrap();
        assert_eq!(cek, content_key);
    }

    #[test]
    fn keyring_mutations_rotate_authentication_nonce_and_keep_binding() {
        let content_key = [2u8; 32];
        let desc = descriptor([7u8; 16]);
        let hash = digest(&desc);
        let mut keyring = Keyring::new(desc.content_id, hash);
        keyring
            .add_password_slot(&content_key, "first", None)
            .unwrap();
        let first_nonce = keyring.auth_nonce;
        let first_revision = keyring.revision;
        keyring
            .add_password_slot(&content_key, "second", None)
            .unwrap();
        assert_ne!(keyring.auth_nonce, first_nonce);
        assert_eq!(keyring.revision, first_revision + 1);
        let slot_id = keyring.slots[0].slot_id;
        keyring
            .rewrap_password_slot(&content_key, slot_id, "changed", None)
            .unwrap();
        assert!(
            keyring
                .open_content_key(&CredentialSet::new().add_password("first"))
                .is_err()
        );
        assert_eq!(
            keyring
                .open_content_key(&CredentialSet::new().add_password("changed"))
                .unwrap(),
            content_key
        );
        keyring.remove_slot(&content_key, slot_id).unwrap();
        assert_eq!(keyring.slot_count(), 1);
        assert!(matches!(
            keyring.remove_slot(&content_key, keyring.slots[0].slot_id),
            Err(CapsuleError::InvalidKeyring(_))
        ));
    }

    #[test]
    fn unknown_scheme_and_extension_are_rejected() {
        let content_key = [2u8; 32];
        let desc = descriptor([7u8; 16]);
        let hash = digest(&desc);
        let mut keyring = Keyring::new(desc.content_id, hash);
        keyring.add_password_slot(&content_key, "pw", None).unwrap();
        let mut wire: KeyringWire = bitcode::decode(&keyring.encode().unwrap()).unwrap();
        wire.body.slots[0].scheme = 999;
        assert_eq!(
            Keyring::decode(&bitcode::encode(&wire)),
            Err(CapsuleError::UnsupportedScheme(999))
        );
        let mut wire: KeyringWire = bitcode::decode(&keyring.encode().unwrap()).unwrap();
        wire.body.extensions.push(5);
        assert_eq!(
            Keyring::decode(&bitcode::encode(&wire)),
            Err(CapsuleError::UnsupportedExtension(5))
        );
    }
}
