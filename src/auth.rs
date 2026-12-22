use aes::cipher::KeyIvInit;
use cbc::cipher::{BlockModeDecrypt, BlockModeEncrypt, block_padding::Pkcs7};
use md5::{Digest as Md5Digest, Md5};
use pbkdf2::pbkdf2_hmac;
use sha1::Sha1;
use sha2::Sha512;

pub type Aes192CbcEnc = cbc::Encryptor<aes::Aes192>;
pub type Aes192CbcDec = cbc::Decryptor<aes::Aes192>;
pub type Aes256CbcEnc = cbc::Encryptor<aes::Aes256>;
pub type Aes256CbcDec = cbc::Decryptor<aes::Aes256>;

const ZERO_IV: [u8; 16] = [0u8; 16];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verifier {
    V11G,
    V12C,
}

enum AuthMaterial {
    Password(Vec<u8>),
    Verifier11g([u8; 24]),
    Verifier12c([u8; 64]),
}

pub struct AuthState {
    pub verifier: Verifier,
    secret: AuthMaterial,
    pub vfr_data: [u8; 16],
    pub server_a: Vec<u8>,
    pub client_b: Option<Vec<u8>>,
    pub csk_salt: Option<[u8; 16]>,
    pub vgen_count: u32,
    pub sder_count: u32,
}

impl AuthState {
    pub fn new_11g(password: impl Into<Vec<u8>>) -> Self {
        let mut vfr = [0u8; 16];
        rand::fill(&mut vfr);
        let mut server_a = vec![0u8; 48];
        rand::fill(&mut server_a);
        Self {
            verifier: Verifier::V11G,
            secret: AuthMaterial::Password(password.into()),
            vfr_data: vfr,
            server_a,
            client_b: None,
            csk_salt: None,
            vgen_count: 0,
            sder_count: 0,
        }
    }

    pub fn new_12c(password: impl Into<Vec<u8>>) -> Self {
        let mut vfr = [0u8; 16];
        rand::fill(&mut vfr);
        let mut server_a = vec![0u8; 32];
        rand::fill(&mut server_a);
        let mut csk_salt = [0u8; 16];
        rand::fill(&mut csk_salt);
        Self {
            verifier: Verifier::V12C,
            secret: AuthMaterial::Password(password.into()),
            vfr_data: vfr,
            server_a,
            client_b: None,
            csk_salt: Some(csk_salt),
            vgen_count: 4096,
            sder_count: 3,
        }
    }

    pub fn new_11g_from_verifier(salt_11g: [u8; 16], hash_11g: [u8; 24]) -> Self {
        let mut server_a = vec![0u8; 48];
        rand::fill(&mut server_a);
        Self {
            verifier: Verifier::V11G,
            secret: AuthMaterial::Verifier11g(hash_11g),
            vfr_data: salt_11g,
            server_a,
            client_b: None,
            csk_salt: None,
            vgen_count: 0,
            sder_count: 0,
        }
    }

    pub fn new_12c_from_verifier(salt_12c: [u8; 16], rounds_12c: u32, key_12c: [u8; 64]) -> Self {
        let mut server_a = vec![0u8; 32];
        rand::fill(&mut server_a);
        let mut csk_salt = [0u8; 16];
        rand::fill(&mut csk_salt);
        Self {
            verifier: Verifier::V12C,
            secret: AuthMaterial::Verifier12c(key_12c),
            vfr_data: salt_12c,
            server_a,
            client_b: None,
            csk_salt: Some(csk_salt),
            vgen_count: rounds_12c,
            sder_count: 3,
        }
    }

    fn key_11g(&self) -> Vec<u8> {
        match &self.secret {
            AuthMaterial::Password(password) => password_hash_11g(password, &self.vfr_data),
            AuthMaterial::Verifier11g(hash) => hash.to_vec(),
            AuthMaterial::Verifier12c(_) => unreachable!("12c verifier in 11g state"),
        }
    }

    fn speedy_key_12c(&self) -> Vec<u8> {
        match &self.secret {
            AuthMaterial::Password(password) => {
                password_key_12c(password, &self.vfr_data, self.vgen_count)
            }
            AuthMaterial::Verifier12c(key) => key.to_vec(),
            AuthMaterial::Verifier11g(_) => unreachable!("11g verifier in 12c state"),
        }
    }

    fn key_12c(&self) -> Vec<u8> {
        let speedy = self.speedy_key_12c();
        let mut hasher = Sha512::new();
        hasher.update(&speedy);
        hasher.update(self.vfr_data);
        hasher.finalize()[..32].to_vec()
    }

    pub fn phase_one_sesskey(&self) -> Vec<u8> {
        match self.verifier {
            Verifier::V11G => {
                let key = self.key_11g();
                aes192_encrypt_no_padding(&key, &self.server_a)
            }
            Verifier::V12C => {
                let key = self.key_12c();
                aes256_encrypt_no_padding(&key, &self.server_a)
            }
        }
    }

    pub fn set_client_sesskey(&mut self, client_sesskey_hex: &str) -> Result<(), String> {
        let ciphertext = hex::decode(client_sesskey_hex).map_err(|e| e.to_string())?;
        let plaintext = match self.verifier {
            Verifier::V11G => {
                let key = self.key_11g();
                // Client sends exactly 48 bytes (3 blocks) with no padding.
                let plain = aes192_decrypt_no_padding(&key, &ciphertext)?;
                if plain.len() < 40 {
                    return Err("client session key too short".to_string());
                }
                plain
            }
            Verifier::V12C => {
                let key = self.key_12c();
                // Client sends exactly 32 bytes (2 blocks) with no padding.
                let plain = aes256_decrypt_no_padding(&key, &ciphertext)?;
                if plain.len() < 32 {
                    return Err("client session key too short".to_string());
                }
                plain
            }
        };
        tracing::debug!("received and decrypted client session key");
        self.client_b = Some(plaintext);
        Ok(())
    }

    pub fn combo_key(&self) -> Vec<u8> {
        match self.verifier {
            Verifier::V11G => {
                let server_a = &self.server_a;
                let client_b = self.client_b.as_ref().expect("client_b not set");
                let xored: Vec<u8> = server_a[16..40]
                    .iter()
                    .zip(&client_b[16..40])
                    .map(|(a, b)| a ^ b)
                    .collect();
                let mut combo = md5(&xored[..16]);
                combo.extend_from_slice(&md5(&xored[16..])[..8]);
                combo
            }
            Verifier::V12C => {
                let server_a = &self.server_a;
                let client_b = self.client_b.as_ref().expect("client_b not set");
                let combo_input = format!(
                    "{}{}",
                    hex::encode_upper(&client_b[..32]),
                    hex::encode_upper(&server_a[..32])
                );
                let salt = self.csk_salt.expect("csk_salt not set");
                pbkdf2_sha512(combo_input.as_bytes(), &salt, self.sder_count, 32)
            }
        }
    }

    pub fn verify_password(&self, auth_password_hex: &str) -> Result<(), String> {
        self.verify_password_recovering(auth_password_hex)
            .map(|mut password| password.fill(0))
    }

    /// [`AuthState::verify_password`] that also hands back the plaintext
    /// password the client proved knowledge of (the bytes after the 16-byte
    /// random prefix of the decrypted `AUTH_PASSWORD`), for a caller that must
    /// check it against a verifier of its own. The caller owns the secret: it
    /// must not log it and should overwrite it once used.
    pub fn verify_password_recovering(&self, auth_password_hex: &str) -> Result<Vec<u8>, String> {
        let ciphertext = hex::decode(auth_password_hex).map_err(|e| e.to_string())?;
        let combo_key = self.combo_key();
        tracing::debug!(
            ciphertext_len = ciphertext.len(),
            "verifying password proof"
        );
        let mut plaintext = match self.verifier {
            Verifier::V11G => aes192_decrypt_pkcs7(&combo_key, &ciphertext)?,
            Verifier::V12C => aes256_decrypt_pkcs7(&combo_key, &ciphertext)?,
        };
        tracing::debug!(plaintext_len = plaintext.len(), "password proof decrypted");
        if let Err(error) = self.check_password_plaintext(&plaintext) {
            plaintext.fill(0);
            return Err(error);
        }
        let recovered = match &self.secret {
            AuthMaterial::Password(password) => {
                plaintext.get(16..16 + password.len()).map(<[u8]>::to_vec)
            }
            _ => plaintext.get(16..).map(<[u8]>::to_vec),
        };
        plaintext.fill(0);
        recovered.ok_or_else(|| "password plaintext too short".to_string())
    }

    fn check_password_plaintext(&self, plaintext: &[u8]) -> Result<(), String> {
        match &self.secret {
            AuthMaterial::Password(password) => {
                if plaintext.len() < 16 + password.len() {
                    return Err("password plaintext too short".to_string());
                }
                if !constant_time_eq(&plaintext[16..16 + password.len()], password) {
                    return Err("password mismatch".to_string());
                }
            }
            AuthMaterial::Verifier11g(hash_11g) => {
                if plaintext.len() < 16 {
                    return Err("password plaintext too short".to_string());
                }
                let candidate = password_hash_11g(&plaintext[16..], &self.vfr_data);
                if !constant_time_eq(&candidate, hash_11g) {
                    return Err("password mismatch".to_string());
                }
            }
            AuthMaterial::Verifier12c(key_12c) => {
                if plaintext.len() < 16 {
                    return Err("password plaintext too short".to_string());
                }
                let candidate = password_key_12c(&plaintext[16..], &self.vfr_data, self.vgen_count);
                if !constant_time_eq(&candidate, key_12c) {
                    return Err("password mismatch".to_string());
                }
            }
        }
        Ok(())
    }

    pub fn verify_speedy_key(&self, _speedy_key_hex: &str) -> Result<(), String> {
        if self.verifier == Verifier::V12C {
            let ciphertext = hex::decode(_speedy_key_hex).map_err(|e| e.to_string())?;
            let combo_key = self.combo_key();
            // oracle-rs sends only the first 80 bytes of the encrypted speedy
            // key. That deliberately omits the final PKCS#7 padding block, so
            // this field must be decrypted as complete AES blocks, not as a
            // standalone padded ciphertext.
            let plaintext = aes256_decrypt_no_padding(&combo_key, &ciphertext)?;
            let password_key = self.speedy_key_12c();
            if plaintext.len() < 16 + password_key.len() {
                return Err("speedy key plaintext too short".to_string());
            }
            if !constant_time_eq(&plaintext[16..16 + password_key.len()], &password_key) {
                return Err("speedy key mismatch".to_string());
            }
        }
        Ok(())
    }

    pub fn svr_response(&self) -> Vec<u8> {
        let combo_key = self.combo_key();
        // Plaintext is `[16 bytes any][b"SERVER_TO_CLIENT"]` (32 bytes). Real
        // Oracle then PKCS#7-pads it — a full extra block of `0x10` — before
        // encrypting, so the response is 48 bytes. python-oracledb / oracle-rs
        // decrypt raw and only inspect bytes [16..32], so they tolerate an
        // unpadded 32-byte response; ojdbc thin strips PKCS#5 padding and fails
        // ORA-17452 unless the padding block is present. Pad to match Oracle.
        let mut marker = vec![0u8; 16];
        marker.extend_from_slice(b"SERVER_TO_CLIENT");
        marker.extend_from_slice(&[0x10u8; 16]);
        match self.verifier {
            Verifier::V11G => aes192_encrypt_no_padding(&combo_key, &marker),
            Verifier::V12C => aes256_encrypt_no_padding(&combo_key, &marker),
        }
    }
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len()
        && a.iter()
            .zip(b.iter())
            .fold(0u8, |diff, (x, y)| diff | (x ^ y))
            == 0
}

fn password_hash_11g(password: &[u8], vfr: &[u8]) -> Vec<u8> {
    let mut hasher = Sha1::new();
    hasher.update(password);
    hasher.update(vfr);
    let mut hash = hasher.finalize().to_vec();
    hash.extend_from_slice(&[0u8; 4]);
    hash
}

fn password_key_12c(password: &[u8], vfr: &[u8], vgen: u32) -> Vec<u8> {
    let salt: Vec<u8> = [vfr, b"AUTH_PBKDF2_SPEEDY_KEY"].concat();
    pbkdf2_sha512(password, &salt, vgen, 64)
}

fn pbkdf2_sha512(password: &[u8], salt: &[u8], rounds: u32, len: usize) -> Vec<u8> {
    let mut out = vec![0u8; len];
    pbkdf2_hmac::<Sha512>(password, salt, rounds, &mut out);
    out
}

fn md5(data: &[u8]) -> Vec<u8> {
    let mut hasher = Md5::new();
    hasher.update(data);
    hasher.finalize().to_vec()
}

fn aes192_encrypt_no_padding(key: &[u8], plaintext: &[u8]) -> Vec<u8> {
    let cipher = Aes192CbcEnc::new_from_slices(key, &ZERO_IV).expect("AES-192 key length");
    let mut buffer = plaintext.to_vec();
    let len = buffer.len();
    cipher
        .encrypt_padded::<cbc::cipher::block_padding::NoPadding>(&mut buffer, len)
        .expect("encrypt")
        .to_vec()
}

fn aes192_decrypt_no_padding(key: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>, String> {
    let cipher = Aes192CbcDec::new_from_slices(key, &ZERO_IV).expect("AES-192 key length");
    let mut buffer = ciphertext.to_vec();
    cipher
        .decrypt_padded::<cbc::cipher::block_padding::NoPadding>(&mut buffer)
        .map(|value| value.to_vec())
        .map_err(|_| "invalid AES-192 session-key ciphertext".to_string())
}

fn aes192_decrypt_pkcs7(key: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>, String> {
    let cipher = Aes192CbcDec::new_from_slices(key, &ZERO_IV).expect("AES-192 key length");
    let mut buffer = ciphertext.to_vec();
    cipher
        .decrypt_padded::<Pkcs7>(&mut buffer)
        .map(|value| value.to_vec())
        .map_err(|_| "invalid AES-192 password proof".to_string())
}

fn aes256_encrypt_no_padding(key: &[u8], plaintext: &[u8]) -> Vec<u8> {
    let cipher = Aes256CbcEnc::new_from_slices(key, &ZERO_IV).expect("AES-256 key length");
    let mut buffer = plaintext.to_vec();
    let len = buffer.len();
    cipher
        .encrypt_padded::<cbc::cipher::block_padding::NoPadding>(&mut buffer, len)
        .expect("encrypt")
        .to_vec()
}

fn aes256_decrypt_no_padding(key: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>, String> {
    let cipher = Aes256CbcDec::new_from_slices(key, &ZERO_IV).expect("AES-256 key length");
    let mut buffer = ciphertext.to_vec();
    cipher
        .decrypt_padded::<cbc::cipher::block_padding::NoPadding>(&mut buffer)
        .map(|value| value.to_vec())
        .map_err(|_| "invalid AES-256 session-key ciphertext".to_string())
}

fn aes256_decrypt_pkcs7(key: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>, String> {
    let cipher = Aes256CbcDec::new_from_slices(key, &ZERO_IV).expect("AES-256 key length");
    let mut buffer = ciphertext.to_vec();
    cipher
        .decrypt_padded::<Pkcs7>(&mut buffer)
        .map(|value| value.to_vec())
        .map_err(|_| "invalid AES-256 password proof".to_string())
}

pub fn hex_upper(data: &[u8]) -> String {
    hex::encode_upper(data)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_11g_known_vector() {
        let password = b"pass";
        let vfr = hex::decode("0123456789ABCDEF0123456789ABCDEF").unwrap();
        let server_a: Vec<u8> = (0..48u8).collect();

        let state = AuthState {
            verifier: Verifier::V11G,
            secret: AuthMaterial::Password(password.to_vec()),
            vfr_data: vfr.clone().try_into().unwrap(),
            server_a: server_a.clone(),
            client_b: None,
            csk_salt: None,
            vgen_count: 0,
            sder_count: 0,
        };

        let password_hash = password_hash_11g(password, &vfr);
        assert_eq!(
            hex_upper(&password_hash),
            "8B6258B34E2172A80A651448A6CB981F19A4938E00000000"
        );

        let sesskey = state.phase_one_sesskey();
        assert_eq!(
            hex_upper(&sesskey),
            "9E61544C6A37C0AB46A5D026518E3C2592D981DC8BC09C61A1D3336ADF3A8E03B90FDD5DA77648D6BC40D75D3D838D84"
        );
    }

    fn aes192_encrypt_pkcs7(key: &[u8], plaintext: &[u8]) -> Vec<u8> {
        let cipher = Aes192CbcEnc::new_from_slices(key, &ZERO_IV).expect("AES-192 key length");
        let mut buffer = vec![0u8; plaintext.len() + 16];
        buffer[..plaintext.len()].copy_from_slice(plaintext);
        cipher
            .encrypt_padded::<Pkcs7>(&mut buffer, plaintext.len())
            .expect("encrypt")
            .to_vec()
    }

    fn aes256_encrypt_pkcs7(key: &[u8], plaintext: &[u8]) -> Vec<u8> {
        let cipher = Aes256CbcEnc::new_from_slices(key, &ZERO_IV).expect("AES-256 key length");
        let mut buffer = vec![0u8; plaintext.len() + 16];
        buffer[..plaintext.len()].copy_from_slice(plaintext);
        cipher
            .encrypt_padded::<Pkcs7>(&mut buffer, plaintext.len())
            .expect("encrypt")
            .to_vec()
    }

    fn aes192_decrypt_pkcs7_client(key: &[u8], ciphertext: &[u8]) -> Vec<u8> {
        aes192_decrypt_pkcs7(key, ciphertext).expect("valid server response")
    }

    fn aes256_decrypt_pkcs7_client(key: &[u8], ciphertext: &[u8]) -> Vec<u8> {
        aes256_decrypt_pkcs7(key, ciphertext).expect("valid server response")
    }

    #[test]
    fn test_11g_verifier_roundtrip() {
        let password = b"Sekrit_11g!";
        let salt_11g: [u8; 16] = [0x11; 16];
        let hash_11g: [u8; 24] = password_hash_11g(password, &salt_11g).try_into().unwrap();

        let mut state = AuthState::new_11g_from_verifier(salt_11g, hash_11g);
        let server_sesskey = state.phase_one_sesskey();

        // Client side derives 11g key from password + salt_11g.
        let client_key = password_hash_11g(password, &salt_11g);
        let server_a = aes192_decrypt_no_padding(&client_key, &server_sesskey).unwrap();
        let client_b: Vec<u8> = (0x20..0x50u8).collect(); // 48 bytes
        let client_sesskey = aes192_encrypt_no_padding(&client_key, &client_b);
        state
            .set_client_sesskey(&hex_upper(&client_sesskey))
            .unwrap();

        let xored: Vec<u8> = server_a[16..40]
            .iter()
            .zip(&client_b[16..40])
            .map(|(a, b)| a ^ b)
            .collect();
        let mut combo_key = md5(&xored[..16]);
        combo_key.extend_from_slice(&md5(&xored[16..])[..8]);

        let mut proof_plain = vec![0x5Au8; 16];
        proof_plain.extend_from_slice(password);
        let proof_hex = hex_upper(&aes192_encrypt_pkcs7(&combo_key, &proof_plain));
        state.verify_password(&proof_hex).unwrap();
        // The plaintext the client proved is recoverable, in this verifier mode too.
        assert_eq!(
            state.verify_password_recovering(&proof_hex).unwrap(),
            password
        );

        let svr = state.svr_response();
        let marker = aes192_decrypt_pkcs7_client(&combo_key, &svr);
        assert_eq!(&marker[16..32], b"SERVER_TO_CLIENT");

        // Wrong password fails verify_password cleanly.
        let mut bad_plain = vec![0x5Au8; 16];
        bad_plain.extend_from_slice(b"WrongPassword");
        let bad_hex = hex_upper(&aes192_encrypt_pkcs7(&combo_key, &bad_plain));
        assert!(state.verify_password(&bad_hex).is_err());

        // Truncated plaintext (< 16 bytes) also fails cleanly.
        let short_hex = hex_upper(&aes192_encrypt_pkcs7(&combo_key, &[0x5Au8; 8]));
        assert!(state.verify_password(&short_hex).is_err());
    }

    #[test]
    fn test_12c_verifier_roundtrip() {
        let password = b"Sekrit_12c!";
        let salt_12c: [u8; 16] = [0x22; 16];
        let rounds_12c = 4096u32;
        let key_12c: [u8; 64] = password_key_12c(password, &salt_12c, rounds_12c)
            .try_into()
            .unwrap();

        let mut state = AuthState::new_12c_from_verifier(salt_12c, rounds_12c, key_12c);
        let server_sesskey = state.phase_one_sesskey();

        // Client side derives 12c speedy_key + session_key from password + salt_12c.
        let client_speedy = password_key_12c(password, &salt_12c, rounds_12c);
        let mut hasher = Sha512::new();
        hasher.update(&client_speedy);
        hasher.update(salt_12c);
        let client_sess_enc = hasher.finalize()[..32].to_vec();

        let server_a = aes256_decrypt_no_padding(&client_sess_enc, &server_sesskey).unwrap();
        let client_b: Vec<u8> = (0x30..0x50u8).collect(); // 32 bytes
        let client_sesskey = aes256_encrypt_no_padding(&client_sess_enc, &client_b);
        state
            .set_client_sesskey(&hex_upper(&client_sesskey))
            .unwrap();

        let combo_input = format!(
            "{}{}",
            hex_upper(&client_b[..32]),
            hex_upper(&server_a[..32])
        );
        let combo_key = pbkdf2_sha512(
            combo_input.as_bytes(),
            &state.csk_salt.unwrap(),
            state.sder_count,
            32,
        );

        let mut proof_plain = vec![0x7Bu8; 16];
        proof_plain.extend_from_slice(password);
        let proof_hex = hex_upper(&aes256_encrypt_pkcs7(&combo_key, &proof_plain));
        state.verify_password(&proof_hex).unwrap();
        // The plaintext the client proved is recoverable, in this verifier mode too.
        assert_eq!(
            state.verify_password_recovering(&proof_hex).unwrap(),
            password
        );

        let mut speedy_plain = vec![0x8Cu8; 16];
        speedy_plain.extend_from_slice(&client_speedy);
        assert_eq!(speedy_plain.len(), 80);
        let speedy_hex = hex_upper(&aes256_encrypt_no_padding(&combo_key, &speedy_plain));
        state.verify_speedy_key(&speedy_hex).unwrap();

        let svr = state.svr_response();
        let marker = aes256_decrypt_pkcs7_client(&combo_key, &svr);
        assert_eq!(&marker[16..32], b"SERVER_TO_CLIENT");

        // Wrong password fails verify_password cleanly.
        let mut bad_plain = vec![0x7Bu8; 16];
        bad_plain.extend_from_slice(b"WrongPassword");
        let bad_hex = hex_upper(&aes256_encrypt_pkcs7(&combo_key, &bad_plain));
        assert!(state.verify_password(&bad_hex).is_err());

        // Wrong speedy key fails verify_speedy_key cleanly.
        let mut bad_speedy = vec![0x8Cu8; 16];
        bad_speedy.extend_from_slice(&[0xFFu8; 64]);
        let bad_speedy_hex = hex_upper(&aes256_encrypt_no_padding(&combo_key, &bad_speedy));
        assert!(state.verify_speedy_key(&bad_speedy_hex).is_err());
    }
}
