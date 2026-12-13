use argon2::{Algorithm, Argon2, Params, Version, password_hash::Error};

pub const SALT_LENGTH: usize = 16;
const KEY_LENGTH: usize = 32;
// 2 GiB memory, 1 iteration, 4 lanes (RFC 9106 first recommended option)
const M_COST_KIB: u32 = 2 * 1024 * 1024; // 2_097_152 KiB = 2 GiB
const T_COST: u32 = 1;
const P_COST: u32 = 4;

/// Represents a 256-bit (32-byte) key used for AES encryption and decryption.
///
/// This key is derived from a UTF-8 string using an Argon2 hash.
/// Note: The security of this key is limited by the entropy of the input string.
#[derive(Debug)]
pub struct Key {
    hash: [u8; KEY_LENGTH],
}

/// Generates a salt of the recommended length
pub fn generate_salt() -> [u8; SALT_LENGTH] {
    argon2::password_hash::generate_salt()
}

fn argon2_instance() -> Result<Argon2<'static>, Error> {
    let params = Params::new(M_COST_KIB, T_COST, P_COST, Some(Params::DEFAULT_OUTPUT_LEN))?;
    Ok(Argon2::new(Algorithm::Argon2id, Version::V0x13, params))
}

impl Key {
    /// Creates a new `Key` by computing the Argon2 hash of the given string and salt.
    ///
    /// # Arguments
    ///
    /// * `str` - The input string to hash.
    /// * `salt` - The input salt.
    pub fn from_str(str: &str, salt: &[u8]) -> Option<Key> {
        let argon2 = argon2_instance().ok()?;
        let mut hash = [0u8; KEY_LENGTH];
        argon2
            .hash_password_into(str.as_bytes(), salt, &mut hash)
            .ok()?;
        Some(Key { hash })
    }

    /// Returns the raw 32-byte key.
    pub fn bytes(&self) -> [u8; KEY_LENGTH] {
        self.hash
    }
}
