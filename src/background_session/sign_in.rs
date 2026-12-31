//! Apple's way to sign in to Screen Sharing (RFB security type 30): a
//! Diffie-Hellman exchange whose secret encrypts the user name and password.

use aes::cipher::{Array, BlockCipherEncrypt, KeyInit};
use aes::Aes128;
use anyhow::{ensure, Result};
use md5::{Digest, Md5};
use num_bigint::BigUint;

/// The user name and the password get half each, with a zero at the end.
pub const HALF: usize = 64;
/// Longest number (in bytes) accepted from the server.
pub const MAX_NUMBER: usize = 1024;

/// What the server sends first. Both numbers have the same length.
pub struct Offer {
    pub generator: u16,
    pub prime: Vec<u8>,
    pub public: Vec<u8>,
}

fn padded(n: &BigUint, len: usize) -> Vec<u8> {
    let bytes = n.to_bytes_be();
    let mut out = vec![0; len.saturating_sub(bytes.len())];
    out.extend(bytes);
    out
}

fn random(bytes: &mut [u8]) -> Result<()> {
    getrandom::getrandom(bytes).map_err(|e| anyhow::anyhow!("no random numbers: {e}"))
}

fn random_secret(len: usize) -> Result<BigUint> {
    let mut bytes = zeroize::Zeroizing::new(vec![0; len]);
    random(&mut bytes)?;
    Ok(BigUint::from_bytes_be(&bytes))
}

fn cipher(their_public: &[u8], secret: &BigUint, prime: &BigUint, len: usize) -> Aes128 {
    let shared = BigUint::from_bytes_be(their_public).modpow(secret, prime);
    let key = Md5::digest(padded(&shared, len));
    Aes128::new_from_slice(&key).expect("an MD5 digest is an AES-128 key's length")
}

/// The answer: the encrypted user name and password, then our public number.
pub fn answer(offer: &Offer, user: &str, password: &str) -> Result<Vec<u8>> {
    let len = offer.prime.len();
    let prime = BigUint::from_bytes_be(&offer.prime);
    ensure!(
        (64..=MAX_NUMBER).contains(&len)
            && offer.public.len() == len
            && prime.bit(0)
            && prime.bits() >= 512,
        "Screen Sharing offered unusable numbers to sign in with"
    );
    ensure!(
        user.len() < HALF && password.len() < HALF,
        "the user name or password is longer than Screen Sharing takes (63 bytes)"
    );
    ensure!(
        !user.contains('\0') && !password.contains('\0'),
        "the user name or password contains a NUL"
    );
    let secret = random_secret(len)?;
    let public = BigUint::from(offer.generator).modpow(&secret, &prime);

    let mut text = zeroize::Zeroizing::new([0u8; HALF * 2]);
    random(text.as_mut_slice())?;
    for (half, value) in text.chunks_exact_mut(HALF).zip([user, password]) {
        half[..value.len()].copy_from_slice(value.as_bytes());
        half[value.len()] = 0;
    }
    let cipher = cipher(&offer.public, &secret, &prime, len);
    for block in text.chunks_exact_mut(16) {
        cipher.encrypt_block(<&mut Array<u8, _>>::try_from(block).expect("16 bytes"));
    }
    let mut out = text.to_vec();
    out.extend(padded(&public, len));
    Ok(out)
}

/// The server's side of it.
#[cfg(test)]
pub struct PretendMac {
    pub offer: Offer,
    secret: BigUint,
}

#[cfg(test)]
impl PretendMac {
    pub fn new() -> Self {
        // The 1024-bit prime of RFC 2409.
        let prime = "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A08798E3404DD\
                     EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED\
                     EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE65381FFFFFFFFFFFFFFFF";
        let prime = BigUint::parse_bytes(prime.as_bytes(), 16).unwrap();
        let secret = random_secret(128).unwrap();
        let public = BigUint::from(2u8).modpow(&secret, &prime);
        Self {
            offer: Offer {
                generator: 2,
                prime: padded(&prime, 128),
                public: padded(&public, 128),
            },
            secret,
        }
    }

    /// The user name and password in an answer.
    pub fn read(&self, answer: &[u8]) -> (String, String) {
        use aes::cipher::BlockCipherDecrypt;
        let (text, public) = answer.split_at(HALF * 2);
        let mut text = text.to_vec();
        let prime = BigUint::from_bytes_be(&self.offer.prime);
        let cipher = cipher(public, &self.secret, &prime, 128);
        for block in text.chunks_exact_mut(16) {
            cipher.decrypt_block(<&mut Array<u8, _>>::try_from(block).unwrap());
        }
        let value = |half: &[u8]| {
            let end = half.iter().position(|b| *b == 0).unwrap();
            String::from_utf8(half[..end].to_vec()).unwrap()
        };
        (value(&text[..HALF]), value(&text[HALF..]))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_server_reads_what_was_sent() {
        let mac = PretendMac::new();
        let first = answer(&mac.offer, "me", "sécret").unwrap();
        assert_eq!(first.len(), 256);
        assert_eq!(mac.read(&first), ("me".into(), "sécret".into()));
        assert_ne!(first, answer(&mac.offer, "me", "sécret").unwrap());
    }

    #[test]
    fn refuses_what_does_not_fit() {
        let mac = PretendMac::new();
        assert!(answer(&mac.offer, &"x".repeat(HALF), "p").is_err());
        assert!(answer(&mac.offer, "me", "a\0b").is_err());
        let zero = Offer {
            generator: 2,
            prime: vec![0; 128],
            public: vec![0; 128],
        };
        assert!(answer(&zero, "me", "p").is_err());
    }
}
