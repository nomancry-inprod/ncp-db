mod crypto_at_rest

import merkle

// Pure Cryptographic Engine for ncp-db Encryption-at-Rest (uses []).
//
// Combines:
//   - Key derivation: `crypto_kdf(passphrase, BLAKE2b-derived 16B salt, 32 rounds)`
//   - AEAD encryption: Monocypher XChaCha20-Poly1305 (`crypto_aead_encrypt` / `crypto_aead_decrypt`)
//   - Associated-Data Binding: Keyed BLAKE2b-256 MAC (`crypto_blake2b_keyed`) over
//     `STR1MAC|<tenant>|<key>|<nonce_hex>|<ct_hex>` verified in constant time (`ct_eq`)
//     BEFORE decryption (Encrypt-then-MAC), preventing cross-key/cross-tenant ciphertext swaps.
//
// On-disk ciphertext envelope format:
//   ENC1|<48-hex nonce>|<aead_ct_hex>|<32-hex keyed_blake2b_mac>

pub fn hex_nibble(ch: str) -> u8 {
    if str_eq(ch, "1") { return 1 }
    if str_eq(ch, "2") { return 2 }
    if str_eq(ch, "3") { return 3 }
    if str_eq(ch, "4") { return 4 }
    if str_eq(ch, "5") { return 5 }
    if str_eq(ch, "6") { return 6 }
    if str_eq(ch, "7") { return 7 }
    if str_eq(ch, "8") { return 8 }
    if str_eq(ch, "9") { return 9 }
    if str_eq(ch, "a") || str_eq(ch, "A") { return 10 }
    if str_eq(ch, "b") || str_eq(ch, "B") { return 11 }
    if str_eq(ch, "c") || str_eq(ch, "C") { return 12 }
    if str_eq(ch, "d") || str_eq(ch, "D") { return 13 }
    if str_eq(ch, "e") || str_eq(ch, "E") { return 14 }
    if str_eq(ch, "f") || str_eq(ch, "F") { return 15 }
    return 0
}

pub fn hex_to_bytes16(hex_s: str) -> bytes[16] {
    let mut out: bytes[16] = bytes_zero()
    let mut i: i64 = 0
    while i < 16 {
        let pos: i64 = i * 2
        if pos + 2 <= str_len(hex_s) {
            let hi: u8 = hex_nibble(str_slice(hex_s, pos, pos + 1))
            let lo: u8 = hex_nibble(str_slice(hex_s, pos + 1, pos + 2))
            let v: u8 = hi * 16 + lo
            out.set(i, v)
        }
        i = i + 1
    }
    return out
}

pub fn hex_to_bytes24(hex_s: str) -> bytes[24] {
    let mut out: bytes[24] = bytes_zero()
    let mut i: i64 = 0
    while i < 24 {
        let pos: i64 = i * 2
        if pos + 2 <= str_len(hex_s) {
            let hi: u8 = hex_nibble(str_slice(hex_s, pos, pos + 1))
            let lo: u8 = hex_nibble(str_slice(hex_s, pos + 1, pos + 2))
            let v: u8 = hi * 16 + lo
            out.set(i, v)
        }
        i = i + 1
    }
    return out
}

pub fn ncp_db_derive_key(passphrase: secret[str], salt_label: str) -> secret[bytes[32]] {
    let salt_hex: str = crypto_bytes_to_hex(crypto_blake2b(str_concat("STR1KDF|", salt_label)))
    let salt: bytes[16] = hex_to_bytes16(str_slice(salt_hex, 0, 32))
    let rounds: u32 = 32
    return crypto_kdf(passphrase, salt, rounds)
}

pub fn ncp_db_derive_nonce_hex(seq: i64, tenant: str, key: str, salt_label: str) -> str {
    let mut mat: str = "STR1NONCE|"
    mat = str_concat(mat, i64_to_str(seq))
    mat = str_concat(mat, "|")
    mat = str_concat(mat, tenant)
    mat = str_concat(mat, "|")
    mat = str_concat(mat, key)
    mat = str_concat(mat, "|")
    mat = str_concat(mat, salt_label)
    let digest: str = crypto_bytes_to_hex(crypto_blake2b(mat))
    return str_slice(digest, 0, 48)
}

pub fn ncp_db_mac_material(tenant: str, key: str, nonce_hex: str, ct_hex: str) -> str {
    let mut m: str = "STR1MAC|"
    m = str_concat(m, tenant)
    m = str_concat(m, "|")
    m = str_concat(m, key)
    m = str_concat(m, "|")
    m = str_concat(m, nonce_hex)
    m = str_concat(m, "|")
    return str_concat(m, ct_hex)
}

pub fn ncp_db_keyed_blake2b_tag(key: secret[bytes[32]], message: str) -> str {
    return crypto_bytes_to_hex(crypto_blake2b_keyed(key, message))
}

pub fn ncp_db_is_encrypted_envelope(s: str) -> bool {
    return str_starts_with(s, "ENC1|")
}

pub fn ncp_db_aead_seal(
    key: secret[bytes[32]],
    seq: i64,
    tenant: str,
    entry_key: str,
    salt_label: str,
    plaintext: str
) -> str {
    let nonce_hex: str = ncp_db_derive_nonce_hex(seq, tenant, entry_key, salt_label)
    let nonce: bytes[24] = hex_to_bytes24(nonce_hex)
    let ct_hex: str = crypto_aead_encrypt(key, nonce, plaintext)
    let mat: str = ncp_db_mac_material(tenant, entry_key, nonce_hex, ct_hex)
    let mac_hex: str = str_slice(ncp_db_keyed_blake2b_tag(key, mat), 0, 32)
    let mut env: str = "ENC1|"
    env = str_concat(env, nonce_hex)
    env = str_concat(env, "|")
    env = str_concat(env, ct_hex)
    env = str_concat(env, "|")
    return str_concat(env, mac_hex)
}

pub fn ncp_db_aead_open(
    key: secret[bytes[32]],
    tenant: str,
    entry_key: str,
    stored: str
) -> res[str, str] {
    if !ncp_db_is_encrypted_envelope(stored) {
        return Ok(stored)
    }
    let p1: i64 = find_char(stored, "|", 5)
    if p1 < 0 {
        return Err("corrupt encryption envelope: missing nonce separator")
    }
    let nonce_hex: str = str_slice(stored, 5, p1)
    if str_len(nonce_hex) != 48 {
        return Err("corrupt encryption envelope: invalid nonce length")
    }
    let p2: i64 = find_char(stored, "|", p1 + 1)
    if p2 < 0 {
        return Err("corrupt encryption envelope: missing ciphertext separator")
    }
    let ct_hex: str = str_slice(stored, p1 + 1, p2)
    let mac_hex: str = str_slice(stored, p2 + 1, str_len(stored))
    if str_len(mac_hex) != 32 {
        return Err("corrupt encryption envelope: invalid MAC length")
    }

    // Encrypt-then-MAC: verify keyed BLAKE2b-256 context binding in constant time
    let mat: str = ncp_db_mac_material(tenant, entry_key, nonce_hex, ct_hex)
    let expected_mac: str = str_slice(ncp_db_keyed_blake2b_tag(key, mat), 0, 32)
    if !ct_eq(mac_hex, expected_mac) {
        return Err("authentication failed: wrong key, tampered ciphertext, or context mismatch")
    }

    let nonce: bytes[24] = hex_to_bytes24(nonce_hex)
    return crypto_aead_decrypt(key, nonce, ct_hex)
}
