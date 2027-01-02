// Blood 0.0.30 + official crypto package (dep "crypto", source .Blood).
// Salt must be exactly 16 bytes and nonce exactly 12 bytes, drawn from
// a CSPRNG; any other length, or a degenerate value (all-zero,
// repeated, or patterned bytes -- see is_valid_salt / is_valid_nonce
// in lib.blood), returns .None before key derivation.
pub fn encrypt(password: str, plaintext: str, salt: Vec<u8>, nonce: Vec<u8>) -> Option<str> {
    if !is_valid_salt(salt) || !is_valid_nonce(nonce) { return .None }
    provide { crypto.Unaudited } {
        let key_bytes: Vec<u8> = pbkdf2_sha256(
            std.bytes.of_str(password), salt, 600000, 32)
        let k = try { crypto.aes_gcm.Key.from_bytes(key_bytes)? }
            catch { _ => return .None }
        let n = try { crypto.aes_gcm.Nonce.from_bytes(nonce)? }
            catch { _ => { k.wipe(); return .None } }
        let sealed = try {
            k.seal(n, std.bytes.of_str("vena-tools-v1"),
                   std.bytes.of_str(plaintext))?
        } catch { _ => { k.wipe(); return .None } }
        k.wipe()
        let payload: Vec<u8> = []
        for b in salt { payload.push(b) }
        for b in nonce { payload.push(b) }
        for b in sealed { payload.push(b) }
        .Some(std.enc.base64_str(payload, .Standard))
    }
}
// pbkdf2_sha256: HMAC-SHA256 loop over std.crypto.HmacSha256
// (full source: lib.blood in this repository).
// Decrypt mirrors this with k.open(...) after slicing
// salt = payload[0..16], nonce = payload[16..28], sealed = payload[28..].
