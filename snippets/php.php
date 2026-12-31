<?php
// PHP >= 7.1 with OpenSSL. Format: base64(salt[16].nonce[12].ciphertext.tag[16])
function vena_key(string $password, string $salt): string {
    return hash_pbkdf2('sha256', $password, $salt, 600000, 32, true);
}
function vena_encrypt(string $password, string $plaintext): string {
    $salt = random_bytes(16);
    $nonce = random_bytes(12);
    $tag = '';
    $body = openssl_encrypt($plaintext, 'aes-256-gcm', vena_key($password, $salt),
        OPENSSL_RAW_DATA, $nonce, $tag, 'vena-tools-v1', 16);
    if ($body === false || strlen($tag) !== 16) {
        throw new RuntimeException('encryption failed');
    }
    return base64_encode($salt . $nonce . $body . $tag);
}
function vena_decrypt(string $password, string $payloadB64): string|false {
    $payload = base64_decode($payloadB64, true);
    if ($payload === false || strlen($payload) < 16 + 12 + 16) {
        return false;
    }
    $salt = substr($payload, 0, 16);
    $nonce = substr($payload, 16, 12);
    $tag = substr($payload, -16);
    $body = substr($payload, 28, -16);
    return openssl_decrypt($body, 'aes-256-gcm', vena_key($password, $salt),
        OPENSSL_RAW_DATA, $nonce, $tag, 'vena-tools-v1');
}
