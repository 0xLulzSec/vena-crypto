# Ruby >= 3.0, standard library only.
require "openssl"
require "base64"
require "securerandom"

AAD = "vena-tools-v1"

def vena_key(password, salt)
  OpenSSL::PKCS5.pbkdf2_hmac(password, salt, 600_000, 32, OpenSSL::Digest::SHA256.new)
end

def vena_encrypt(password, plaintext)
  salt = SecureRandom.random_bytes(16)
  nonce = SecureRandom.random_bytes(12)
  cipher = OpenSSL::Cipher.new("aes-256-gcm").encrypt
  cipher.key = vena_key(password, salt)
  cipher.iv = nonce
  cipher.auth_data = AAD
  body = cipher.update(plaintext) + cipher.final
  Base64.strict_encode64(salt + nonce + body + cipher.auth_tag(16))
end

def vena_decrypt(password, payload_b64)
  payload = Base64.strict_decode64(payload_b64)
  raise ArgumentError, "payload too short" if payload.bytesize < 16 + 12 + 16
  salt, nonce = payload[0, 16], payload[16, 12]
  tag, body = payload[-16, 16], payload[28...-16]
  cipher = OpenSSL::Cipher.new("aes-256-gcm").decrypt
  cipher.key = vena_key(password, salt)
  cipher.iv = nonce
  cipher.auth_tag = tag
  cipher.auth_data = AAD
  cipher.update(body) + cipher.final
end
