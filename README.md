# Vena Crypto

Password-based text encryption with a shared wire format and
copy-paste snippets, so ciphertext produced by one snippet decrypts
with the others.

> **Status:** pre-alpha and unaudited. This project is for learning
> and interoperability. Do not protect production secrets with it yet.

## Format

Standard primitives only, identical in every snippet:

```
key        = PBKDF2-HMAC-SHA256(password, salt, 600_000 iterations, 32 bytes)
ciphertext = AES-256-GCM(key, nonce, plaintext, AAD = "vena-tools-v1")
payload    = base64( salt[16] || nonce[12] || ciphertext || tag[16] )
```

- Salt is exactly 16 bytes and nonce is exactly 12 bytes, drawn fresh
  from a CSPRNG for every message.
- The GCM tag authenticates everything, so a wrong password or a
  flipped bit fails decryption.
- PBKDF2-HMAC-SHA256 at 600,000 iterations is available in the
  standard library of every language below.

### The `vena1.` format

The library also carries a second, custom format. It is unaudited,
it is not cross-language compatible, and the standard format above is
the one to choose for anything another program must open. Its full
source is `encrypt_vena1` / `decrypt_vena1` in `lib.blood`:

```
keys       = PBKDF2-HMAC-SHA256(password, salt, 600_000 iterations, 64 bytes)
             enc_key = keys[0..32], mac_key = keys[32..64]
keystream  = BLAKE3(enc_key || nonce || counter_u64_be || "vena1-stream")
ciphertext = plaintext XOR keystream
tag        = HMAC-SHA256(mac_key, "vena1" || salt || nonce || ciphertext)
payload    = "vena1." + base64( salt[16] || nonce[16] || ciphertext || tag[32] )
```

Encrypt-then-MAC: the tag is verified in constant time before any
decryption, and a wrong password or forged tag returns `.None`.
Salt must be exactly 16 bytes and nonce exactly 16 bytes here.

## Entropy: fail closed

Encryption never falls back to predictable or reused salt/nonce
bytes, and there is no master seed.

- The web app pre-mints single-use salt/nonce pairs
  (`salt[16] || nonce[16]`) from the operating system CSPRNG at
  startup into one in-memory pool shared by every worker. If that
  draw fails, startup aborts; no fixed or derived bytes are
  substituted. A background refiller task then tops the pool back
  up with fresh CSPRNG pairs whenever it runs low (below a quarter
  of its target size), so draining the pool cannot permanently
  disable encryption. A refill error mints nothing further and is
  retried on the next pass; while the pool is empty, encryption
  keeps failing closed.
- Each encrypt request claims exactly one pair and deletes it
  before use; the delete under the shared pool lock is the atomic
  claim, so two workers cannot claim the same pair and a pair
  never serves twice, even if encryption then fails. Nothing
  stored can derive another pair: a leaked pool row exposes only
  that one future salt/nonce, values that are public in the
  payload anyway.
- The pool target size is 8,192 pairs by default (`ENTROPY_POOL`
  to change, capped at 1,000,000) and the refiller keeps it near
  that size. If the pool is ever empty when a request arrives --
  for example while the entropy source is failing -- the encrypt
  endpoint returns HTTP 500 instead of reusing a pair.
- A pooled pair is accepted only as exactly 64 hex characters and
  is rejected if degenerate: zero-filled or repeated bytes, a
  repeated block, salt repeated as nonce, a nonce repeating the
  salt prefix, a constant-difference progression, or fewer than 16
  distinct byte values. A rejected pair stays burned.
- `encrypt` rejects any salt that is not 16 bytes and any nonce
  that is not 12 bytes, before key derivation; `encrypt_vena1`
  likewise requires a 16-byte salt and a 16-byte nonce. Both also
  reject degenerate values -- all-zero, repeated-byte or
  repeated-block, constant-difference progressions, too few
  distinct byte values, and a nonce copying the salt -- the
  shapes a failed CSPRNG draw or zero-filled buffer produces.
  Library callers supply salt and nonce themselves and must draw
  them fresh from a CSPRNG for every message.
- Snippets check their CSPRNG and cipher calls and stop on error
  rather than encrypting with zero-filled buffers.

## Snippets

Copy-paste encrypt/decrypt for each language in [`snippets/`](snippets/):

| Language | File | Dependencies |
| --- | --- | --- |
| JavaScript / TypeScript (Node) | `snippets/javascript.js` | none |
| Python | `snippets/python.py` | `cryptography` |
| PHP | `snippets/php.php` | OpenSSL (bundled) |
| Go | `snippets/go.go` | `golang.org/x/crypto` |
| Java | `snippets/java.java` | none |
| C# (.NET 8) | `snippets/csharp.cs` | none |
| Rust | `snippets/rust.rs` | `aes-gcm`, `pbkdf2`, `sha2`, `base64`, `rand` |
| Ruby | `snippets/ruby.rb` | none |
| Swift | `snippets/swift.swift` | CryptoKit + CommonCrypto |
| Kotlin | `snippets/kotlin.kt` | `javax.crypto` |
| Blood | `snippets/blood.md` | official `crypto` package |

The Python, Node, and PHP snippets were executed here: Python and
Node round-trip and decrypt each other's ciphertext, and PHP
round-trips. The other snippets use each
platform's standard AES-GCM/PBKDF2 APIs with the same format and
were not executed in this environment.

## Library

```blood
namespace app

pub fn demo() -> Option<str> {
    let salt: Vec<u8> = std.bytes.of_str("0123456789abcdef") // use random salt
    let nonce: Vec<u8> = std.bytes.of_str("123456789012")    // use random nonce
    let ciphertext: str = vena_crypto.encrypt("password", "hello", salt, nonce) ?? return .None
    vena_crypto.decrypt("password", ciphertext) // .Some("hello")
}
```

API (`lib.blood`, namespace `vena_crypto`):

- `encrypt(password, plaintext, salt, nonce) -> Option<str>` —
  `.None` unless salt is 16 bytes, nonce is 12 bytes, and neither
  is degenerate (see "Entropy: fail closed" above)
- `decrypt(password, payload_b64) -> Option<str>` — `.None` on wrong
  password or corrupted ciphertext
- `encrypt_vena1(password, plaintext, salt, nonce) -> Option<str>` and
  `decrypt_vena1(password, payload) -> Option<str>` — the custom
  `vena1.` format above
- `entropy_pair_from_hex(pair_hex) -> Option<(salt, nonce16)>` and
  `is_valid_entropy_pair_hex(pair_hex)` — pooled-pair parsing with
  the degenerate-pattern rejection above
- `is_valid_salt(salt)`, `is_valid_nonce(nonce)`,
  `is_valid_vena1_nonce(nonce)` — length and degenerate-value
  checks used above
- `pbkdf2_sha256(password, salt, iterations, out_len) -> Vec<u8>`
- `hmac_sha256(key, data) -> Vec<u8>`
- `hash_blake3_hex(text)`, `hash_sha256_hex(text)`,
  `hmac_sha256_hex(key, text)`
- Constants: `AAD`, `PBKDF2_ITERATIONS`, `SALT_BYTES`, `NONCE_BYTES`,
  `VENA1_NONCE_BYTES`, `ENTROPY_PAIR_BYTES`

AES-256-GCM comes from the official `crypto` package (its
`crypto.Unaudited` layer over `std.crypto`). PBKDF2 is built on
`std.crypto` HMAC-SHA256.

## Web app

`main.blood` is a standalone web app with an encrypt/decrypt UI and
JSON API:

```sh
blood pkg lock
blood build vena_crypto.main -o vena-crypto
PORT=3000 ./vena-crypto
# POST /api/encrypt {"text":"hello","password":"pw"}
# POST /api/encrypt {"text":"hello","password":"pw","mode":"vena1"}
# POST /api/decrypt {"ciphertext":"...","password":"pw"}  (vena1. auto-detected)
```

At the pinned dependency revision in `package.blood` (Vena
v0.4.1) on Blood 0.0.30, `blood check` passes: the HTTP
dependency grants `.Scheduler` / `.Random` and `IoError`
propagates from the queue persistence path.

Each request claims one pre-minted salt/nonce pair from the shared
pool, and a background task refills the pool as it runs low. See
"Entropy: fail closed" above for pool sizing and what happens
while it is empty. Computation is
server-side: text and passwords are sent to this server, so do not
paste real secrets into it.

## Tests

Requires Blood 0.0.30 (the `crypto` dependency in `package.lock`
is pinned to `refs/tags/v0.0.30`).

```sh
blood test .
```

Round-trip encrypt/decrypt, wrong-password rejection, salt/nonce
length and degenerate-value validation (including all-zero salt
and nonce), entropy-pair parsing and degenerate-pattern
rejection, single-use pool claims across two app instances sharing
one db, pool refill after exhaustion restoring single-use claims,
empty-pool HTTP 500, truncated-payload rejection, a fixed
`vena1.` known-answer vector (encrypt and decrypt), and known hash
vectors (SHA-256, HMAC-SHA256, and BLAKE3 of `"abc"`). The slow
tests run full 600,000-iteration derivations; on a slow machine
raise the per-test timeout, e.g. `blood test . --timeout 300`.

## License

MIT.
