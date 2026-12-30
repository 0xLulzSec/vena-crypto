# Vena Crypto

Password-based text encryption in pure [Blood](https://blood-lang.org),
built on the [Vena](https://github.com/0xLulzSec/vena) framework — with
compatible snippets for every popular language, so ciphertext produced
here decrypts anywhere (and vice versa).

Live version: <https://vena.rebirth666.com/tools>

> **Status:** Blood and its cryptography are pre-alpha and unaudited.
> This project is for learning and interoperability. Do not protect
> production secrets with it yet.

## Format

Standard primitives only, identical in every language:

```
key        = PBKDF2-HMAC-SHA256(password, salt, 600_000 iterations, 32 bytes)
ciphertext = AES-256-GCM(key, nonce, plaintext, AAD = "vena-tools-v1")
payload    = base64( salt[16] || nonce[12] || ciphertext || tag[16] )
```

- Salt and nonce are random per message; the GCM tag authenticates
  everything, so a wrong password or a flipped bit fails decryption.
- 600,000 PBKDF2 iterations follows current OWASP guidance for
  PBKDF2-HMAC-SHA256. PBKDF2 was chosen over Argon2 because it is in
  the standard library of every language below.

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
| Blood / Vena | `snippets/blood.md` | official `crypto` package |

Verified by execution: the Python and Node snippets round-trip and
decrypt each other's ciphertext, and both decrypt ciphertext produced
by the Vena tools API (and Vena decrypts Python's). The other snippets
use each platform's standard AES-GCM/PBKDF2 APIs with the same format
but were not executed in this environment.

## Blood library

```blood
namespace app

pub fn demo() -> Option<str> {
    let salt: Vec<u8> = std.bytes.of_str("0123456789abcdef") // use random salt
    let nonce: Vec<u8> = std.bytes.of_str("123456789012")    // use random nonce
    let ciphertext: str = vena_crypto.encrypt("password", "hello vena", salt, nonce) ?? return .None
    vena_crypto.decrypt("password", ciphertext) // .Some("hello vena")
}
```

API (`lib.blood`, namespace `vena_crypto`):

- `encrypt(password, plaintext, salt, nonce) -> Option<str>`
- `decrypt(password, payload_b64) -> Option<str>` — `.None` on wrong
  password or corrupted ciphertext
- `pbkdf2_sha256(password, salt, iterations, out_len) -> Vec<u8>`
- `hmac_sha256(key, data) -> Vec<u8>`
- `hash_blake3_hex(text)`, `hash_sha256_hex(text)`,
  `hmac_sha256_hex(key, text)`
- Constants: `AAD`, `PBKDF2_ITERATIONS`

AES-256-GCM comes from Blood's official `crypto` package (pure-Blood
`crypto.Unaudited` layer over `std.crypto`, provided inside the
function because stored Vena handlers cannot carry services). PBKDF2 is
built on `std.crypto` HMAC-SHA256.

## Web app

`main.blood` is a standalone Vena app (encrypt/decrypt UI + JSON API),
fetching `vena`/`vena_http` from GitHub:

```sh
blood pkg lock
blood build vena_crypto.main -o vena-crypto
PORT=3000 ./vena-crypto
# POST /api/encrypt {"text":"hello","password":"pw"}
# POST /api/decrypt {"ciphertext":"...","password":"pw"}
```

Known packaging issue: at the pinned Vena revision, `vena_http`'s
manifest does not declare the `.Scheduler` capability its `serve`
needs, so an external fetch build is refused by the compiler's
capability check. The library and tests build today; the web binary
builds once that one-line manifest fix lands in Vena (the same tools
run live inside the docs site meanwhile).

Entropy note: stored Vena handlers cannot carry the Random service, so
`main` draws a 32-byte seed from `std.sys.Random` at startup and passes
it as data through `Context`; each request derives salt/nonce as
BLAKE3(seed || unique request id || purpose).

## Tests

```sh
blood test .
```

Round-trip encrypt/decrypt, wrong-password rejection, and known hash
vectors (SHA-256, HMAC-SHA256, BLAKE3 of `"abc"`).

## License

MIT. Vena Crypto is an independent open-source project, not affiliated
with or endorsed by Anomaly. Built with Blood, a programming language
by Anomaly.
