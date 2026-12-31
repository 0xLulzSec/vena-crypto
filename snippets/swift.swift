// Swift 5.9+, CryptoKit + CommonCrypto (PBKDF2).
import CommonCrypto
import CryptoKit
import Foundation

let aad = Data("vena-tools-v1".utf8)

func venaKey(password: String, salt: Data) -> SymmetricKey {
    var derived = [UInt8](repeating: 0, count: 32)
    let status = CCKeyDerivationPBKDF(
        CCPBKDFAlgorithm(kCCPBKDF2), password, password.utf8.count,
        [UInt8](salt), salt.count, CCPseudoRandomAlgorithm(kCCPRFHmacAlgSHA256),
        600_000, &derived, derived.count)
    precondition(status == kCCSuccess, "key derivation failed")
    return SymmetricKey(data: derived)
}

func venaEncrypt(password: String, plaintext: String) throws -> String {
    let salt = Data((0..<16).map { _ in UInt8.random(in: .min ... .max) })
    let nonce = AES.GCM.Nonce()
    let sealed = try AES.GCM.seal(
        Data(plaintext.utf8), using: venaKey(password: password, salt: salt),
        nonce: nonce, authenticating: aad)
    let payload = salt + Data(nonce) + sealed.ciphertext + sealed.tag
    return payload.base64EncodedString()
}

func venaDecrypt(password: String, payloadB64: String) throws -> String {
    guard let payload = Data(base64Encoded: payloadB64),
          payload.count >= 16 + 12 + 16 else {
        throw NSError(domain: "VenaCrypto", code: 1,
                      userInfo: [NSLocalizedDescriptionKey: "payload too short"])
    }
    let salt = payload[0..<16]
    let box = try AES.GCM.SealedBox(
        nonce: AES.GCM.Nonce(data: payload[16..<28]),
        ciphertext: payload[28..<(payload.count - 16)],
        tag: payload[(payload.count - 16)..<payload.count])
    let plain = try AES.GCM.open(
        box, using: venaKey(password: password, salt: Data(salt)), authenticating: aad)
    return String(decoding: plain, as: UTF8.self)
}
