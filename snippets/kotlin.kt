// Kotlin/JVM + Android, javax.crypto only.
import android.util.Base64 // JVM: java.util.Base64
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.PBEKeySpec
import javax.crypto.spec.SecretKeySpec

object VenaCrypto {
    private val AAD = "vena-tools-v1".toByteArray()

    private fun key(password: String, salt: ByteArray): SecretKeySpec {
        val spec = PBEKeySpec(password.toCharArray(), salt, 600_000, 256)
        val raw = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256")
            .generateSecret(spec).encoded
        return SecretKeySpec(raw, "AES")
    }

    fun encrypt(password: String, plaintext: String): String {
        val random = SecureRandom()
        val salt = ByteArray(16).also(random::nextBytes)
        val nonce = ByteArray(12).also(random::nextBytes)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, key(password, salt), GCMParameterSpec(128, nonce))
        cipher.updateAAD(AAD)
        val sealed = cipher.doFinal(plaintext.toByteArray())
        return Base64.encodeToString(salt + nonce + sealed, Base64.NO_WRAP)
    }

    fun decrypt(password: String, payloadB64: String): String {
        val payload = Base64.decode(payloadB64, Base64.NO_WRAP)
        require(payload.size >= 16 + 12 + 16) { "payload too short" }
        val salt = payload.copyOfRange(0, 16)
        val nonce = payload.copyOfRange(16, 28)
        val sealed = payload.copyOfRange(28, payload.size)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, key(password, salt), GCMParameterSpec(128, nonce))
        cipher.updateAAD(AAD)
        return String(cipher.doFinal(sealed))
    }
}
