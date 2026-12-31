// Java 17+, standard library only.
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.Base64;
import javax.crypto.Cipher;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;

public class VenaCrypto {
    private static final byte[] AAD = "vena-tools-v1".getBytes(StandardCharsets.UTF_8);

    private static SecretKeySpec key(String password, byte[] salt) throws Exception {
        PBEKeySpec spec = new PBEKeySpec(password.toCharArray(), salt, 600_000, 256);
        byte[] raw = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256")
                .generateSecret(spec).getEncoded();
        return new SecretKeySpec(raw, "AES");
    }

    public static String encrypt(String password, String plaintext) throws Exception {
        SecureRandom random = new SecureRandom();
        byte[] salt = new byte[16], nonce = new byte[12];
        random.nextBytes(salt);
        random.nextBytes(nonce);
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, key(password, salt), new GCMParameterSpec(128, nonce));
        cipher.updateAAD(AAD);
        byte[] sealed = cipher.doFinal(plaintext.getBytes(StandardCharsets.UTF_8));
        byte[] payload = new byte[28 + sealed.length];
        System.arraycopy(salt, 0, payload, 0, 16);
        System.arraycopy(nonce, 0, payload, 16, 12);
        System.arraycopy(sealed, 0, payload, 28, sealed.length);
        return Base64.getEncoder().encodeToString(payload);
    }

    public static String decrypt(String password, String payloadB64) throws Exception {
        byte[] payload = Base64.getDecoder().decode(payloadB64);
        if (payload.length < 16 + 12 + 16) throw new IllegalArgumentException("payload too short");
        byte[] salt = java.util.Arrays.copyOfRange(payload, 0, 16);
        byte[] nonce = java.util.Arrays.copyOfRange(payload, 16, 28);
        byte[] sealed = java.util.Arrays.copyOfRange(payload, 28, payload.length);
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.DECRYPT_MODE, key(password, salt), new GCMParameterSpec(128, nonce));
        cipher.updateAAD(AAD);
        return new String(cipher.doFinal(sealed), StandardCharsets.UTF_8);
    }
}
