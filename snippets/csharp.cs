// .NET 8, standard library only.
using System.Security.Cryptography;
using System.Text;

public static class VenaCrypto
{
    private static readonly byte[] Aad = Encoding.UTF8.GetBytes("vena-tools-v1");

    private static byte[] Key(string password, byte[] salt) =>
        Rfc2898DeriveBytes.Pbkdf2(password, salt, 600_000, HashAlgorithmName.SHA256, 32);

    public static string Encrypt(string password, string plaintext)
    {
        byte[] salt = RandomNumberGenerator.GetBytes(16);
        byte[] nonce = RandomNumberGenerator.GetBytes(12);
        byte[] plain = Encoding.UTF8.GetBytes(plaintext);
        byte[] body = new byte[plain.Length];
        byte[] tag = new byte[16];
        using var aes = new AesGcm(Key(password, salt), 16);
        aes.Encrypt(nonce, plain, body, tag, Aad);
        return Convert.ToBase64String([.. salt, .. nonce, .. body, .. tag]);
    }

    public static string Decrypt(string password, string payloadB64)
    {
        byte[] payload = Convert.FromBase64String(payloadB64);
        if (payload.Length < 16 + 12 + 16) throw new ArgumentException("payload too short");
        byte[] salt = payload[..16], nonce = payload[16..28];
        byte[] body = payload[28..^16], tag = payload[^16..];
        byte[] plain = new byte[body.Length];
        using var aes = new AesGcm(Key(password, salt), 16);
        aes.Decrypt(nonce, body, tag, plain, Aad);
        return Encoding.UTF8.GetString(plain);
    }
}
