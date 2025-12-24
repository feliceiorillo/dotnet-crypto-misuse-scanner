using System.Security.Cryptography;
using System.Text;

namespace SampleVulnerableCode;

public class VulnerableExamples
{
    public void WeakHashAlgorithmExample()
    {
        var hash = MD5.Create();
        var sha1 = SHA1.Create();
        var hmac = new HMACSHA1();
        var des = TripleDES.Create();
    }

    public void PasswordHashingMisuse()
    {
        string password = "user123";
        var hash = SHA256.HashData(Encoding.UTF8.GetBytes(password));
    }

    public void WeakKdfExample()
    {
        var salt = new byte[8];
        var kdf = new Rfc2898DeriveBytes("password", salt, 1000);
    }

    public void InsecureRandomness()
    {
        var random = new Random();
        var key = random.Next();
        var token = random.Next().ToString();
    }

    public void AesMisconfiguration()
    {
        var aes = Aes.Create();
        aes.Mode = CipherMode.ECB;
        aes.IV = new byte[16];
    }

    public void HardcodedSecret()
    {
        string apiKey = "ABCDEFGHIJKLMNOPabcdefghijklmnop1234567890";
        string secret = "mysecretkey12345";
    }

    public void MissingAuthenticatedEncryption()
    {
        var aes = Aes.Create();
        var encryptor = aes.CreateEncryptor();
    }
}
