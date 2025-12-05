

using System;
using System.IO;
using System.Security.Cryptography;
using System.Text;

class SimpleEncryptor
{
    public static void Main(string[] args)
    {
        string targetFile = "secret_data.txt";
        string encryptedFile = "secret_data.enc";
        string decryptedFile = "secret_data_decrypted.txt";
        string password = "StrongPassword123!";

        // Создаем тестовый файл
        File.WriteAllText(targetFile, "This is confidential information that needs protection.");

        Console.WriteLine($"Original created: {targetFile}");

        // Шифрование
        EncryptFile(targetFile, encryptedFile, password);
        Console.WriteLine($"Encrypted to: {encryptedFile}");

        // Дешифрование
        DecryptFile(encryptedFile, decryptedFile, password);
        Console.WriteLine($"Decrypted to: {decryptedFile}");
        
        Console.WriteLine($"Decrypted content: {File.ReadAllText(decryptedFile)}");
    }

    public static void EncryptFile(string inputFile, string outputFile, string password)
    {
        byte[] salt = GenerateRandomBytes(16);
        byte[] iv = GenerateRandomBytes(16);

        using (var aes = Aes.Create())
        {
            aes.Key = DeriveKey(password, salt);
            aes.IV = iv;

            using (var fsOutput = new FileStream(outputFile, FileMode.Create))
            {
                fsOutput.Write(salt, 0, salt.Length); // Сохраняем соль
                fsOutput.Write(iv, 0, iv.Length);     // Сохраняем вектор инициализации

                using (var cryptoStream = new CryptoStream(fsOutput, aes.CreateEncryptor(), CryptoStreamMode.Write))
                using (var fsInput = new FileStream(inputFile, FileMode.Open))
                {
                    fsInput.CopyTo(cryptoStream);
                }
            }
        }
    }

    public static void DecryptFile(string inputFile, string outputFile, string password)
    {
        using (var fsInput = new FileStream(inputFile, FileMode.Open))
        {
            byte[] salt = new byte[16];
            byte[] iv = new byte[16];

            fsInput.Read(salt, 0, salt.Length);
            fsInput.Read(iv, 0, iv.Length);

            using (var aes = Aes.Create())
            {
                aes.Key = DeriveKey(password, salt);
                aes.IV = iv;

                using (var cryptoStream = new CryptoStream(fsInput, aes.CreateDecryptor(), CryptoStreamMode.Read))
                using (var fsOutput = new FileStream(outputFile, FileMode.Create))
                {
                    cryptoStream.CopyTo(fsOutput);
                }
            }
        }
    }

    private static byte[] GenerateRandomBytes(int length)
    {
        byte[] bytes = new byte[length];
        using (var rng = RandomNumberGenerator.Create())
        {
            rng.GetBytes(bytes);
        }
        return bytes;
    }

    private static byte[] DeriveKey(string password, byte[] salt)
    {
        using (var pbkdf2 = new Rfc2898DeriveBytes(password, salt, 10000, HashAlgorithmName.SHA256))
        {
            return pbkdf2.GetBytes(32); // 256 бит
        }
    }
}
