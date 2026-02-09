using NSec.Cryptography;
using System.Text;

namespace Server.Crypto
{
    public static class X25519
    {
        public static (byte[] publicKey, byte[] privateKey) GenerateKeyPair()
        {
            var algorithm = KeyAgreementAlgorithm.X25519;
            using var key = Key.Create(algorithm, new KeyCreationParameters { ExportPolicy = KeyExportPolicies.AllowPlaintextExport });
            var privateKey = key.Export(KeyBlobFormat.RawPrivateKey);
            var publicKey = key.PublicKey.Export(KeyBlobFormat.RawPublicKey);
            return (publicKey, privateKey);
        }

        public static byte[] ComputeSharedSecret(byte[] privateKey, byte[] publicKey)
        {
            var algorithm = KeyAgreementAlgorithm.X25519;
            using var privKey = Key.Import(algorithm, privateKey, KeyBlobFormat.RawPrivateKey,
                new KeyCreationParameters { ExportPolicy = KeyExportPolicies.AllowPlaintextExport });
            var pubKey = PublicKey.Import(algorithm, publicKey, KeyBlobFormat.RawPublicKey);
            
            var creationParams = new SharedSecretCreationParameters { ExportPolicy = KeyExportPolicies.AllowPlaintextExport };
            var sharedSecret = algorithm.Agree(privKey, pubKey, creationParams);
            if (sharedSecret == null)
                throw new System.Security.Cryptography.CryptographicException("X25519 key agreement failed");
            
            // Export the raw shared secret bytes
            using (sharedSecret)
                return sharedSecret.Export(SharedSecretBlobFormat.RawSharedSecret);
        }

        // Blake2b-keyed key derivation — matches monocypher crypto_blake2b_keyed on C++ side
        // monocypher crypto_blake2b_keyed(hash, 32, key, 32, message, msg_len)
        // NSec Blake2b_256 uses 256-bit key and 256-bit (32 byte) output
        public static byte[] Blake2bKeyed(byte[] key, byte[] message)
        {
            var blake2b = MacAlgorithm.Blake2b_256;
            using var blake2bKey = Key.Import(blake2b, key, KeyBlobFormat.RawSymmetricKey,
                new KeyCreationParameters { ExportPolicy = KeyExportPolicies.AllowPlaintextExport });
            return blake2b.Mac(blake2bKey, message);
        }

        // Derive tx/rx keys from shared secret — must match C++ DeriveKeys
        public static (byte[] txKey, byte[] rxKey) DeriveKeys(byte[] sharedSecret, string infoPrefix = "wuwa_transport")
        {
            var txInfo = Encoding.UTF8.GetBytes(infoPrefix + "_tx");
            var rxInfo = Encoding.UTF8.GetBytes(infoPrefix + "_rx");
            
            var txKey = Blake2bKeyed(sharedSecret, txInfo);
            var rxKey = Blake2bKeyed(sharedSecret, rxInfo);
            
            return (txKey, rxKey);
        }
    }
}