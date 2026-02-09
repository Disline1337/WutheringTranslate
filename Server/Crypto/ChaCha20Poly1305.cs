using NSec.Cryptography;

namespace Server.Crypto
{
    public class ChaCha20Poly1305
    {
        private readonly byte[] _key;
        
        public ChaCha20Poly1305(byte[] key)
        {
            if (key.Length != 32)
                throw new ArgumentException("Key must be 32 bytes");
            _key = key;
        }
        
        public byte[] Encrypt(byte[] plaintext, ulong counter)
        {
            var nonce = new byte[24];
            BitConverter.GetBytes(counter).CopyTo(nonce, 0);
            
            var algorithm = AeadAlgorithm.XChaCha20Poly1305;
            using var key = Key.Import(algorithm, _key, KeyBlobFormat.RawSymmetricKey);
            
            var ciphertextAndTag = algorithm.Encrypt(key, nonce, ReadOnlySpan<byte>.Empty, plaintext);
            
            var result = new byte[24 + ciphertextAndTag.Length];
            Buffer.BlockCopy(nonce, 0, result, 0, 24);
            Buffer.BlockCopy(ciphertextAndTag, 0, result, 24, ciphertextAndTag.Length);
            return result;
        }
        
        public byte[]? Decrypt(byte[] data)
        {
            if (data.Length < 24 + 16)
                return null;
            
            var nonce = new byte[24];
            Buffer.BlockCopy(data, 0, nonce, 0, 24);
            
            var ciphertextAndTag = new byte[data.Length - 24];
            Buffer.BlockCopy(data, 24, ciphertextAndTag, 0, ciphertextAndTag.Length);
            
            var algorithm = AeadAlgorithm.XChaCha20Poly1305;
            using var key = Key.Import(algorithm, _key, KeyBlobFormat.RawSymmetricKey);
            
            return algorithm.Decrypt(key, nonce, ReadOnlySpan<byte>.Empty, ciphertextAndTag);
        }
    }
}