using Server.Crypto;

namespace Server.Network
{
    public class CryptoTransport
    {
        private ChaCha20Poly1305? _txCipher;
        private ChaCha20Poly1305? _rxCipher;
        private ulong _txCounter = 0;
        private ulong _rxCounter = 0;

        public bool IsHandshakeComplete { get; private set; }

        public byte[] ServerPublicKey { get; private set; }
        private byte[] _serverPrivateKey;

        public CryptoTransport()
        {
            var (pubKey, privKey) = X25519.GenerateKeyPair();
            ServerPublicKey = pubKey;
            _serverPrivateKey = privKey;
        }

        // Handshake: receive client's 32B X25519 public key, return server's 32B public key
        // Then derive symmetric keys using Blake2b-keyed (matching C++ monocypher side)
        // IMPORTANT: Client tx = Server rx, Client rx = Server tx
        public byte[] PerformHandshake(byte[] clientPublicKey)
        {
            var sharedSecret = X25519.ComputeSharedSecret(_serverPrivateKey, clientPublicKey);

            // Client derives: tx = Blake2b(shared, "wuwa_transport_tx"), rx = Blake2b(shared, "wuwa_transport_rx")
            // Server must use: rx = client's tx key, tx = client's rx key
            var (clientTxKey, clientRxKey) = X25519.DeriveKeys(sharedSecret);

            _rxCipher = new ChaCha20Poly1305(clientTxKey);  // we receive what client sends
            _txCipher = new ChaCha20Poly1305(clientRxKey);  // we send what client receives

            IsHandshakeComplete = true;
            return ServerPublicKey;
        }

        // Encrypt: builds [2B opcode][payload], encrypts, returns length-prefixed encrypted blob
        // Wire format sent to client: [4B length][nonce(24) + ciphertext + tag(16)]
        public byte[] EncryptPacket(ushort opcode, byte[] payload)
        {
            if (!IsHandshakeComplete || _txCipher == null)
                throw new InvalidOperationException("Handshake not complete");

            // Build plaintext: [2B opcode][payload]
            var plaintext = new byte[2 + (payload?.Length ?? 0)];
            BitConverter.GetBytes(opcode).CopyTo(plaintext, 0);
            if (payload != null && payload.Length > 0)
                Buffer.BlockCopy(payload, 0, plaintext, 2, payload.Length);

            // Encrypt returns: nonce(24) + ciphertext + tag(16)
            var encrypted = _txCipher.Encrypt(plaintext, _txCounter++);

            // Create full packet [length][nonce(24) + ciphertext + tag(16)]
            using var packetMs = new MemoryStream();
            using var packetWriter = new BinaryWriter(packetMs);

            packetWriter.Write(encrypted.Length);
            packetWriter.Write(encrypted);

            return packetMs.ToArray();
        }

        // Decrypt: input is raw encrypted blob (nonce(24) + ciphertext + tag(16))
        // Returns opcode + payload
        public (ushort opcode, byte[]? payload) DecryptPacket(byte[] packetData)
        {
            if (!IsHandshakeComplete || _rxCipher == null)
                throw new InvalidOperationException("Handshake not complete");

            // packetData = [4B length][nonce(24) + ciphertext + tag(16)]
            // Skip the 4-byte length prefix
            var encryptedData = new byte[packetData.Length - 4];
            Buffer.BlockCopy(packetData, 4, encryptedData, 0, encryptedData.Length);

            var plaintext = _rxCipher.Decrypt(encryptedData);
            if (plaintext == null || plaintext.Length < 2)
                throw new InvalidOperationException("Decryption failed");

            var opcode = BitConverter.ToUInt16(plaintext, 0);
            var payload = new byte[plaintext.Length - 2];
            if (payload.Length > 0)
                Buffer.BlockCopy(plaintext, 2, payload, 0, payload.Length);

            _rxCounter++;
            return (opcode, payload);
        }
    }
}