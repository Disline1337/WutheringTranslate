using Server.Crypto;
using Server.Handlers;
using System.Collections.Concurrent;
using System.Net.Sockets;

namespace Server.Network
{
    public class ClientSession : IDisposable
    {
        private readonly TcpClient _tcpClient;
        private readonly NetworkStream _stream;
        private readonly PacketReader _reader;
        private readonly PacketWriter _writer;
        private readonly CryptoTransport _crypto;
        private readonly HandlerRegistry _handlerRegistry;
        private readonly CancellationTokenSource _cts = new();
        private ClientType? _clientType;
        
        public Guid Id { get; } = Guid.NewGuid();
        public ClientType? ClientType => _clientType;
        public bool IsConnected => _tcpClient.Connected;
        
        public ClientSession(TcpClient tcpClient, HandlerRegistry handlerRegistry)
        {
            _tcpClient = tcpClient;
            _stream = tcpClient.GetStream();
            _reader = new PacketReader(_stream);
            _writer = new PacketWriter(_stream);
            _crypto = new CryptoTransport();
            _handlerRegistry = handlerRegistry;
        }
        
        public async Task StartAsync()
        {
            try
            {
                // Perform ECDH handshake
                await PerformHandshakeAsync();
                
                // Process packets (runs until disconnect or error)
                await ProcessPacketsAsync();
            }
            catch (EndOfStreamException)
            {
                // Client disconnected normally
            }
            catch (Exception ex)
            {
                Console.WriteLine($"[Client {Id}] Error: {ex.Message}");
            }
        }
        
        private async Task PerformHandshakeAsync()
        {
            // Read client's public key (4B length prefix + 32B key)
            var lenBuf = await ReadExactAsync(4);
            var keyLen = BitConverter.ToInt32(lenBuf, 0);
            if (keyLen != 32)
                throw new InvalidOperationException($"Invalid handshake key length: {keyLen}");
            var clientPubKey = await ReadExactAsync(32);
            
            // Send our public key with 4B length prefix
            var serverPubKey = _crypto.ServerPublicKey;
            var lenPrefix = BitConverter.GetBytes(serverPubKey.Length);
            await _stream.WriteAsync(lenPrefix);
            await _stream.WriteAsync(serverPubKey);
            await _stream.FlushAsync();
            
            // Complete handshake
            _crypto.PerformHandshake(clientPubKey);
            
            Console.WriteLine($"[Client {Id}] Handshake complete");
        }
        
        private async Task ProcessPacketsAsync()
        {
            while (!_cts.IsCancellationRequested && IsConnected)
            {
                try
                {
                    var packet = await _reader.ReadPacketAsync(_cts.Token);
                    var (opcode, payload) = _crypto.DecryptPacket(packet);
                    
                    // Detect client type from first packet
                    if (!_clientType.HasValue)
                    {
                        _clientType = DetectClientType(opcode);
                        Console.WriteLine($"[Client {Id}] Identified as: {_clientType?.ToString()}");
                    }
                    
                    // Handle the packet
                    await _handlerRegistry.HandlePacketAsync(this, opcode, payload);
                }
                catch (Exception ex)
                {
                    Console.WriteLine($"[Client {Id}] Packet processing error: {ex.Message}");
                    break;
                }
            }
        }
        
        private Server.Network.ClientType DetectClientType(ushort opcode)
        {
            if (opcode >= 0x0100 && opcode <= 0x01FF)
                return Server.Network.ClientType.Launcher;
            else if (opcode >= 0x0300 && opcode <= 0x03FF)
                return Server.Network.ClientType.Module;
            else
                throw new InvalidOperationException($"Unknown opcode range: 0x{opcode:X4}");
        }
        
        public async Task SendPacketAsync(ushort opcode, byte[] payload)
        {
            if (!IsConnected)
                return;
            
            var packet = _crypto.EncryptPacket(opcode, payload);
            await _writer.WritePacketAsync(packet);
        }
        
        private async Task<byte[]> ReadExactAsync(int count)
        {
            var buffer = new byte[count];
            var totalRead = 0;
            
            while (totalRead < count)
            {
                var read = await _stream.ReadAsync(buffer.AsMemory(totalRead, count - totalRead));
                if (read == 0)
                    throw new EndOfStreamException();
                totalRead += read;
            }
            
            return buffer;
        }
        
        public void Dispose()
        {
            _cts.Cancel();
            _stream?.Dispose();
            _tcpClient?.Dispose();
            _cts?.Dispose();
        }
    }
}