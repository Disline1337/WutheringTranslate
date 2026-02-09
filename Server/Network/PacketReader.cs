using System.Buffers;

namespace Server.Network
{
    public class PacketReader
    {
        private readonly Stream _stream;
        private const int MaxPacketSize = 512 * 1024; // 512 KB max per encrypted packet
        
        public PacketReader(Stream stream)
        {
            _stream = stream;
        }
        
        public async Task<byte[]> ReadPacketAsync(CancellationToken cancellationToken = default)
        {
            // Read 4-byte length
            var lengthBytes = await ReadExactAsync(4, cancellationToken);
            var length = BitConverter.ToInt32(lengthBytes, 0);
            
            if (length < 18 || length > MaxPacketSize)
                throw new InvalidDataException($"Invalid packet length: {length}");
            
            // Read remaining packet into dynamically allocated buffer
            var packetData = await ReadExactAsync(length, cancellationToken);
            var fullPacket = new byte[4 + length];
            Buffer.BlockCopy(lengthBytes, 0, fullPacket, 0, 4);
            Buffer.BlockCopy(packetData, 0, fullPacket, 4, length);
            
            return fullPacket;
        }
        
        private async Task<byte[]> ReadExactAsync(int count, CancellationToken cancellationToken)
        {
            var buffer = new byte[count];
            var totalRead = 0;
            while (totalRead < count)
            {
                var read = await _stream.ReadAsync(buffer.AsMemory(totalRead, count - totalRead), cancellationToken);
                if (read == 0)
                    throw new EndOfStreamException();
                totalRead += read;
            }
            return buffer;
        }
    }
}