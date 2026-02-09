namespace Server.Network
{
    public class PacketWriter
    {
        private readonly Stream _stream;
        
        public PacketWriter(Stream stream)
        {
            _stream = stream;
        }
        
        public async Task WritePacketAsync(byte[] packet, CancellationToken cancellationToken = default)
        {
            await _stream.WriteAsync(packet, cancellationToken);
            await _stream.FlushAsync(cancellationToken);
        }
    }
}