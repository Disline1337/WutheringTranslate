using System.Text;

namespace Server.Network
{
    /// <summary>
    /// Simple TLV-style binary reader matching C++ ModulePack format.
    /// Field order is fixed per opcode — no tags, no keys.
    /// String: [4B len][UTF-8 bytes]
    /// U32:    [4B LE]
    /// U64:    [8B LE]
    /// Bool:   [1B]
    /// Bytes:  [4B len][raw bytes]
    /// Array:  [4B count][elements...]
    /// </summary>
    public class BinaryPayloadReader
    {
        private readonly byte[] _data;
        private int _pos;

        public BinaryPayloadReader(byte[] data)
        {
            _data = data;
            _pos = 0;
        }

        public int Remaining => _data.Length - _pos;

        public uint ReadU32()
        {
            if (_pos + 4 > _data.Length) throw new InvalidDataException("ReadU32: not enough data");
            var v = BitConverter.ToUInt32(_data, _pos);
            _pos += 4;
            return v;
        }

        public ulong ReadU64()
        {
            if (_pos + 8 > _data.Length) throw new InvalidDataException("ReadU64: not enough data");
            var v = BitConverter.ToUInt64(_data, _pos);
            _pos += 8;
            return v;
        }

        public bool ReadBool()
        {
            if (_pos + 1 > _data.Length) throw new InvalidDataException("ReadBool: not enough data");
            return _data[_pos++] != 0;
        }

        public string ReadString()
        {
            var len = (int)ReadU32();
            if (len < 0 || _pos + len > _data.Length) throw new InvalidDataException("ReadString: not enough data");
            var s = Encoding.UTF8.GetString(_data, _pos, len);
            _pos += len;
            return s;
        }

        public byte[] ReadBytes()
        {
            var len = (int)ReadU32();
            if (len < 0 || _pos + len > _data.Length) throw new InvalidDataException("ReadBytes: not enough data");
            var buf = new byte[len];
            Buffer.BlockCopy(_data, _pos, buf, 0, len);
            _pos += len;
            return buf;
        }

        public uint ReadArrayCount()
        {
            return ReadU32();
        }
    }

    /// <summary>
    /// Simple TLV-style binary writer matching C++ ModulePack format.
    /// </summary>
    public class BinaryPayloadWriter
    {
        private readonly MemoryStream _ms = new();
        private readonly BinaryWriter _bw;

        public BinaryPayloadWriter()
        {
            _bw = new BinaryWriter(_ms);
        }

        public void WriteU32(uint v) => _bw.Write(v);
        public void WriteU64(ulong v) => _bw.Write(v);
        public void WriteBool(bool v) => _bw.Write((byte)(v ? 1 : 0));

        public void WriteString(string s)
        {
            var bytes = Encoding.UTF8.GetBytes(s);
            _bw.Write((uint)bytes.Length);
            _bw.Write(bytes);
        }

        public void WriteBytes(byte[] data)
        {
            _bw.Write((uint)data.Length);
            _bw.Write(data);
        }

        public void WriteArrayCount(uint count) => _bw.Write(count);

        public byte[] ToArray()
        {
            _bw.Flush();
            return _ms.ToArray();
        }
    }
}
