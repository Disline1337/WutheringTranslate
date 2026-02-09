#pragma once
#include <cstdint>
#include <cstring>
#include <string>
#include <vector>

// Simple TLV binary serialization — same wire format as ModulePack in the Module.
// Field order is fixed per opcode, no tags/keys.
// String: [4B len][UTF-8 bytes]
// U32:    [4B LE]
// U64:    [8B LE]
// Bool:   [1B]
// Bytes:  [4B len][raw bytes]
// Array:  [4B count][elements...]

namespace BinaryPack
{
    // ── Writer ──────────────────────────────────────────────────────

    inline void PackU32(std::vector<uint8_t>& buf, uint32_t v)
    {
        buf.insert(buf.end(), reinterpret_cast<uint8_t*>(&v), reinterpret_cast<uint8_t*>(&v) + 4);
    }

    inline void PackU64(std::vector<uint8_t>& buf, uint64_t v)
    {
        buf.insert(buf.end(), reinterpret_cast<uint8_t*>(&v), reinterpret_cast<uint8_t*>(&v) + 8);
    }

    inline void PackBool(std::vector<uint8_t>& buf, bool v)
    {
        buf.push_back(v ? 1 : 0);
    }

    inline void PackString(std::vector<uint8_t>& buf, const std::string& s)
    {
        uint32_t len = static_cast<uint32_t>(s.size());
        buf.insert(buf.end(), reinterpret_cast<uint8_t*>(&len), reinterpret_cast<uint8_t*>(&len) + 4);
        buf.insert(buf.end(), s.begin(), s.end());
    }

    inline void PackBytes(std::vector<uint8_t>& buf, const uint8_t* data, uint32_t len)
    {
        buf.insert(buf.end(), reinterpret_cast<uint8_t*>(&len), reinterpret_cast<uint8_t*>(&len) + 4);
        buf.insert(buf.end(), data, data + len);
    }

    inline void PackArrayCount(std::vector<uint8_t>& buf, uint32_t count)
    {
        PackU32(buf, count);
    }

    // ── Reader ──────────────────────────────────────────────────────

    class Reader
    {
    public:
        Reader(const uint8_t* data, size_t size) : m_data(data), m_size(size), m_pos(0) {}
        Reader(const std::vector<uint8_t>& v) : m_data(v.data()), m_size(v.size()), m_pos(0) {}

        size_t Remaining() const { return m_size - m_pos; }

        uint32_t ReadU32()
        {
            if (m_pos + 4 > m_size) return 0;
            uint32_t v;
            std::memcpy(&v, m_data + m_pos, 4);
            m_pos += 4;
            return v;
        }

        uint64_t ReadU64()
        {
            if (m_pos + 8 > m_size) return 0;
            uint64_t v;
            std::memcpy(&v, m_data + m_pos, 8);
            m_pos += 8;
            return v;
        }

        bool ReadBool()
        {
            if (m_pos + 1 > m_size) return false;
            return m_data[m_pos++] != 0;
        }

        std::string ReadString()
        {
            uint32_t len = ReadU32();
            if (m_pos + len > m_size) return "";
            std::string s(reinterpret_cast<const char*>(m_data + m_pos), len);
            m_pos += len;
            return s;
        }

        std::vector<uint8_t> ReadBytes()
        {
            uint32_t len = ReadU32();
            if (m_pos + len > m_size) return {};
            std::vector<uint8_t> buf(m_data + m_pos, m_data + m_pos + len);
            m_pos += len;
            return buf;
        }

        uint32_t ReadArrayCount() { return ReadU32(); }

    private:
        const uint8_t* m_data;
        size_t m_size;
        size_t m_pos;
    };
}
