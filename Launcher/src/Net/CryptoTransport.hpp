#pragma once
#include "TcpClient.hpp"
#include "../Crypto/CryptoHelper.hpp"
#include <cstdio>

namespace Net
{
    class CryptoTransport
    {
    public:
        CryptoTransport() : m_txCounter(0), m_rxCounter(0), m_handshakeDone(false) {}

        bool Connect(const char* host, uint16_t port)
        {
            if (!m_tcp.Connect(host, port))
                return false;
            return true;
        }

        void Disconnect()
        {
            m_tcp.Disconnect();
            m_handshakeDone = false;
        }

        bool IsConnected() const { return m_tcp.IsConnected() && m_handshakeDone; }

        // Perform ECDH handshake
        // Protocol: client sends [4B len=32][32B pubkey], server responds [4B len=32][32B pubkey]
        bool Handshake()
        {
            auto kp = Crypto::GenerateX25519KeyPair();

            // Send our public key with 4-byte length prefix (server expects this)
            uint32_t keyLen = 32;
            if (!m_tcp.SendAll(reinterpret_cast<const char*>(&keyLen), 4))
                return false;
            if (!m_tcp.SendAll(reinterpret_cast<const char*>(kp.pub), 32))
                return false;

            // Receive server's public key: [4B len][32B key]
            uint32_t serverKeyLen = 0;
            if (!m_tcp.RecvAll(reinterpret_cast<char*>(&serverKeyLen), 4))
                return false;
            if (serverKeyLen != 32)
                return false;
            uint8_t serverPub[32];
            if (!m_tcp.RecvAll(reinterpret_cast<char*>(serverPub), 32))
                return false;

            // Compute shared secret
            uint8_t shared[32];
            Crypto::X25519SharedSecret(shared, kp.secret, serverPub);

            // Derive tx/rx keys
            // Client tx = Server rx, Client rx = Server tx
            // Convention: client derives with "client" info
            Crypto::DeriveKeys(shared, "wuwa_transport", m_txKey, m_rxKey);

            m_txCounter = 0;
            m_rxCounter = 0;
            m_handshakeDone = true;

            std::printf("[Net] Handshake complete\n");
            return true;
        }

        // Send an encrypted packet: [2B opcode] [payload]
        bool SendPacket(uint16_t opcode, const std::vector<uint8_t>& payload)
        {
            if (!m_handshakeDone) return false;

            // Build plaintext: [2B opcode] [payload]
            std::vector<uint8_t> plaintext(2 + payload.size());
            std::memcpy(plaintext.data(), &opcode, 2);
            if (!payload.empty())
                std::memcpy(plaintext.data() + 2, payload.data(), payload.size());

            // Encrypt
            auto encrypted = Crypto::Encrypt(m_txKey, plaintext.data(), plaintext.size(), m_txCounter++);

            // Send with length prefix
            return m_tcp.SendRaw(encrypted);
        }

        bool SendPacket(uint16_t opcode, const uint8_t* payload, size_t len)
        {
            return SendPacket(opcode, std::vector<uint8_t>(payload, payload + len));
        }

        // Receive and decrypt a packet
        // Returns: opcode, payload
        struct Packet
        {
            uint16_t opcode;
            std::vector<uint8_t> payload;
            bool valid;
        };

        Packet RecvPacket()
        {
            Packet pkt{};
            pkt.valid = false;

            if (!m_handshakeDone) return pkt;

            auto encrypted = m_tcp.RecvRaw();
            if (encrypted.empty()) return pkt;

            auto plaintext = Crypto::Decrypt(m_rxKey, encrypted.data(), encrypted.size());
            if (plaintext.size() < 2) return pkt;

            std::memcpy(&pkt.opcode, plaintext.data(), 2);
            pkt.payload.assign(plaintext.begin() + 2, plaintext.end());
            pkt.valid = true;

            m_rxCounter++;
            return pkt;
        }

        // Wait for a specific opcode with timeout (ms)
        Packet WaitFor(uint16_t expectedOpcode, uint32_t timeoutMs = 10000)
        {
            auto start = GetTickCount64();
            while (GetTickCount64() - start < timeoutMs)
            {
                auto pkt = RecvPacket();
                if (pkt.valid && pkt.opcode == expectedOpcode)
                    return pkt;
                if (!pkt.valid)
                    break;
            }
            return Packet{0, {}, false};
        }

    private:
        TcpClient m_tcp;
        uint8_t m_txKey[32];
        uint8_t m_rxKey[32];
        uint64_t m_txCounter;
        uint64_t m_rxCounter;
        bool m_handshakeDone;
    };
}
