#pragma once
#include <cstdint>
#include <vector>
#include <string>
#include <atomic>
#include <functional>

#define WIN32_LEAN_AND_MEAN
#include <Windows.h>
#include <WinSock2.h>
#include <WS2tcpip.h>
#pragma comment(lib, "ws2_32.lib")

// Use monocypher from shared folder
extern "C" {
#include "monocypher/monocypher.h"
}

#include <bcrypt.h>
#pragma comment(lib, "bcrypt.lib")

namespace Net
{
    namespace ModuleCrypto
    {
        inline void RandomBytes(uint8_t* buf, size_t len)
        {
            BCryptGenRandom(nullptr, buf, static_cast<ULONG>(len), BCRYPT_USE_SYSTEM_PREFERRED_RNG);
        }

        inline void X25519KeyPair(uint8_t pub[32], uint8_t secret[32])
        {
            RandomBytes(secret, 32);
            crypto_x25519_public_key(pub, secret);
        }

        inline void DeriveKeys(const uint8_t shared[32], uint8_t tx[32], uint8_t rx[32])
        {
            const uint8_t tx_info[] = "wuwa_transport_tx";
            crypto_blake2b_keyed(tx, 32, shared, 32, tx_info, sizeof(tx_info) - 1);

            const uint8_t rx_info[] = "wuwa_transport_rx";
            crypto_blake2b_keyed(rx, 32, shared, 32, rx_info, sizeof(rx_info) - 1);
        }
    }

    class ModuleClient
    {
    public:
        ModuleClient() : m_socket(INVALID_SOCKET), m_connected(false), m_txCounter(0), m_rxCounter(0) {}

        ~ModuleClient() { Disconnect(); }

        bool Connect(const char* host, uint16_t port)
        {
            WSADATA wsa;
            WSAStartup(MAKEWORD(2, 2), &wsa);

            m_socket = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
            if (m_socket == INVALID_SOCKET) return false;

            sockaddr_in addr{};
            addr.sin_family = AF_INET;
            addr.sin_port = htons(port);
            inet_pton(AF_INET, host, &addr.sin_addr);

            if (connect(m_socket, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == SOCKET_ERROR)
            {
                closesocket(m_socket);
                m_socket = INVALID_SOCKET;
                return false;
            }

            return true;
        }

        bool Handshake()
        {
            uint8_t secret[32], pub[32];
            ModuleCrypto::X25519KeyPair(pub, secret);

            // Send our public key with length prefix
            uint32_t len = 32;
            if (!SendAll(reinterpret_cast<const char*>(&len), 4)) return false;
            if (!SendAll(reinterpret_cast<const char*>(pub), 32)) return false;

            // Receive server public key
            uint32_t srvLen = 0;
            if (!RecvAll(reinterpret_cast<char*>(&srvLen), 4)) return false;
            if (srvLen != 32) return false;

            uint8_t serverPub[32];
            if (!RecvAll(reinterpret_cast<char*>(serverPub), 32)) return false;

            // Compute shared secret
            uint8_t shared[32];
            crypto_x25519(shared, secret, serverPub);

            // Derive keys
            ModuleCrypto::DeriveKeys(shared, m_txKey, m_rxKey);

            m_txCounter = 0;
            m_rxCounter = 0;
            m_connected = true;
            return true;
        }

        void Disconnect()
        {
            m_connected = false;
            if (m_socket != INVALID_SOCKET)
            {
                shutdown(m_socket, SD_BOTH);
                closesocket(m_socket);
                m_socket = INVALID_SOCKET;
            }
        }

        bool IsAlive() const { return m_connected && m_socket != INVALID_SOCKET; }

        bool Send(uint16_t opcode, const std::vector<uint8_t>& payload = {})
        {
            if (!m_connected) return false;

            // Build plaintext: [2B opcode][payload]
            std::vector<uint8_t> plain(2 + payload.size());
            memcpy(plain.data(), &opcode, 2);
            if (!payload.empty())
                memcpy(plain.data() + 2, payload.data(), payload.size());

            // Encrypt: nonce(24) + ciphertext + tag(16)
            uint8_t nonce[24] = {0};
            memcpy(nonce, &m_txCounter, sizeof(m_txCounter));
            m_txCounter++;

            std::vector<uint8_t> out(24 + plain.size() + 16);
            memcpy(out.data(), nonce, 24);
            crypto_aead_lock(out.data() + 24, out.data() + 24 + plain.size(),
                             m_txKey, nonce, nullptr, 0, plain.data(), plain.size());

            // Send with length prefix
            uint32_t totalLen = static_cast<uint32_t>(out.size());
            if (!SendAll(reinterpret_cast<const char*>(&totalLen), 4)) { m_connected = false; return false; }
            if (!SendAll(reinterpret_cast<const char*>(out.data()), totalLen)) { m_connected = false; return false; }

            return true;
        }

        struct Packet
        {
            uint16_t opcode;
            std::vector<uint8_t> payload;
            bool valid;
        };

        Packet Recv()
        {
            Packet pkt{};
            pkt.valid = false;
            if (!m_connected) return pkt;

            uint32_t len = 0;
            if (!RecvAll(reinterpret_cast<char*>(&len), 4)) { m_connected = false; return pkt; }
            if (len > 10 * 1024 * 1024 || len < 24 + 16) { m_connected = false; return pkt; }

            std::vector<uint8_t> buf(len);
            if (!RecvAll(reinterpret_cast<char*>(buf.data()), len)) { m_connected = false; return pkt; }

            // Decrypt
            const uint8_t* nonce = buf.data();
            size_t cipherLen = len - 24 - 16;
            const uint8_t* cipher = buf.data() + 24;
            const uint8_t* tag = buf.data() + 24 + cipherLen;

            std::vector<uint8_t> plain(cipherLen);
            if (crypto_aead_unlock(plain.data(), tag, m_rxKey, nonce, nullptr, 0, cipher, cipherLen) != 0)
            {
                m_connected = false;
                return pkt;
            }

            if (plain.size() < 2) return pkt;

            memcpy(&pkt.opcode, plain.data(), 2);
            pkt.payload.assign(plain.begin() + 2, plain.end());
            pkt.valid = true;
            m_rxCounter++;
            return pkt;
        }

        Packet WaitFor(uint16_t expectedOpcode, uint32_t timeoutMs = 10000)
        {
            auto start = GetTickCount64();
            while (GetTickCount64() - start < timeoutMs)
            {
                auto pkt = Recv();
                if (pkt.valid && pkt.opcode == expectedOpcode)
                    return pkt;
                if (!pkt.valid) break;
            }
            return Packet{0, {}, false};
        }

    private:
        bool SendAll(const char* data, int len)
        {
            int sent = 0;
            while (sent < len)
            {
                int r = send(m_socket, data + sent, len - sent, 0);
                if (r <= 0) return false;
                sent += r;
            }
            return true;
        }

        bool RecvAll(char* buf, int len)
        {
            int received = 0;
            while (received < len)
            {
                int r = recv(m_socket, buf + received, len - received, 0);
                if (r <= 0) return false;
                received += r;
            }
            return true;
        }

        SOCKET m_socket;
        std::atomic<bool> m_connected;
        uint8_t m_txKey[32];
        uint8_t m_rxKey[32];
        uint64_t m_txCounter;
        uint64_t m_rxCounter;
    };
}
