#pragma once
#include <cstdint>
#include <vector>
#include <string>
#include <stdexcept>

#define WIN32_LEAN_AND_MEAN
#include <Windows.h>
#include <WinSock2.h>
#include <WS2tcpip.h>
#pragma comment(lib, "ws2_32.lib")

namespace Net
{
    class TcpClient
    {
    public:
        TcpClient() : m_socket(INVALID_SOCKET)
        {
            WSADATA wsa;
            WSAStartup(MAKEWORD(2, 2), &wsa);
        }

        ~TcpClient()
        {
            Disconnect();
        }

        bool Connect(const char* host, uint16_t port)
        {
            m_socket = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
            if (m_socket == INVALID_SOCKET)
                return false;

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

        void Disconnect()
        {
            if (m_socket != INVALID_SOCKET)
            {
                shutdown(m_socket, SD_BOTH);
                closesocket(m_socket);
                m_socket = INVALID_SOCKET;
            }
        }

        bool IsConnected() const { return m_socket != INVALID_SOCKET; }

        // Send raw bytes with 4-byte length prefix
        bool SendRaw(const uint8_t* data, uint32_t len)
        {
            // Send length prefix (little-endian)
            if (!SendAll(reinterpret_cast<const char*>(&len), 4))
                return false;
            // Send data
            return SendAll(reinterpret_cast<const char*>(data), len);
        }

        bool SendRaw(const std::vector<uint8_t>& data)
        {
            return SendRaw(data.data(), static_cast<uint32_t>(data.size()));
        }

        // Receive a length-prefixed message
        std::vector<uint8_t> RecvRaw()
        {
            uint32_t len = 0;
            if (!RecvAll(reinterpret_cast<char*>(&len), 4))
                return {};

            if (len > 512 * 1024) // 512KB max per encrypted packet
                return {};

            std::vector<uint8_t> buf(len);
            if (!RecvAll(reinterpret_cast<char*>(buf.data()), len))
                return {};

            return buf;
        }

    public:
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

        bool RecvAll(char* buf, int len)        {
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
    };
}
