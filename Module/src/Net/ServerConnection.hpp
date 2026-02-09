#pragma once
#include "ModuleClient.hpp"
#include "Protocol.hpp"
#include <vector>
#include <string>
#include <cstdint>
#include <atomic>

// Server connection config for the module
namespace NetConfig
{
    constexpr const char* SERVER_HOST = "193.233.84.68";
    constexpr uint16_t    SERVER_PORT = 7799;
    constexpr const char* MODULE_VERSION = "1.0.0";
    constexpr uint32_t    HEARTBEAT_INTERVAL_MS = 60000;
}

// Global server connection for the module
inline Net::ModuleClient g_ServerConnection;
inline std::atomic<bool> g_Running{false};
inline HANDLE g_hReadyEvent = nullptr;

// Simple serialization helpers
namespace ModulePack
{
    inline void PackU32(std::vector<uint8_t>& buf, uint32_t v)
    {
        buf.insert(buf.end(), reinterpret_cast<uint8_t*>(&v), reinterpret_cast<uint8_t*>(&v) + 4);
    }

    inline void PackU64(std::vector<uint8_t>& buf, uint64_t v)
    {
        buf.insert(buf.end(), reinterpret_cast<uint8_t*>(&v), reinterpret_cast<uint8_t*>(&v) + 8);
    }

    inline void PackString(std::vector<uint8_t>& buf, const std::string& s)
    {
        uint32_t len = static_cast<uint32_t>(s.size());
        buf.insert(buf.end(), reinterpret_cast<uint8_t*>(&len), reinterpret_cast<uint8_t*>(&len) + 4);
        buf.insert(buf.end(), s.begin(), s.end());
    }

    inline void PackBool(std::vector<uint8_t>& buf, bool v)
    {
        buf.push_back(v ? 1 : 0);
    }
}

// Connect to server and authenticate
inline bool ModuleConnectToServer()
{
    if (!g_ServerConnection.Connect(NetConfig::SERVER_HOST, NetConfig::SERVER_PORT))
        return false;

    if (!g_ServerConnection.Handshake())
        return false;

    // Send M_HELLO: { pid, version }
    std::vector<uint8_t> payload;
    ModulePack::PackU32(payload, GetCurrentProcessId());
    ModulePack::PackString(payload, NetConfig::MODULE_VERSION);
    g_ServerConnection.Send(Protocol::M_HELLO, payload);

    // Wait for S_MODULE_OK
    auto response = g_ServerConnection.WaitFor(Protocol::S_MODULE_OK, 10000);
    if (!response.valid)
    {
        g_ServerConnection.Disconnect();
        return false;
    }

    return true;
}

// Send hook status report to server
struct HookInfo
{
    std::string name;
    uint64_t address;
    bool ok;
};

inline void ModuleSendHookStatus(bool success, const std::vector<HookInfo>& hooks)
{
    std::vector<uint8_t> payload;
    ModulePack::PackBool(payload, success);
    uint32_t count = static_cast<uint32_t>(hooks.size());
    ModulePack::PackU32(payload, count);
    for (const auto& h : hooks)
    {
        ModulePack::PackString(payload, h.name);
        ModulePack::PackU64(payload, h.address);
        ModulePack::PackBool(payload, h.ok);
    }
    g_ServerConnection.Send(Protocol::M_HOOK_STATUS, payload);
}

// Send ACE log event
inline void ModuleSendAceLog(const std::string& event, const std::string& data)
{
    std::vector<uint8_t> payload;
    ModulePack::PackString(payload, event);
    ModulePack::PackString(payload, data);
    ModulePack::PackU64(payload, GetTickCount64());
    g_ServerConnection.Send(Protocol::M_ACE_LOG, payload);
}

// Heartbeat thread function
inline DWORD WINAPI HeartbeatThread(LPVOID)
{
    while (g_Running)
    {
        Sleep(NetConfig::HEARTBEAT_INTERVAL_MS);

        if (!g_ServerConnection.IsAlive())
        {
            // Lost connection — disable hooks, stop working
            g_Running = false;
            break;
        }

        std::vector<uint8_t> payload;
        ModulePack::PackU64(payload, GetTickCount64());
        g_ServerConnection.Send(Protocol::M_HEARTBEAT, payload);
    }
    return 0;
}
