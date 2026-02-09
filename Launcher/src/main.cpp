#include <cstdio>
#include <cstdint>
#include <vector>
#include <string>
#include <filesystem>

#define WIN32_LEAN_AND_MEAN
#include <Windows.h>

#include "Config.hpp"
#include "Net/CryptoTransport.hpp"
#include "Net/BinaryPack.hpp"
#include "Pak/PakScanner.hpp"
#include "Game/GameFinder.hpp"
#include "Syscall/CleanNtdll.hpp"
#include "Syscall/Syscall.hpp"
#include "Inject/ManualMapper.hpp"

// Protocol opcodes
namespace Op
{
    constexpr uint16_t L_HELLO          = 0x0100;
    constexpr uint16_t L_PAK_STATUS     = 0x0101;
    constexpr uint16_t L_PAK_VERIFY     = 0x0102;
    constexpr uint16_t L_GAME_ATTACHED  = 0x0103;
    constexpr uint16_t L_MODULE_REQUEST = 0x0104;
    constexpr uint16_t L_MODULE_RESULT  = 0x0105;
    constexpr uint16_t L_LOG            = 0x0106;

    constexpr uint16_t S_HELLO_OK          = 0x0200;
    constexpr uint16_t S_PAK_DOWNLOAD      = 0x0201;
    constexpr uint16_t S_PAK_OK            = 0x0202;
    constexpr uint16_t S_PAK_MISMATCH      = 0x0203;
    constexpr uint16_t S_MODULE_DATA       = 0x0204;
    constexpr uint16_t S_ERROR             = 0x0205;
    constexpr uint16_t S_MODULE_CONNECTED  = 0x0206;
    constexpr uint16_t S_PAK_UPDATE_START  = 0x0207;
    constexpr uint16_t S_PAK_UPDATE_CHUNK  = 0x0208;
    constexpr uint16_t S_PAK_UPDATE_END    = 0x0209;
}

static std::string g_GamePath;   // full path to game exe (resolved once)
static std::string g_PaksDir;    // full path to game's Content/Paks/

static Net::CryptoTransport g_Transport;

// ── Step 0: Initialize syscalls from clean ntdll ────────────────────────
bool InitSyscalls()
{
    std::printf("[0/6] Mapping clean ntdll...\n");

    auto cleanBase = CleanNtdll::Map();
    if (!cleanBase)
    {
        std::printf("[ERROR] Failed to map clean ntdll\n");
        return false;
    }

    if (!Syscall::Init(cleanBase))
    {
        std::printf("[ERROR] Failed to resolve syscall numbers\n");
        return false;
    }

    if (!Syscall::BuildAllStubs())
    {
        std::printf("[ERROR] Failed to build syscall stubs\n");
        return false;
    }

    // Report any hooks detected on loaded ntdll
    auto hooks = CleanNtdll::DetectHooks();
    if (!hooks.empty())
    {
        std::printf("[0/6] Detected %zu hook(s) on ntdll.dll:\n", hooks.size());
        for (size_t i = 0; i < hooks.size() && i < 20; i++)
            std::printf("  [HOOK] 0x%llX: orig=0x%02X hooked=0x%02X\n",
                (unsigned long long)hooks[i].address, hooks[i].originalByte, hooks[i].hookedByte);
    }
    else
    {
        std::printf("[0/6] No hooks detected on ntdll.dll\n");
    }

    // Check specific critical functions
    const char* criticalFuncs[] = {
        "NtAllocateVirtualMemory", "NtWriteVirtualMemory", "NtProtectVirtualMemory",
        "NtCreateThreadEx", "NtOpenProcess", nullptr
    };
    for (int i = 0; criticalFuncs[i]; i++)
    {
        if (CleanNtdll::IsFunctionHooked(criticalFuncs[i]))
            std::printf("  [!] %s is HOOKED — using direct syscall\n", criticalFuncs[i]);
    }

    std::printf("[0/6] Syscalls initialized\n\n");
    return true;
}

// ── Step 1: Connect to server ───────────────────────────────────────────
bool ConnectToServer()
{
    std::printf("=== WuWa Translation Launcher v%s ===\n\n", Config::VERSION);
    std::printf("[1/7] Connecting to %s:%u...\n", Config::SERVER_HOST, Config::SERVER_PORT);

    if (!g_Transport.Connect(Config::SERVER_HOST, Config::SERVER_PORT))
    {
        std::printf("[ERROR] Failed to connect to server\n");
        return false;
    }

    std::printf("[1/7] Performing handshake...\n");
    if (!g_Transport.Handshake())
    {
        std::printf("[ERROR] Handshake failed\n");
        return false;
    }

    // Send L_HELLO: [version: string]
    std::vector<uint8_t> hello;
    BinaryPack::PackString(hello, Config::VERSION);
    g_Transport.SendPacket(Op::L_HELLO, hello);

    // Wait for S_HELLO_OK
    auto resp = g_Transport.WaitFor(Op::S_HELLO_OK);
    if (!resp.valid)
    {
        std::printf("[ERROR] Server did not respond to hello\n");
        return false;
    }

    std::printf("[1/7] Connected and authenticated!\n\n");
    return true;
}

// ── Step 2: Resolve game path ───────────────────────────────────────────
bool ResolveGamePath()
{
    std::printf("[2/7] Resolving game path...\n");

    g_GamePath = Game::LoadGamePathFromRegistry();

    if (!g_GamePath.empty() && std::filesystem::exists(g_GamePath))
    {
        std::printf("[2/7] Game path from registry: %s\n", g_GamePath.c_str());
    }
    else
    {
        // First time — wait for user to launch the game normally, discover the path
        std::printf("[2/7] Game path not known. Please launch the game normally...\n");

        uint32_t pid = Game::WaitForProcess(Config::GAME_EXE, 120000);
        if (pid == 0)
        {
            std::printf("[ERROR] Game not found within timeout\n");
            return false;
        }

        g_GamePath = Game::GetProcessPath(pid);
        if (g_GamePath.empty())
        {
            std::printf("[ERROR] Could not get game executable path\n");
            return false;
        }

        std::printf("[2/7] Discovered game path: %s\n", g_GamePath.c_str());

        if (Game::SaveGamePathToRegistry(g_GamePath))
            std::printf("[2/7] Game path saved to registry\n");

        // Kill the original process — we'll relaunch it suspended later
        std::printf("[2/7] Killing original process (PID: %u)...\n", pid);
        Game::KillProcess(pid);
        Sleep(2000);
    }

    // Derive paks directory from game exe path
    g_PaksDir = Pak::GetGamePaksDir(g_GamePath);
    std::printf("[2/7] Paks directory: %s\n\n", g_PaksDir.c_str());
    return true;
}

// ── Step 3: Scan & sync paks ────────────────────────────────────────────
bool HandlePaks()
{
    std::printf("[3/7] Scanning pak files (<=512 MB) in %s...\n", g_PaksDir.c_str());

    auto paks = Pak::ScanPaks(g_PaksDir, Config::PAK_MAX_HASH_SIZE);

    // Send L_PAK_STATUS: [count: u32][{name: string, sha256: string, size: u64}...]
    std::vector<uint8_t> payload;
    BinaryPack::PackArrayCount(payload, static_cast<uint32_t>(paks.size()));
    for (const auto& pak : paks)
    {
        BinaryPack::PackString(payload, pak.name);
        BinaryPack::PackString(payload, pak.sha256);
        BinaryPack::PackU64(payload, pak.size);
    }

    g_Transport.SendPacket(Op::L_PAK_STATUS, payload);

    // Server sends per file: S_PAK_UPDATE_START → S_PAK_UPDATE_CHUNK* → S_PAK_UPDATE_END
    // After all files: S_PAK_OK
    uint32_t updatedCount = 0;
    std::string currentPakName;
    uint64_t currentPakTotalSize = 0;
    std::vector<uint8_t> currentPakData;

    while (true)
    {
        auto resp = g_Transport.RecvPacket();
        if (!resp.valid)
        {
            std::printf("[ERROR] Lost connection during pak sync\n");
            return false;
        }

        if (resp.opcode == Op::S_PAK_OK)
        {
            if (updatedCount > 0)
                std::printf("[3/7] Pak sync complete: %u file(s) updated\n\n", updatedCount);
            else
                std::printf("[3/7] All paks up to date!\n\n");
            return true;
        }
        else if (resp.opcode == Op::S_PAK_UPDATE_START)
        {
            // S_PAK_UPDATE_START: [name: string, sha256: string, totalSize: u64]
            BinaryPack::Reader r(resp.payload);
            currentPakName = r.ReadString();
            auto sha256 = r.ReadString();
            currentPakTotalSize = r.ReadU64();
            currentPakData.clear();
            currentPakData.reserve(static_cast<size_t>(currentPakTotalSize));

            std::printf("[3/7] Downloading: %s (%.2f MB)...\n",
                currentPakName.c_str(), currentPakTotalSize / (1024.0 * 1024.0));
        }
        else if (resp.opcode == Op::S_PAK_UPDATE_CHUNK)
        {
            // S_PAK_UPDATE_CHUNK: [data: bytes]
            BinaryPack::Reader r(resp.payload);
            auto chunk = r.ReadBytes();
            currentPakData.insert(currentPakData.end(), chunk.begin(), chunk.end());

            // Progress
            double pct = currentPakTotalSize > 0
                ? (currentPakData.size() * 100.0 / currentPakTotalSize) : 0;
            std::printf("\r[3/7]   %.1f%% (%zu / %llu bytes)",
                pct, currentPakData.size(), (unsigned long long)currentPakTotalSize);
        }
        else if (resp.opcode == Op::S_PAK_UPDATE_END)
        {
            std::printf("\n[3/7] Writing: %s (%zu bytes)\n", currentPakName.c_str(), currentPakData.size());
            if (Pak::WritePakFile(g_PaksDir, currentPakName, currentPakData))
                updatedCount++;
            else
                std::printf("[WARNING] Failed to write pak: %s\n", currentPakName.c_str());

            currentPakData.clear();
            currentPakName.clear();
        }
        else if (resp.opcode == Op::S_ERROR)
        {
            std::printf("[ERROR] Server error during pak sync\n");
            return false;
        }
        else
        {
            std::printf("[WARNING] Unexpected opcode during pak sync: 0x%04X\n", resp.opcode);
        }
    }
}

// ── Step 4: Launch game (suspended) ─────────────────────────────────────
Game::ProcessInfo LaunchGame()
{
    std::printf("[4/7] Launching game suspended: %s\n", g_GamePath.c_str());

    auto gameInfo = Game::LaunchSuspended(g_GamePath.c_str());
    if (!gameInfo.valid)
    {
        std::printf("[ERROR] Failed to launch game suspended\n");
        return gameInfo;
    }

    // Notify server: L_GAME_ATTACHED [pid: u32, exe_path: string]
    std::vector<uint8_t> payload;
    BinaryPack::PackU32(payload, gameInfo.pid);
    BinaryPack::PackString(payload, g_GamePath);
    g_Transport.SendPacket(Op::L_GAME_ATTACHED, payload);

    std::printf("[4/7] Game launched suspended (PID: %u)!\n\n", gameInfo.pid);
    return gameInfo;
}

// ── Step 5: Request module DLL ──────────────────────────────────────────
std::vector<uint8_t> RequestModule()
{
    std::printf("[5/7] Requesting module from server...\n");

    std::vector<uint8_t> empty;
    g_Transport.SendPacket(Op::L_MODULE_REQUEST, empty);

    auto resp = g_Transport.WaitFor(Op::S_MODULE_DATA, 30000);
    if (!resp.valid)
    {
        std::printf("[ERROR] Failed to receive module data\n");
        return {};
    }

    BinaryPack::Reader reader(resp.payload);
    auto dllBytes = reader.ReadBytes();
    if (dllBytes.empty())
    {
        std::printf("[ERROR] Invalid module data\n");
        return {};
    }

    std::printf("[5/7] Received module: %zu bytes\n\n", dllBytes.size());
    return dllBytes;
}

// ── Step 6: Inject module (via syscalls) ────────────────────────────────
bool InjectModule(HANDLE hProcess, uint32_t pid, const std::vector<uint8_t>& dllBytes)
{
    std::printf("[6/7] Injecting module into game (PID: %u) via direct syscalls...\n", pid);

    if (!Inject::MapImage(dllBytes, hProcess, pid, Config::SERVER_HOST, Config::SERVER_PORT))
    {
        std::printf("[ERROR] Injection failed\n");

        std::vector<uint8_t> payload;
        BinaryPack::PackBool(payload, false);
        BinaryPack::PackString(payload, "Injection failed");
        g_Transport.SendPacket(Op::L_MODULE_RESULT, payload);
        return false;
    }

    std::vector<uint8_t> payload;
    BinaryPack::PackBool(payload, true);
    BinaryPack::PackString(payload, "OK");
    g_Transport.SendPacket(Op::L_MODULE_RESULT, payload);

    std::printf("[6/7] Module injected successfully!\n\n");
    return true;
}

// ── Step 7: Wait for module to connect, then exit ───────────────────────
void WaitForModuleAndExit()
{
    std::printf("[7/7] Waiting for module to connect to server...\n");

    // Wait for S_MODULE_CONNECTED from server (30s timeout)
    auto resp = g_Transport.WaitFor(Op::S_MODULE_CONNECTED, 30000);
    if (resp.valid)
    {
        BinaryPack::Reader r(resp.payload);
        auto modulePid = r.ReadU32();
        auto moduleVer = r.ReadString();
        std::printf("[7/7] Module connected! PID=%u v%s\n", modulePid, moduleVer.c_str());
    }
    else
    {
        std::printf("[7/7] Module did not connect within timeout (continuing anyway)\n");
    }

    std::printf("[INFO] Launcher job done — disconnecting.\n");
}

int main()
{
    // Step 0: Init syscalls from clean ntdll
    if (!InitSyscalls())
    {
        std::printf("\nPress Enter to exit...\n");
        std::getchar();
        return 1;
    }

    // Step 1: Connect to server
    if (!ConnectToServer())
    {
        std::printf("\nPress Enter to exit...\n");
        std::getchar();
        return 1;
    }

    // Step 2: Resolve game path (registry or discover from running process)
    if (!ResolveGamePath())
    {
        g_Transport.Disconnect();
        std::printf("\nPress Enter to exit...\n");
        std::getchar();
        return 1;
    }

    // Step 3: Scan paks in game dir, sync with server
    if (!HandlePaks())
    {
        g_Transport.Disconnect();
        std::printf("\nPress Enter to exit...\n");
        std::getchar();
        return 1;
    }

    // Step 4: Launch game (suspended)
    auto gameInfo = LaunchGame();
    if (!gameInfo.valid)
    {
        g_Transport.Disconnect();
        std::printf("\nPress Enter to exit...\n");
        std::getchar();
        return 1;
    }

    // Step 5: Request module
    auto dllBytes = RequestModule();
    if (dllBytes.empty())
    {
        // Kill suspended game since we can't inject
        TerminateProcess(gameInfo.hProcess, 1);
        CloseHandle(gameInfo.hThread);
        CloseHandle(gameInfo.hProcess);
        g_Transport.Disconnect();
        std::printf("\nPress Enter to exit...\n");
        std::getchar();
        return 1;
    }

    // Step 6: Inject (uses direct syscalls, game is still suspended)
    if (!InjectModule(gameInfo.hProcess, gameInfo.pid, dllBytes))
    {
        TerminateProcess(gameInfo.hProcess, 1);
        CloseHandle(gameInfo.hThread);
        CloseHandle(gameInfo.hProcess);
        g_Transport.Disconnect();
        std::printf("\nPress Enter to exit...\n");
        std::getchar();
        return 1;
    }

    // Step 7: Wait for module to connect, then resume game and exit
    WaitForModuleAndExit();

    // Resume the suspended game thread now that module is ready
    if (gameInfo.hThread)
    {
        std::printf("[INFO] Resuming game thread...\n");
        ResumeThread(gameInfo.hThread);
        CloseHandle(gameInfo.hThread);
    }

    CloseHandle(gameInfo.hProcess);
    g_Transport.Disconnect();
    return 0;
}
