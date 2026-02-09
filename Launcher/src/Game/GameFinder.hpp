#pragma once
#include <cstdint>
#include <string>
#include <cstdio>
#include <filesystem>

#define WIN32_LEAN_AND_MEAN
#include <Windows.h>
#include <TlHelp32.h>
#include <Psapi.h>

namespace Game
{
    // ── Registry helpers ────────────────────────────────────────────────
    constexpr const char* REG_KEY_PATH = "SOFTWARE\\WuWaBypass";
    constexpr const char* REG_VALUE_GAME_PATH = "GamePath";

    inline std::string LoadGamePathFromRegistry()
    {
        HKEY hKey = nullptr;
        if (RegOpenKeyExA(HKEY_CURRENT_USER, REG_KEY_PATH, 0, KEY_READ, &hKey) != ERROR_SUCCESS)
            return {};

        char buf[MAX_PATH]{};
        DWORD bufSize = sizeof(buf);
        DWORD type = 0;
        if (RegQueryValueExA(hKey, REG_VALUE_GAME_PATH, nullptr, &type,
            reinterpret_cast<BYTE*>(buf), &bufSize) != ERROR_SUCCESS || type != REG_SZ)
        {
            RegCloseKey(hKey);
            return {};
        }
        RegCloseKey(hKey);
        return std::string(buf);
    }

    inline bool SaveGamePathToRegistry(const std::string& path)
    {
        HKEY hKey = nullptr;
        if (RegCreateKeyExA(HKEY_CURRENT_USER, REG_KEY_PATH, 0, nullptr,
            0, KEY_WRITE, nullptr, &hKey, nullptr) != ERROR_SUCCESS)
            return false;

        auto result = RegSetValueExA(hKey, REG_VALUE_GAME_PATH, 0, REG_SZ,
            reinterpret_cast<const BYTE*>(path.c_str()),
            static_cast<DWORD>(path.size() + 1));
        RegCloseKey(hKey);
        return result == ERROR_SUCCESS;
    }

    // ── Process helpers ─────────────────────────────────────────────────
    inline uint32_t FindProcess(const char* exeName)
    {
        HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if (snap == INVALID_HANDLE_VALUE) return 0;

        PROCESSENTRY32 pe{};
        pe.dwSize = sizeof(pe);

        if (Process32First(snap, &pe))
        {
            do
            {
                if (_stricmp(pe.szExeFile, exeName) == 0)
                {
                    CloseHandle(snap);
                    return pe.th32ProcessID;
                }
            } while (Process32Next(snap, &pe));
        }

        CloseHandle(snap);
        return 0;
    }

    inline std::string GetProcessPath(uint32_t pid)
    {
        HANDLE hProc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
        if (!hProc) return {};

        char path[MAX_PATH]{};
        DWORD size = MAX_PATH;
        if (!QueryFullProcessImageNameA(hProc, 0, path, &size))
        {
            CloseHandle(hProc);
            return {};
        }
        CloseHandle(hProc);
        return std::string(path);
    }

    inline bool KillProcess(uint32_t pid)
    {
        HANDLE hProc = OpenProcess(PROCESS_TERMINATE, FALSE, pid);
        if (!hProc) return false;

        bool ok = TerminateProcess(hProc, 0) != 0;
        WaitForSingleObject(hProc, 5000);
        CloseHandle(hProc);
        if (ok) std::printf("[Game] Killed process PID %u\n", pid);
        return ok;
    }

    inline uint32_t WaitForProcess(const char* exeName, uint32_t timeoutMs = 60000)
    {
        std::printf("[Game] Waiting for %s...\n", exeName);
        auto start = GetTickCount64();
        while (GetTickCount64() - start < timeoutMs)
        {
            uint32_t pid = FindProcess(exeName);
            if (pid != 0)
            {
                std::printf("[Game] Found %s (PID: %u)\n", exeName, pid);
                return pid;
            }
            Sleep(500);
        }
        return 0;
    }

    struct ProcessInfo
    {
        HANDLE hProcess;
        HANDLE hThread;
        uint32_t pid;
        bool valid;
    };

    // Launch game in suspended state
    inline ProcessInfo LaunchSuspended(const char* exePath, const char* workDir = nullptr)
    {
        ProcessInfo info{};
        info.valid = false;

        STARTUPINFOA si{};
        si.cb = sizeof(si);
        si.wShowWindow = SW_SHOW;
        si.dwFlags = STARTF_USESHOWWINDOW;

        PROCESS_INFORMATION pi{};

        std::string cmdline = std::string(exePath) + " -dx11";

        // Derive workDir from exePath if not provided
        std::string derivedWorkDir;
        if (!workDir)
        {
            std::filesystem::path p(exePath);
            if (p.has_parent_path())
            {
                derivedWorkDir = p.parent_path().string();
                workDir = derivedWorkDir.c_str();
            }
        }

        if (!CreateProcessA(nullptr, cmdline.data(), nullptr, nullptr, FALSE,
            CREATE_SUSPENDED | CREATE_NEW_CONSOLE, nullptr,
            workDir, &si, &pi))
        {
            std::printf("[Game] Failed to launch: %lu\n", GetLastError());
            return info;
        }

        info.hProcess = pi.hProcess;
        info.hThread = pi.hThread;
        info.pid = pi.dwProcessId;
        info.valid = true;

        std::printf("[Game] Launched PID %u (suspended)\n", info.pid);
        return info;
    }
}
