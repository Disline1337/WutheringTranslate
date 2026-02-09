#pragma once

#include <Windows.h>
#include <memory>
#include <psapi.h>
#include <TlHelp32.h>
#include <unordered_map>
#include <winternl.h>

#include "FnvHash/FnvHash.hpp"
#include "Implementation/NtEnums.hpp"
#include "Implementation/NoCrt.hpp"

#define DEF_FUNCTION(functionName) decltype(&functionName) functionName = nullptr

#undef GetModuleHandle

class C_ManualImports
{
    void ParseModules();
    std::unordered_map<fnv::hash, MODULEINFO> m_umapModules{};

public:
    void Start();

    template <class T = HMODULE>
    T GetModuleHandle(const fnv::hash uiHash) {
        if (uiHash == 0)
            return this->GetModuleHandleA(nullptr);
        return reinterpret_cast<T>(m_umapModules[uiHash].lpBaseOfDll);
    }

    PVOID GetProcAddress(HMODULE hModule, fnv::hash hashProcName);

    // ============================================
    // kernel32.dll
    // ============================================
    DEF_FUNCTION(LoadLibraryA);
    DEF_FUNCTION(CloseHandle);
    DEF_FUNCTION(OpenProcess);
    DEF_FUNCTION(GetLastError);
    DEF_FUNCTION(VirtualProtect);
    DEF_FUNCTION(VirtualQuery);
    DEF_FUNCTION(WaitForSingleObject);
    DEF_FUNCTION(ReadProcessMemory);
    DEF_FUNCTION(WriteProcessMemory);
    DEF_FUNCTION(GetModuleHandleA);
    DEF_FUNCTION(CreateToolhelp32Snapshot);
    DEF_FUNCTION(Sleep);
    DEF_FUNCTION(GetTickCount);
    DEF_FUNCTION(GetCurrentThreadId);
    DEF_FUNCTION(GetCurrentProcessId);
    DEF_FUNCTION(GetModuleFileNameA);
    DEF_FUNCTION(GetModuleFileNameW);
    DEF_FUNCTION(GetModuleHandleExA);
    DEF_FUNCTION(K32EnumProcessModules);
    DEF_FUNCTION(K32GetModuleInformation);
    DEF_FUNCTION(Process32FirstW);
    DEF_FUNCTION(Process32NextW);
    DEF_FUNCTION(SetLastError);
    DEF_FUNCTION(TlsAlloc);
    DEF_FUNCTION(TlsGetValue);
    DEF_FUNCTION(TlsSetValue);
    DEF_FUNCTION(DisableThreadLibraryCalls);
    DEF_FUNCTION(AddVectoredExceptionHandler);
    DEF_FUNCTION(IsDebuggerPresent);

    // ============================================
    // ntdll.dll (manual resolve)
    // ============================================
    NTSTATUS NtQueryInformationProcess(HANDLE ProcessHandle, PROCESSINFOCLASS ProcessInformationClass,
        PVOID ProcessInformation, ULONG ProcessInformationLength, PULONG ReturnLength);

    NTSTATUS NtProtectVirtualMemory(HANDLE ProcessHandle, PVOID* BaseAddress,
        PSIZE_T RegionSize, ULONG NewProtect, PULONG OldProtect);
};

inline auto g_pManualImports = std::make_unique<C_ManualImports>();
