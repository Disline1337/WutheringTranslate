#include "ManualImports.hpp"
#include "Implementation/PebStructs.hpp"

void C_ManualImports::ParseModules()
{
    const PPEB pPeb = PPEB(__readgsqword(0x60));
    const auto pPebLdrData = pPeb->Ldr;
    const auto pHeadEntry = &pPebLdrData->InMemoryOrderModuleList;

    for (auto pEntry = pHeadEntry->Flink; pEntry != pHeadEntry; pEntry = pEntry->Flink) {
        const auto pLdrEntry = CONTAINING_RECORD(pEntry, __LDR_DATA_TABLE_ENTRY, InMemoryOrderLinks);
        if (!pLdrEntry)
            continue;

        m_umapModules.try_emplace(fnv::hash_runtime_lower(pLdrEntry->BaseDllName.Buffer),
            MODULEINFO{ pLdrEntry->DllBase, pLdrEntry->SizeOfImage, pLdrEntry->EntryPoint });
    }
}

PVOID C_ManualImports::GetProcAddress(HMODULE hModule, fnv::hash hashProcName)
{
    if (!hModule)
        return nullptr;

    char* szModule = reinterpret_cast<char*>(hModule);

    const auto dosHeader = reinterpret_cast<PIMAGE_DOS_HEADER>(szModule);
    const auto ntHeader = reinterpret_cast<PIMAGE_NT_HEADERS>(szModule + dosHeader->e_lfanew);
    const auto optHeader = &ntHeader->OptionalHeader;
    const auto expEntry = &optHeader->DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];

    if (!expEntry->VirtualAddress || !expEntry->Size)
        return nullptr;

    const auto expDir = reinterpret_cast<PIMAGE_EXPORT_DIRECTORY>(szModule + expEntry->VirtualAddress);
    const ULONG32* funcTable = reinterpret_cast<ULONG32*>(szModule + expDir->AddressOfFunctions);
    const PWORD ordTable = reinterpret_cast<PWORD>(szModule + expDir->AddressOfNameOrdinals);
    const ULONG32* nameTable = reinterpret_cast<ULONG32*>(szModule + expDir->AddressOfNames);

    PVOID address = nullptr;

    for (size_t i = 0; i < expDir->NumberOfNames; ++i)
    {
        const char* entry = (szModule + nameTable[i]);
        if (hashProcName == fnv::hash_runtime(entry))
            address = static_cast<PVOID>(szModule + funcTable[ordTable[i]]);
    }

    // Handle forwarded exports
    if (address && static_cast<char*>(address) >= reinterpret_cast<char*>(expDir)
        && static_cast<char*>(address) < reinterpret_cast<char*>(expDir) + expEntry->Size)
    {
        char* dllName = _strdup(static_cast<char*>(address));
        if (!dllName)
            return nullptr;

        address = nullptr;

        char* funcName = strchr(dllName, '.');
        *funcName++ = 0;

        HMODULE forwardModule = this->GetModuleHandle(fnv::hash_runtime(dllName));
        if (!forwardModule)
            forwardModule = this->LoadLibraryA(dllName);

        if (forwardModule)
            address = GetProcAddress(forwardModule, fnv::hash_runtime(funcName));

        free(dllName);
    }

    return address;
}


#define LOAD_IMPORT(hModule, importFunction) \
    this->importFunction = reinterpret_cast<decltype(this->importFunction)>( \
        this->GetProcAddress(hModule, fnv::hash_const(#importFunction)));

void C_ManualImports::Start()
{
    ParseModules();

    const auto hKernel32 = this->GetModuleHandle<HMODULE>(FNV("kernel32.dll"));
    const auto hNtdll = this->GetModuleHandle<HMODULE>(FNV("ntdll.dll"));

    // kernel32.dll
    LOAD_IMPORT(hKernel32, LoadLibraryA);
    LOAD_IMPORT(hKernel32, CloseHandle);
    LOAD_IMPORT(hKernel32, OpenProcess);
    LOAD_IMPORT(hKernel32, GetLastError);
    LOAD_IMPORT(hKernel32, VirtualProtect);
    LOAD_IMPORT(hKernel32, VirtualQuery);
    LOAD_IMPORT(hKernel32, WaitForSingleObject);
    LOAD_IMPORT(hKernel32, ReadProcessMemory);
    LOAD_IMPORT(hKernel32, WriteProcessMemory);
    LOAD_IMPORT(hKernel32, GetModuleHandleA);
    LOAD_IMPORT(hKernel32, CreateToolhelp32Snapshot);
    LOAD_IMPORT(hKernel32, Sleep);
    LOAD_IMPORT(hKernel32, GetTickCount);
    LOAD_IMPORT(hKernel32, GetCurrentThreadId);
    LOAD_IMPORT(hKernel32, GetCurrentProcessId);
    LOAD_IMPORT(hKernel32, GetModuleFileNameA);
    LOAD_IMPORT(hKernel32, GetModuleFileNameW);
    LOAD_IMPORT(hKernel32, GetModuleHandleExA);
    LOAD_IMPORT(hKernel32, K32EnumProcessModules);
    LOAD_IMPORT(hKernel32, K32GetModuleInformation);
    LOAD_IMPORT(hKernel32, Process32FirstW);
    LOAD_IMPORT(hKernel32, Process32NextW);
    LOAD_IMPORT(hKernel32, SetLastError);
    LOAD_IMPORT(hKernel32, TlsAlloc);
    LOAD_IMPORT(hKernel32, TlsGetValue);
    LOAD_IMPORT(hKernel32, TlsSetValue);
    LOAD_IMPORT(hKernel32, DisableThreadLibraryCalls);
    LOAD_IMPORT(hKernel32, AddVectoredExceptionHandler);
    LOAD_IMPORT(hKernel32, IsDebuggerPresent);
}

NTSTATUS C_ManualImports::NtQueryInformationProcess(HANDLE ProcessHandle,
    PROCESSINFOCLASS ProcessInformationClass, PVOID ProcessInformation,
    ULONG ProcessInformationLength, PULONG ReturnLength)
{
    static auto hNtDll = this->GetModuleHandle(FNV("ntdll.dll"));
    static auto fn = static_cast<long(__stdcall*)(HANDLE, PROCESSINFOCLASS, PVOID, ULONG, PULONG)>(
        this->GetProcAddress(hNtDll, FNV("NtQueryInformationProcess")));
    return fn(ProcessHandle, ProcessInformationClass, ProcessInformation, ProcessInformationLength, ReturnLength);
}

NTSTATUS C_ManualImports::NtProtectVirtualMemory(HANDLE ProcessHandle, PVOID* BaseAddress,
    PSIZE_T RegionSize, ULONG NewProtect, PULONG OldProtect)
{
    static auto hNtDll = this->GetModuleHandle(FNV("ntdll.dll"));
    static auto fn = static_cast<long(__stdcall*)(HANDLE, PVOID*, PSIZE_T, ULONG, PULONG)>(
        this->GetProcAddress(hNtDll, FNV("NtProtectVirtualMemory")));
    return fn(ProcessHandle, BaseAddress, RegionSize, NewProtect, OldProtect);
}
