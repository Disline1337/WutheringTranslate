#pragma once
#include <windows.h>
#include <unordered_map>
#include <string>
#include <iostream>
#include <vector>
#include <fstream>

#include "Logger/Logger.hpp"

struct HookInfo {
    void* address;
    BYTE originalBytes[2];
    std::string functionName;
};

inline std::unordered_map<void*, HookInfo> hooks;

/*static std::ofstream f("txt.log");*/

inline void EnumerateExports(HMODULE hModule, std::vector<HookInfo>& exports) {
    PIMAGE_DOS_HEADER dosHeader = (PIMAGE_DOS_HEADER)hModule;
    PIMAGE_NT_HEADERS ntHeaders = (PIMAGE_NT_HEADERS)((BYTE*)hModule + dosHeader->e_lfanew);

    IMAGE_DATA_DIRECTORY exportDir = ntHeaders->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
    PIMAGE_EXPORT_DIRECTORY exportTable = (PIMAGE_EXPORT_DIRECTORY)((BYTE*)hModule + exportDir.VirtualAddress);

    DWORD* nameTable = (DWORD*)((BYTE*)hModule + exportTable->AddressOfNames);
    DWORD* funcTable = (DWORD*)((BYTE*)hModule + exportTable->AddressOfFunctions);
    WORD* ordinalTable = (WORD*)((BYTE*)hModule + exportTable->AddressOfNameOrdinals);

    for (DWORD i = 0; i < exportTable->NumberOfNames; i++) {
        const char* name = (const char*)((BYTE*)hModule + nameTable[i]);
        void* funcAddr = (void*)((BYTE*)hModule + funcTable[ordinalTable[i]]);

        HookInfo info;
        info.address = funcAddr;
        info.functionName = name;
        exports.push_back(info);
    }
}

inline bool SetUD2(void* address, HookInfo& hook) {
    DWORD oldProtect;
    if (!VirtualProtect(address, 2, PAGE_EXECUTE_READWRITE, &oldProtect)) {
        return false;
    }

    hook.address = address;

    hook.originalBytes[0] = ((BYTE*)address)[0];
    hook.originalBytes[1] = ((BYTE*)address)[1];

    ((BYTE*)address)[0] = 0x0F;
    ((BYTE*)address)[1] = 0x0B;

    VirtualProtect(address, 2, oldProtect, &oldProtect);
    return true;
}

inline void RestoreOriginalBytes(void* address, const BYTE* originalBytes) {
    DWORD oldProtect;
    VirtualProtect(address, 2, PAGE_EXECUTE_READWRITE, &oldProtect);
    ((BYTE*)address)[0] = originalBytes[0];
    ((BYTE*)address)[1] = originalBytes[1];
    VirtualProtect(address, 2, oldProtect, &oldProtect);
}

inline void RestoreUD2(void* address) {
    DWORD oldProtect;
    VirtualProtect(address, 2, PAGE_EXECUTE_READWRITE, &oldProtect);
    ((BYTE*)address)[0] = 0x0F;
    ((BYTE*)address)[1] = 0x0B;
    VirtualProtect(address, 2, oldProtect, &oldProtect);
}

inline LONG WINAPI VectoredExceptionHandler(PEXCEPTION_POINTERS exceptionInfo) {

    if (exceptionInfo->ExceptionRecord->ExceptionCode == EXCEPTION_ILLEGAL_INSTRUCTION) {
        void* exceptionAddr = exceptionInfo->ExceptionRecord->ExceptionAddress;

        auto it = hooks.find(exceptionAddr);
        if (it != hooks.end()) {
            HookInfo& hook = it->second;

            // ����������� ������
            /*f << "\n[CALL] " << hook.functionName
                << " at 0x" << std::hex << exceptionAddr
                << std::dec << std::endl;*/

            // ����� ���������� (x64 calling convention)
#ifdef _WIN64
            /*f << "  RCX: 0x" << std::hex << exceptionInfo->ContextRecord->Rcx << std::endl;
            f << "  RDX: 0x" << exceptionInfo->ContextRecord->Rdx << std::endl;
            f << "  R8:  0x" << exceptionInfo->ContextRecord->R8 << std::endl;
            f << "  R9:  0x" << exceptionInfo->ContextRecord->R9 << std::endl;
            f << "  RSP: 0x" << exceptionInfo->ContextRecord->Rsp << std::endl;

            // ����� return address
            DWORD64* stack = (DWORD64*)exceptionInfo->ContextRecord->Rsp;
            f << "  Return addr: 0x" << *stack << std::endl;*/
#else
            f << "  ESP: 0x" << std::hex << exceptionInfo->ContextRecord->Esp << std::endl;
            DWORD* stack = (DWORD*)exceptionInfo->ContextRecord->Esp;
            f << "  Return addr: 0x" << *stack << std::endl;
#endif

            // �������������� ������������ ������
            RestoreOriginalBytes(exceptionAddr, hook.originalBytes);

            // ��������� trap flag ��� single-step (����� ��������� ������������ ����������)
            exceptionInfo->ContextRecord->EFlags |= 0x100;

            return EXCEPTION_CONTINUE_EXECUTION;
        }
    }
    // ����� single-step ��������������� UD2
    else if (exceptionInfo->ExceptionRecord->ExceptionCode == EXCEPTION_SINGLE_STEP) {
#ifdef _WIN64
        void* prevAddr = (void*)((BYTE*)exceptionInfo->ContextRecord->Rip - 2);
#else
        void* prevAddr = (void*)((BYTE*)exceptionInfo->ContextRecord->Eip - 2);
#endif

        // ���������, ��� �� ��� ��� ���
        for (auto& [addr, hook] : hooks) {
            // RIP/EIP ��� �����������, ������� ��������� ���������� ����������
            if (addr <= prevAddr && prevAddr < (void*)((BYTE*)addr + 10)) {
                RestoreUD2(hook.address);
                return EXCEPTION_CONTINUE_EXECUTION;
            }
        }
    }

    return EXCEPTION_CONTINUE_SEARCH;
}

inline void CreateUD2(const char* module, const char* function)
{
    HMODULE hmod = LoadLibraryA(module);
    if (!hmod)
        return;
    const auto exported_function = GetProcAddress(hmod, function);
    if (!exported_function)
        return;

    HookInfo hk;
    hk.functionName = function;
    SetUD2(exported_function, hk);
    hooks[exported_function] = hk;
}

inline void HookBcryptExports() {
    HMODULE hBcrypt = LoadLibraryA("bcrypt.dll");
    if (!hBcrypt) {
        std::cerr << "Failed to load bcrypt.dll" << std::endl;
        return;
    }

    /*f << "bcrypt.dll loaded at: 0x" << std::hex << hBcrypt << std::dec << std::endl;*/

    std::vector<HookInfo> exports;
    EnumerateExports(hBcrypt, exports);

    /*f << "Found " << exports.size() << " exports\n" << std::endl;*/

    int hookedCount = 0;
    for (auto& exportInfo : exports) {
        if (SetUD2(exportInfo.address, exportInfo)) {
            hooks[exportInfo.address] = exportInfo;
            /*f << "Hooked: " << exportInfo.functionName
                << " at 0x" << std::hex << exportInfo.address << std::dec << std::endl;*/
            std::cout << "Hooked: " << exportInfo.functionName
                << " at 0x" << std::hex << exportInfo.address << std::dec << std::endl;
            hookedCount++;
        }
    }

    /*f << "\nTotal hooks installed: " << hookedCount << "\n" << std::endl;*/
    std::cout << "\nTotal hooks installed: " << hookedCount << "\n" << std::endl;
}