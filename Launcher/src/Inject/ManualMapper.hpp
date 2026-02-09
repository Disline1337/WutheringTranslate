#pragma once
#include <cstdint>
#include <vector>
#include <cstdio>

#define WIN32_LEAN_AND_MEAN
#include <Windows.h>
#include <Psapi.h>

#pragma comment(lib, "psapi.lib")

#include "../../deps/portable_executable/image.hpp"
#include "ReservedData.hpp"
#include "../Syscall/Syscall.hpp"

namespace Inject
{
    typedef HINSTANCE(WINAPI* LoadLibraryA_t)(const char* LibName);
    typedef FARPROC(WINAPI* GetProcAddress_t)(HMODULE hModule, LPCSTR ExportName);
    typedef BOOL(WINAPI* DllMain_t)(HMODULE hModule, DWORD fdwReason, void* Reserved);
    typedef BOOL(WINAPIV* RtlAddFunctionTable_t)(PRUNTIME_FUNCTION FunctionTable, DWORD EntryCount, DWORD64 BaseAddress);

    struct MapperData
    {
        LoadLibraryA_t LoadLibraryA = nullptr;
        GetProcAddress_t GetProcAddress = nullptr;
        RtlAddFunctionTable_t RtlAddFunctionTable = nullptr;
        BYTE* TargetBase = nullptr;
        DllMain_t DllMain = nullptr;
        HINSTANCE Status = nullptr;
        DWORD fdwReason = 0;
        void* reserved = nullptr;
    };

    // The shellcode that runs inside the target process.
    // It resolves imports, applies relocations, sets up exception handling,
    // and calls DllMain.
    // Must be compiled with optimizations off and no runtime checks
    // so the function is self-contained (no external references).
#pragma runtime_checks("", off)
#pragma optimize("", off)
    static void __stdcall Shellcode(MapperData* data)
    {
        if (!data)
        {
            return;
        }

        const auto _LoadLibrary         = data->LoadLibraryA;
        const auto _GetProcAddress      = data->GetProcAddress;
        const auto _RtlAddFunctionTable = data->RtlAddFunctionTable;
        const auto _DllMain             = data->DllMain;
        const auto base                 = data->TargetBase;

        if (!base || !_LoadLibrary || !_GetProcAddress || !_DllMain)
        {
            data->Status = reinterpret_cast<HINSTANCE>(0xDEAD0001);
            return;
        }

        // Parse PE headers from the mapped image
        auto dosHeader = reinterpret_cast<IMAGE_DOS_HEADER*>(base);
        auto ntHeaders = reinterpret_cast<IMAGE_NT_HEADERS*>(base + dosHeader->e_lfanew);
        auto optHeader = &ntHeaders->OptionalHeader;

        // 1. Process relocations
        auto delta = reinterpret_cast<uintptr_t>(base) - optHeader->ImageBase;
        if (delta != 0)
        {
            auto relocDir = &optHeader->DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC];
            if (relocDir->Size > 0)
            {
                auto relocBlock = reinterpret_cast<IMAGE_BASE_RELOCATION*>(base + relocDir->VirtualAddress);
                while (relocBlock->VirtualAddress)
                {
                    auto count = (relocBlock->SizeOfBlock - sizeof(IMAGE_BASE_RELOCATION)) / sizeof(WORD);
                    auto entries = reinterpret_cast<WORD*>(reinterpret_cast<BYTE*>(relocBlock) + sizeof(IMAGE_BASE_RELOCATION));

                    for (DWORD i = 0; i < count; i++)
                    {
                        auto type   = entries[i] >> 12;
                        auto offset = entries[i] & 0xFFF;

                        if (type == IMAGE_REL_BASED_DIR64)
                        {
                            auto ptr = reinterpret_cast<uintptr_t*>(base + relocBlock->VirtualAddress + offset);
                            *ptr += delta;
                        }
                        else if (type == IMAGE_REL_BASED_HIGHLOW)
                        {
                            auto ptr = reinterpret_cast<DWORD*>(base + relocBlock->VirtualAddress + offset);
                            *ptr += static_cast<DWORD>(delta);
                        }
                    }

                    relocBlock = reinterpret_cast<IMAGE_BASE_RELOCATION*>(
                        reinterpret_cast<BYTE*>(relocBlock) + relocBlock->SizeOfBlock);
                }
            }
        }

        // 2. Resolve imports
        auto importDir = &optHeader->DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
        if (importDir->Size > 0)
        {
            auto importDesc = reinterpret_cast<IMAGE_IMPORT_DESCRIPTOR*>(base + importDir->VirtualAddress);
            while (importDesc->Name)
            {
                auto moduleName = reinterpret_cast<const char*>(base + importDesc->Name);
                HMODULE hMod = _LoadLibrary(moduleName);

                if (hMod)
                {
                    auto thunk    = reinterpret_cast<IMAGE_THUNK_DATA*>(base + importDesc->OriginalFirstThunk);
                    auto funcRef  = reinterpret_cast<IMAGE_THUNK_DATA*>(base + importDesc->FirstThunk);

                    for (; thunk->u1.AddressOfData; thunk++, funcRef++)
                    {
                        if (IMAGE_SNAP_BY_ORDINAL(thunk->u1.Ordinal))
                        {
                            funcRef->u1.Function = reinterpret_cast<ULONGLONG>(
                                _GetProcAddress(hMod, reinterpret_cast<LPCSTR>(IMAGE_ORDINAL(thunk->u1.Ordinal))));
                        }
                        else
                        {
                            auto importByName = reinterpret_cast<IMAGE_IMPORT_BY_NAME*>(base + thunk->u1.AddressOfData);
                            funcRef->u1.Function = reinterpret_cast<ULONGLONG>(
                                _GetProcAddress(hMod, importByName->Name));
                        }
                    }
                }

                importDesc++;
            }
        }

        // 3. Register exception handlers (x64)
        auto exceptionDir = &optHeader->DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION];
        if (exceptionDir->Size > 0 && _RtlAddFunctionTable)
        {
            auto funcTable = reinterpret_cast<PRUNTIME_FUNCTION>(base + exceptionDir->VirtualAddress);
            auto entryCount = exceptionDir->Size / sizeof(RUNTIME_FUNCTION);
            _RtlAddFunctionTable(funcTable, static_cast<DWORD>(entryCount), reinterpret_cast<DWORD64>(base));
        }

        // 4. Execute TLS callbacks
        auto tlsDir = &optHeader->DataDirectory[IMAGE_DIRECTORY_ENTRY_TLS];
        if (tlsDir->Size > 0)
        {
            auto tls = reinterpret_cast<IMAGE_TLS_DIRECTORY*>(base + tlsDir->VirtualAddress);
            auto callbacks = reinterpret_cast<PIMAGE_TLS_CALLBACK*>(tls->AddressOfCallBacks);
            if (callbacks)
            {
                for (size_t i = 0; callbacks[i]; i++)
                {
                    callbacks[i](base, DLL_PROCESS_ATTACH, nullptr);
                }
            }
        }

        // 5. Call DllMain
        _DllMain(reinterpret_cast<HMODULE>(base), data->fdwReason, data->reserved);

        data->Status = reinterpret_cast<HINSTANCE>(1);
    }
#pragma optimize("", on)
#pragma runtime_checks("", restore)

    // Map a DLL image into a target process and execute it
    inline bool MapImage(const std::vector<uint8_t>& dllBytes, HANDLE hProcess, uint32_t pid,
        const char* serverHost = "127.0.0.1", uint16_t serverPort = 7799)
    {
        auto image = reinterpret_cast<const portable_executable::image_t*>(dllBytes.data());

        if (!image->nt_headers())
        {
            std::printf("[Inject] Invalid PE image\n");
            return false;
        }

        auto imageSize = image->nt_headers()->optional_header.size_of_image;

        // 1. Allocate memory for the image in target process (via syscall)
        PVOID imageBase = nullptr;
        SIZE_T allocSize = imageSize;
        NTSTATUS status = Syscall::pNtAllocateVirtualMemory(
            hProcess, &imageBase, 0, &allocSize, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);

        if (status != 0 || !imageBase)
        {
            std::printf("[Inject] Failed to allocate image memory: 0x%08X\n", status);
            return false;
        }

        std::printf("[Inject] Image base: %p\n", imageBase);

        // 2. Write PE headers (via syscall)
        SIZE_T written = 0;
        status = Syscall::pNtWriteVirtualMemory(
            hProcess, imageBase, const_cast<uint8_t*>(dllBytes.data()), 0x1000, &written);
        if (status != 0)
        {
            std::printf("[Inject] Failed to write headers: 0x%08X\n", status);
            SIZE_T freeSize = 0;
            Syscall::pNtFreeVirtualMemory(hProcess, &imageBase, &freeSize, MEM_RELEASE);
            return false;
        }

        // 3. Write sections
        for (const auto& section : image->sections())
        {
            if (section.size_of_raw_data == 0) continue;

            PVOID sectionAddr = static_cast<BYTE*>(imageBase) + section.virtual_address;
            status = Syscall::pNtWriteVirtualMemory(
                hProcess, sectionAddr,
                const_cast<uint8_t*>(dllBytes.data() + section.pointer_to_raw_data),
                section.size_of_raw_data, &written);
            if (status != 0)
            {
                std::printf("[Inject] Failed to write section %s: 0x%08X\n", section.name, status);
                SIZE_T freeSize = 0;
                Syscall::pNtFreeVirtualMemory(hProcess, &imageBase, &freeSize, MEM_RELEASE);
                return false;
            }

            std::printf("[Inject] Wrote %s at %p (%zu bytes)\n",
                section.name, sectionAddr, written);
        }

        // 4. Write ReservedData into target process
        InjectedReservedData reservedData{};
        reservedData.magic = RESERVED_MAGIC;
        strncpy_s(reservedData.serverHost, serverHost, _TRUNCATE);
        reservedData.serverPort = serverPort;
        reservedData.launcherPid = GetCurrentProcessId();

        PVOID reservedAddr = nullptr;
        SIZE_T reservedSize = sizeof(reservedData);
        status = Syscall::pNtAllocateVirtualMemory(
            hProcess, &reservedAddr, 0, &reservedSize, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (status != 0 || !reservedAddr)
        {
            std::printf("[Inject] Failed to allocate reserved data: 0x%08X\n", status);
            SIZE_T freeSize = 0;
            Syscall::pNtFreeVirtualMemory(hProcess, &imageBase, &freeSize, MEM_RELEASE);
            return false;
        }
        Syscall::pNtWriteVirtualMemory(hProcess, reservedAddr, &reservedData, sizeof(reservedData), &written);

        // 5. Prepare mapper data
        HMODULE hKernel32 = GetModuleHandleA("kernel32.dll");
        HMODULE hNtdll = GetModuleHandleA("ntdll.dll");
        
        MapperData data{};
        data.LoadLibraryA = reinterpret_cast<LoadLibraryA_t>(
            ::GetProcAddress(hKernel32, "LoadLibraryA"));
        data.GetProcAddress = reinterpret_cast<GetProcAddress_t>(
            ::GetProcAddress(hKernel32, "GetProcAddress"));
        data.RtlAddFunctionTable = reinterpret_cast<RtlAddFunctionTable_t>(
            ::GetProcAddress(hNtdll, "RtlAddFunctionTable"));
        data.DllMain = reinterpret_cast<DllMain_t>(
            static_cast<BYTE*>(imageBase) + image->nt_headers()->optional_header.address_of_entry_point);
        data.fdwReason = DLL_PROCESS_ATTACH;
        data.TargetBase = static_cast<BYTE*>(imageBase);
        data.reserved = reservedAddr;

        PVOID dataAddr = nullptr;
        SIZE_T dataAllocSize = sizeof(data);
        status = Syscall::pNtAllocateVirtualMemory(
            hProcess, &dataAddr, 0, &dataAllocSize, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);

        if (status != 0 || !dataAddr)
        {
            std::printf("[Inject] Failed to allocate mapper data: 0x%08X\n", status);
            SIZE_T freeSize = 0;
            Syscall::pNtFreeVirtualMemory(hProcess, &imageBase, &freeSize, MEM_RELEASE);
            Syscall::pNtFreeVirtualMemory(hProcess, &reservedAddr, &freeSize, MEM_RELEASE);
            return false;
        }

        status = Syscall::pNtWriteVirtualMemory(hProcess, dataAddr, &data, sizeof(data), &written);
        if (status != 0)
        {
            std::printf("[Inject] Failed to write mapper data: 0x%08X\n", status);
            SIZE_T freeSize = 0;
            Syscall::pNtFreeVirtualMemory(hProcess, &imageBase, &freeSize, MEM_RELEASE);
            Syscall::pNtFreeVirtualMemory(hProcess, &reservedAddr, &freeSize, MEM_RELEASE);
            Syscall::pNtFreeVirtualMemory(hProcess, &dataAddr, &freeSize, MEM_RELEASE);
            return false;
        }

        // 6. Write shellcode (via syscall)
        PVOID shellcodeAddr = nullptr;
        SIZE_T shellcodeSize = 0x1000;
        status = Syscall::pNtAllocateVirtualMemory(
            hProcess, &shellcodeAddr, 0, &shellcodeSize, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);

        if (status != 0 || !shellcodeAddr)
        {
            std::printf("[Inject] Failed to allocate shellcode: 0x%08X\n", status);
            SIZE_T freeSize = 0;
            Syscall::pNtFreeVirtualMemory(hProcess, &imageBase, &freeSize, MEM_RELEASE);
            Syscall::pNtFreeVirtualMemory(hProcess, &dataAddr, &freeSize, MEM_RELEASE);
            Syscall::pNtFreeVirtualMemory(hProcess, &reservedAddr, &freeSize, MEM_RELEASE);
            return false;
        }

        status = Syscall::pNtWriteVirtualMemory(hProcess, shellcodeAddr, &Shellcode, 0x1000, &written);
        if (status != 0)
        {
            std::printf("[Inject] Failed to write shellcode: 0x%08X\n", status);
            SIZE_T freeSize = 0;
            Syscall::pNtFreeVirtualMemory(hProcess, &imageBase, &freeSize, MEM_RELEASE);
            Syscall::pNtFreeVirtualMemory(hProcess, &dataAddr, &freeSize, MEM_RELEASE);
            Syscall::pNtFreeVirtualMemory(hProcess, &reservedAddr, &freeSize, MEM_RELEASE);
            Syscall::pNtFreeVirtualMemory(hProcess, &shellcodeAddr, &freeSize, MEM_RELEASE);
            return false;
        }

        // 7. Create remote thread (via syscall)
        HANDLE hThread = nullptr;
        status = Syscall::pNtCreateThreadEx(
            &hThread, THREAD_ALL_ACCESS, nullptr, hProcess,
            shellcodeAddr, dataAddr, 0, 0, 0, 0, nullptr);

        if (status != 0 || !hThread)
        {
            std::printf("[Inject] Failed to create remote thread: 0x%08X\n", status);
            SIZE_T freeSize = 0;
            Syscall::pNtFreeVirtualMemory(hProcess, &imageBase, &freeSize, MEM_RELEASE);
            Syscall::pNtFreeVirtualMemory(hProcess, &dataAddr, &freeSize, MEM_RELEASE);
            Syscall::pNtFreeVirtualMemory(hProcess, &reservedAddr, &freeSize, MEM_RELEASE);
            Syscall::pNtFreeVirtualMemory(hProcess, &shellcodeAddr, &freeSize, MEM_RELEASE);
            return false;
        }

        std::printf("[Inject] Remote thread created, waiting for completion...\n");

        // 8. Wait for DllMain to complete (via syscall)
        LARGE_INTEGER timeout;
        timeout.QuadPart = -100000000LL; // 10 seconds in 100ns units
        Syscall::pNtWaitForSingleObject(hThread, FALSE, &timeout);

        // Check status
        MapperData result{};
        Syscall::pNtReadVirtualMemory(hProcess, dataAddr, &result, sizeof(result), nullptr);

        Syscall::pNtClose(hThread);

        // Cleanup shellcode and mapper data (image + reserved stay mapped)
        SIZE_T freeSize = 0;
        Syscall::pNtFreeVirtualMemory(hProcess, &shellcodeAddr, &freeSize, MEM_RELEASE);
        freeSize = 0;
        Syscall::pNtFreeVirtualMemory(hProcess, &dataAddr, &freeSize, MEM_RELEASE);

        if (result.Status == reinterpret_cast<HINSTANCE>(1))
        {
            std::printf("[Inject] DLL mapped successfully!\n");
            return true;
        }
        else
        {
            std::printf("[Inject] DLL mapping failed, status: %p\n", result.Status);
            freeSize = 0;
            Syscall::pNtFreeVirtualMemory(hProcess, &imageBase, &freeSize, MEM_RELEASE);
            freeSize = 0;
            Syscall::pNtFreeVirtualMemory(hProcess, &reservedAddr, &freeSize, MEM_RELEASE);
            return false;
        }
    }
}
