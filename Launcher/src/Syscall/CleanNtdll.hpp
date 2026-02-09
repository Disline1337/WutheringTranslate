#pragma once
#include <cstdint>
#include <cstdio>
#include <vector>
#include <string>

#define WIN32_LEAN_AND_MEAN
#include <Windows.h>

// Map a fresh copy of ntdll.dll from disk into our process.
// This gives us an unhooked copy to extract syscall numbers from,
// and optionally to detect hooks on the loaded ntdll.

namespace CleanNtdll
{
    inline std::vector<uint8_t> g_CleanImage;

    // Map ntdll from disk as a flat file (no relocations needed — we only read export RVAs)
    inline const uint8_t* Map()
    {
        // Build path to ntdll on disk
        char sysDir[MAX_PATH];
        GetSystemDirectoryA(sysDir, MAX_PATH);
        std::string path = std::string(sysDir) + "\\ntdll.dll";

        HANDLE hFile = CreateFileA(path.c_str(), GENERIC_READ, FILE_SHARE_READ,
            nullptr, OPEN_EXISTING, 0, nullptr);
        if (hFile == INVALID_HANDLE_VALUE)
        {
            std::printf("[CleanNtdll] Failed to open %s: %lu\n", path.c_str(), GetLastError());
            return nullptr;
        }

        DWORD fileSize = GetFileSize(hFile, nullptr);
        if (fileSize == INVALID_FILE_SIZE || fileSize < 0x1000)
        {
            CloseHandle(hFile);
            return nullptr;
        }

        // Read the raw file
        std::vector<uint8_t> fileData(fileSize);
        DWORD bytesRead = 0;
        if (!ReadFile(hFile, fileData.data(), fileSize, &bytesRead, nullptr) || bytesRead != fileSize)
        {
            CloseHandle(hFile);
            return nullptr;
        }
        CloseHandle(hFile);

        // Parse PE and map sections into a flat image
        auto dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(fileData.data());
        auto nt  = reinterpret_cast<const IMAGE_NT_HEADERS*>(fileData.data() + dos->e_lfanew);
        auto imageSize = nt->OptionalHeader.SizeOfImage;

        g_CleanImage.resize(imageSize, 0);

        // Copy headers
        std::memcpy(g_CleanImage.data(), fileData.data(),
            std::min<size_t>(nt->OptionalHeader.SizeOfHeaders, fileSize));

        // Copy sections
        auto section = IMAGE_FIRST_SECTION(nt);
        for (uint16_t i = 0; i < nt->FileHeader.NumberOfSections; i++, section++)
        {
            if (section->SizeOfRawData == 0) continue;
            if (section->PointerToRawData + section->SizeOfRawData > fileSize) continue;
            if (section->VirtualAddress + section->SizeOfRawData > imageSize) continue;

            std::memcpy(g_CleanImage.data() + section->VirtualAddress,
                fileData.data() + section->PointerToRawData,
                section->SizeOfRawData);
        }

        std::printf("[CleanNtdll] Mapped clean ntdll (%u bytes)\n", imageSize);
        return g_CleanImage.data();
    }

    // Detect hooks on the loaded ntdll by comparing .text section bytes
    struct HookDetection
    {
        std::string funcName;
        uintptr_t address;
        uint8_t originalByte;
        uint8_t hookedByte;
    };

    inline std::vector<HookDetection> DetectHooks()
    {
        std::vector<HookDetection> results;

        if (g_CleanImage.empty()) return results;

        auto loadedNtdll = reinterpret_cast<const uint8_t*>(GetModuleHandleA("ntdll.dll"));
        if (!loadedNtdll) return results;

        auto dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(loadedNtdll);
        auto nt  = reinterpret_cast<const IMAGE_NT_HEADERS*>(loadedNtdll + dos->e_lfanew);

        // Find .text section
        auto section = IMAGE_FIRST_SECTION(nt);
        for (uint16_t i = 0; i < nt->FileHeader.NumberOfSections; i++, section++)
        {
            if (strncmp(reinterpret_cast<const char*>(section->Name), ".text", 5) != 0)
                continue;

            auto cleanText  = g_CleanImage.data() + section->VirtualAddress;
            auto loadedText = loadedNtdll + section->VirtualAddress;
            auto textSize   = section->Misc.VirtualSize;

            // Compare byte-by-byte, report first divergence per 16-byte aligned boundary
            // (each Nt* stub starts at aligned address)
            for (uint32_t off = 0; off < textSize; off++)
            {
                if (cleanText[off] != loadedText[off])
                {
                    // Found a difference — try to identify which function
                    HookDetection det;
                    det.address = reinterpret_cast<uintptr_t>(loadedText + off);
                    det.originalByte = cleanText[off];
                    det.hookedByte = loadedText[off];
                    det.funcName = ""; // Could resolve via export table, but expensive
                    results.push_back(det);

                    // Skip to next 16-byte boundary to avoid reporting every byte of same hook
                    off = (off + 16) & ~15u;
                }
            }
            break;
        }

        return results;
    }

    // Check if a specific Nt* function is hooked
    inline bool IsFunctionHooked(const char* funcName)
    {
        if (g_CleanImage.empty()) return false;

        auto loadedNtdll = reinterpret_cast<const uint8_t*>(GetModuleHandleA("ntdll.dll"));
        if (!loadedNtdll) return false;

        // Resolve in both
        auto loadedFunc = reinterpret_cast<const uint8_t*>(
            GetProcAddress(GetModuleHandleA("ntdll.dll"), funcName));
        if (!loadedFunc) return false;

        // Find the same export in clean image
        auto cleanDos = reinterpret_cast<const IMAGE_DOS_HEADER*>(g_CleanImage.data());
        auto cleanNt  = reinterpret_cast<const IMAGE_NT_HEADERS*>(g_CleanImage.data() + cleanDos->e_lfanew);
        auto expDir   = &cleanNt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
        if (!expDir->VirtualAddress) return false;

        auto exp      = reinterpret_cast<const IMAGE_EXPORT_DIRECTORY*>(g_CleanImage.data() + expDir->VirtualAddress);
        auto names    = reinterpret_cast<const uint32_t*>(g_CleanImage.data() + exp->AddressOfNames);
        auto ords     = reinterpret_cast<const uint16_t*>(g_CleanImage.data() + exp->AddressOfNameOrdinals);
        auto funcs    = reinterpret_cast<const uint32_t*>(g_CleanImage.data() + exp->AddressOfFunctions);

        for (uint32_t i = 0; i < exp->NumberOfNames; i++)
        {
            auto name = reinterpret_cast<const char*>(g_CleanImage.data() + names[i]);
            if (strcmp(name, funcName) == 0)
            {
                auto cleanFunc = g_CleanImage.data() + funcs[ords[i]];
                // Compare first 16 bytes (enough to detect jmp hooks)
                return memcmp(cleanFunc, loadedFunc, 16) != 0;
            }
        }

        return false;
    }
}
