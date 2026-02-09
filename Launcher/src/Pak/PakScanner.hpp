#pragma once
#include <string>
#include <vector>
#include <filesystem>
#include <fstream>
#include <cstdio>

#include <Windows.h>
#include <bcrypt.h>
#pragma comment(lib, "bcrypt.lib")

namespace Pak
{
    struct PakFileInfo
    {
        std::string name;
        std::string sha256;
        uint64_t size;
        bool exists;
    };

    inline std::string ComputeSHA256(const std::string& filepath)
    {
        BCRYPT_ALG_HANDLE hAlg = nullptr;
        BCRYPT_HASH_HANDLE hHash = nullptr;

        BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_SHA256_ALGORITHM, nullptr, 0);
        BCryptCreateHash(hAlg, &hHash, nullptr, 0, nullptr, 0, 0);

        std::ifstream file(filepath, std::ios::binary);
        if (!file.is_open())
        {
            BCryptDestroyHash(hHash);
            BCryptCloseAlgorithmProvider(hAlg, 0);
            return "";
        }

        char buf[8192];
        while (file.read(buf, sizeof(buf)) || file.gcount() > 0)
        {
            BCryptHashData(hHash, reinterpret_cast<PUCHAR>(buf), static_cast<ULONG>(file.gcount()), 0);
            if (file.gcount() < sizeof(buf)) break;
        }

        uint8_t hash[32];
        BCryptFinishHash(hHash, hash, 32, 0);
        BCryptDestroyHash(hHash);
        BCryptCloseAlgorithmProvider(hAlg, 0);

        // Convert to hex string
        char hex[65];
        for (int i = 0; i < 32; i++)
            std::sprintf(hex + i * 2, "%02x", hash[i]);
        hex[64] = '\0';
        return std::string(hex);
    }

    // Scan paks, only hash files <= maxHashSize bytes
    inline std::vector<PakFileInfo> ScanPaks(const std::string& paksDir, uint64_t maxHashSize = 0)
    {
        std::vector<PakFileInfo> result;
        namespace fs = std::filesystem;

        if (!fs::exists(paksDir))
        {
            fs::create_directories(paksDir);
            return result;
        }

        for (const auto& entry : fs::directory_iterator(paksDir))
        {
            if (!entry.is_regular_file()) continue;
            auto ext = entry.path().extension().string();
            for (auto& c : ext) c = static_cast<char>(std::tolower(c));
            if (ext != ".pak") continue;

            PakFileInfo info;
            info.name = entry.path().filename().string();
            info.size = entry.file_size();
            info.exists = true;

            // Skip hashing files larger than maxHashSize (if set)
            if (maxHashSize > 0 && info.size > maxHashSize)
            {
                continue; // Don't even report huge base game paks
            }

            info.sha256 = ComputeSHA256(entry.path().string());
            result.push_back(info);

            std::printf("[Pak] %s (%llu bytes, sha256=%s)\n",
                info.name.c_str(), info.size, info.sha256.c_str());
        }

        std::printf("[Pak] Scanned %zu pak files (<= %llu MB) in %s\n",
            result.size(), maxHashSize / (1024 * 1024), paksDir.c_str());
        return result;
    }

    // Derive the game's Content/Paks directory from the game exe path
    inline std::string GetGamePaksDir(const std::string& gameExePath)
    {
        namespace fs = std::filesystem;
        fs::path exeDir = fs::path(gameExePath).parent_path();
        fs::path paksDir = exeDir / "../../Content/Paks";
        return fs::weakly_canonical(paksDir).string();
    }

    // Write pak file bytes to the paks directory + create .sig file
    inline bool WritePakFile(const std::string& paksDir, const std::string& fileName,
        const std::vector<uint8_t>& data)
    {
        namespace fs = std::filesystem;
        fs::create_directories(paksDir);
        std::string fullPath = (fs::path(paksDir) / fileName).string();

        // Write .pak file
        std::ofstream out(fullPath, std::ios::binary | std::ios::trunc);
        if (!out.is_open())
        {
            std::printf("[Pak] Failed to write %s\n", fullPath.c_str());
            return false;
        }
        out.write(reinterpret_cast<const char*>(data.data()), data.size());
        out.close();

        // Create .sig file (UE4 requires a .sig alongside each .pak)
        std::string sigPath = fullPath + ".sig";
        std::ofstream sig(sigPath, std::ios::binary | std::ios::trunc);
        if (sig.is_open())
        {
            // Minimal valid content — UE4 just checks the file exists
            const char sigData[] = "PakSig";
            sig.write(sigData, sizeof(sigData) - 1);
            sig.close();
        }

        std::printf("[Pak] Written %s + .sig (%zu bytes)\n", fileName.c_str(), data.size());
        return true;
    }
}
