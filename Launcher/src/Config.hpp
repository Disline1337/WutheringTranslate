#pragma once
#include <cstdint>

namespace Config
{
    constexpr const char* SERVER_HOST = "193.233.84.68";
    constexpr uint16_t    SERVER_PORT = 7799;
    constexpr const char* VERSION     = "1.0.0";
    constexpr const char* GAME_EXE   = "Client-Win64-Shipping.exe";

    // Paks directory relative to game exe: exe is in Binaries/Win64/,
    // paks are in Content/Paks/ — so ../../Content/Paks/ from exe dir
    constexpr const char* PAKS_RELATIVE_DIR = "../../Content/Paks";

    // Only hash pak files up to this size (bytes) to avoid hashing huge base game paks
    constexpr uint64_t PAK_MAX_HASH_SIZE = 512ULL * 1024 * 1024; // 512 MB

    // Server's static X25519 public key (pinned)
    // TODO: Replace with actual server public key
    constexpr uint8_t SERVER_PUBKEY[32] = { 0 };
}
