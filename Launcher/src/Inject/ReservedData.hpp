#pragma once
#include <cstdint>

// Data passed to the DLL via DllMain's lpReserved parameter.
// The DLL can read this to know where to connect, etc.
// This struct is written into the target process memory before DllMain is called.
#pragma pack(push, 1)
struct InjectedReservedData
{
    uint32_t magic;             // 'WUWA' = 0x41575557
    char     serverHost[64];    // null-terminated server hostname/IP
    uint16_t serverPort;        // server TCP port
    uint8_t  padding[2];        // alignment
    uint32_t launcherPid;       // launcher's PID (for verification)
};
#pragma pack(pop)

constexpr uint32_t RESERVED_MAGIC = 0x41575557; // 'WUWA'
