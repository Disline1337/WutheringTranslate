#pragma once
#include <cstdint>

namespace Protocol
{
    // Module → Server
    constexpr uint16_t M_HELLO      = 0x0300;
    constexpr uint16_t M_HOOK_STATUS = 0x0301;
    constexpr uint16_t M_ACE_LOG    = 0x0302;
    constexpr uint16_t M_HEARTBEAT  = 0x0303;

    // Server → Module
    constexpr uint16_t S_MODULE_OK   = 0x0400;
    constexpr uint16_t S_MODULE_KILL = 0x0401;
    constexpr uint16_t S_HEARTBEAT_ACK = 0x0402;
}
