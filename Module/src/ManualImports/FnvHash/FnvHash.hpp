#pragma once
#include <cstdint>

namespace fnv
{
    using hash = uint64_t;

    constexpr hash fnv_offset_basis = 0xcbf29ce484222325ULL;
    constexpr hash fnv_prime = 0x100000001b3ULL;

    // Compile-time FNV-1a
    constexpr hash hash_const(const char* str, hash value = fnv_offset_basis)
    {
        return (*str == 0) ? value : hash_const(str + 1, (value ^ static_cast<hash>(*str)) * fnv_prime);
    }

    // Runtime FNV-1a
    inline hash hash_runtime(const char* str)
    {
        hash value = fnv_offset_basis;
        while (*str)
        {
            value ^= static_cast<hash>(*str++);
            value *= fnv_prime;
        }
        return value;
    }

    // Runtime FNV-1a (lowercase, for wide strings)
    inline hash hash_runtime_lower(const wchar_t* str)
    {
        hash value = fnv_offset_basis;
        while (*str)
        {
            wchar_t c = *str++;
            if (c >= L'A' && c <= L'Z')
                c += 32;
            value ^= static_cast<hash>(c);
            value *= fnv_prime;
        }
        return value;
    }
}

#define FNV(str) (fnv::hash_const(str))
