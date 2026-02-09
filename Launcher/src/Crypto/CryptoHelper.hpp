#pragma once
#include <cstdint>
#include <cstring>
#include <vector>
#include <stdexcept>

// monocypher (from shared/)
extern "C" {
#include "monocypher.h"
}

#include <bcrypt.h>
#pragma comment(lib, "bcrypt.lib")

namespace Crypto
{
    inline void RandomBytes(uint8_t* buf, size_t len)
    {
        BCryptGenRandom(nullptr, buf, static_cast<ULONG>(len), BCRYPT_USE_SYSTEM_PREFERRED_RNG);
    }

    struct KeyPair
    {
        uint8_t secret[32];
        uint8_t pub[32];
    };

    inline KeyPair GenerateX25519KeyPair()
    {
        KeyPair kp{};
        RandomBytes(kp.secret, 32);
        crypto_x25519_public_key(kp.pub, kp.secret);
        return kp;
    }

    inline void X25519SharedSecret(uint8_t shared[32], const uint8_t secret[32], const uint8_t their_pub[32])
    {
        crypto_x25519(shared, secret, their_pub);
    }

    // Key derivation using Blake2b-keyed (monocypher 4.x)
    inline void DeriveKeys(const uint8_t shared[32], const char* info,
                           uint8_t tx_key[32], uint8_t rx_key[32])
    {
        // Derive tx key: Blake2b(key=shared, message="info_tx")
        std::string tx_info = std::string(info) + "_tx";
        crypto_blake2b_keyed(tx_key, 32,
                             shared, 32,
                             reinterpret_cast<const uint8_t*>(tx_info.data()), tx_info.size());

        // Derive rx key: Blake2b(key=shared, message="info_rx")
        std::string rx_info = std::string(info) + "_rx";
        crypto_blake2b_keyed(rx_key, 32,
                             shared, 32,
                             reinterpret_cast<const uint8_t*>(rx_info.data()), rx_info.size());
    }

    // ChaCha20-Poly1305 AEAD encrypt
    // Returns: nonce(24) + ciphertext + tag(16)
    inline std::vector<uint8_t> Encrypt(const uint8_t key[32], const uint8_t* plaintext, size_t len, uint64_t counter)
    {
        uint8_t nonce[24] = {0};
        std::memcpy(nonce, &counter, sizeof(counter));

        std::vector<uint8_t> out(24 + len + 16);
        std::memcpy(out.data(), nonce, 24);

        uint8_t* cipher = out.data() + 24;
        uint8_t* tag    = out.data() + 24 + len;

        crypto_aead_lock(cipher, tag, key, nonce, nullptr, 0, plaintext, len);
        return out;
    }

    // ChaCha20-Poly1305 AEAD decrypt
    // Input: nonce(24) + ciphertext + tag(16)
    inline std::vector<uint8_t> Decrypt(const uint8_t key[32], const uint8_t* data, size_t total_len)
    {
        if (total_len < 24 + 16)
            return {};

        const uint8_t* nonce  = data;
        size_t cipher_len     = total_len - 24 - 16;
        const uint8_t* cipher = data + 24;
        const uint8_t* tag    = data + 24 + cipher_len;

        std::vector<uint8_t> plaintext(cipher_len);
        if (crypto_aead_unlock(plaintext.data(), tag, key, nonce, nullptr, 0, cipher, cipher_len) != 0)
            return {}; // authentication failed

        return plaintext;
    }
}
