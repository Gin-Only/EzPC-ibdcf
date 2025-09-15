// Copyright (c) 2024 Microsoft Research

#ifndef IBDCF_SGX_CRYPTO_H
#define IBDCF_SGX_CRYPTO_H

#include <cstdint>
#include <vector>
#include <array>
#include <string>

// SGX相关头文件（在SGX环境中需要替换为实际的SGX头文件）
#ifdef USE_SGX
#include "sgx_tcrypto.h"
#include "sgx_trts.h"
#else
// 非SGX环境使用OpenSSL
#include <openssl/evp.h>
#include <openssl/aes.h>
#include <openssl/rand.h>
#include <openssl/sha.h>
#endif

namespace ibdcf {

// AES块定义
using AESBlock = std::array<uint8_t, 16>;

// SGX加密工具类
class SGXCrypto {
public:
    // 初始化加密上下文
    static bool initCryptoContext();
    
    // 释放加密上下文
    static void cleanupCryptoContext();
    
    // AES-ECB加密
    static bool aesEcbEncrypt(const AESBlock& key, const AESBlock& plaintext, AESBlock& ciphertext);
    
    // 生成随机字节
    static bool getRandomBytes(uint8_t* buffer, size_t size);
    
    // 生成随机AES块
    static AESBlock getRandomBlock();
    
    // SHA-256哈希函数
    static std::array<uint8_t, 32> sha256(const uint8_t* data, size_t length);
    
    // 伪随机生成器（PRG）
    static void prg(const AESBlock& seed, uint8_t* output, size_t outputLength);
    
    // 固定密钥AES（用于PRG）
    static AESBlock fixedKeyAES(const AESBlock& input);

private:
#ifdef USE_SGX
    // SGX加密上下文
    static sgx_aes_state_handle_t aesHandle_;
#else
    // OpenSSL加密上下文
    static AES_KEY aesKey_;
    static AESBlock fixedKey_;
    static bool isInitialized_;
#endif
};

} // namespace ibdcf

#endif // IBDCF_SGX_CRYPTO_H