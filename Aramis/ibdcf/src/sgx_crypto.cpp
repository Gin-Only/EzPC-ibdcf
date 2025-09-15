// Copyright (c) 2024 Microsoft Research

#include "../include/sgx_crypto.h"
#include <cstring>

namespace ibdcf {

// 静态成员初始化
#ifdef USE_SGX
sgx_aes_state_handle_t SGXCrypto::aesHandle_ = nullptr;
#else
AES_KEY SGXCrypto::aesKey_;
AESBlock SGXCrypto::fixedKey_ = {0};
bool SGXCrypto::isInitialized_ = false;
#endif

// 初始化加密上下文
bool SGXCrypto::initCryptoContext() {
#ifdef USE_SGX
    // 在SGX环境中初始化AES上下文
    sgx_status_t status = sgx_aes_ctr_init(fixedKey_.data(), 128, &aesHandle_);
    return status == SGX_SUCCESS;
#else
    // 在非SGX环境中使用OpenSSL
    if (!isInitialized_) {
        // 生成固定密钥
        RAND_bytes(fixedKey_.data(), fixedKey_.size());
        AES_set_encrypt_key(fixedKey_.data(), 128, &aesKey_);
        isInitialized_ = true;
    }
    return true;
#endif
}

// 释放加密上下文
void SGXCrypto::cleanupCryptoContext() {
#ifdef USE_SGX
    if (aesHandle_) {
        sgx_aes_ctr_close(aesHandle_);
        aesHandle_ = nullptr;
    }
#else
    // OpenSSL不需要显式清理
    isInitialized_ = false;
#endif
}

// AES-ECB加密
bool SGXCrypto::aesEcbEncrypt(const AESBlock& key, const AESBlock& plaintext, AESBlock& ciphertext) {
#ifdef USE_SGX
    sgx_status_t status = sgx_rijndael128_ecb_encrypt(
        reinterpret_cast<const sgx_aes_gcm_128bit_key_t*>(key.data()),
        const_cast<uint8_t*>(plaintext.data()),
        plaintext.size(),
        ciphertext.data());
    return status == SGX_SUCCESS;
#else
    // 使用OpenSSL 3.0兼容的API
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (!ctx) return false;
    
    int outlen = 0;
    bool success = false;
    
    if (EVP_EncryptInit_ex(ctx, EVP_aes_128_ecb(), NULL, key.data(), NULL) &&
        EVP_CIPHER_CTX_set_padding(ctx, 0) &&
        EVP_EncryptUpdate(ctx, ciphertext.data(), &outlen, plaintext.data(), plaintext.size()) &&
        EVP_EncryptFinal_ex(ctx, ciphertext.data() + outlen, &outlen)) {
        success = true;
    }
    
    EVP_CIPHER_CTX_free(ctx);
    return success;
#endif
}

// 生成随机字节
bool SGXCrypto::getRandomBytes(uint8_t* buffer, size_t size) {
#ifdef USE_SGX
    sgx_status_t status = sgx_read_rand(buffer, size);
    return status == SGX_SUCCESS;
#else
    return RAND_bytes(buffer, size) == 1;
#endif
}

// 生成随机AES块
AESBlock SGXCrypto::getRandomBlock() {
    AESBlock block;
    getRandomBytes(block.data(), block.size());
    return block;
}

// SHA-256哈希函数
std::array<uint8_t, 32> SGXCrypto::sha256(const uint8_t* data, size_t length) {
    std::array<uint8_t, 32> hash;
    
#ifdef USE_SGX
    sgx_sha256_hash_t sgxHash;
    sgx_status_t status = sgx_sha256_msg(data, length, &sgxHash);
    if (status == SGX_SUCCESS) {
        std::memcpy(hash.data(), sgxHash, hash.size());
    } else {
        std::memset(hash.data(), 0, hash.size());
    }
#else
    SHA256_CTX sha256;
    SHA256_Init(&sha256);
    SHA256_Update(&sha256, data, length);
    SHA256_Final(hash.data(), &sha256);
#endif
    
    return hash;
}

// 伪随机生成器（PRG）
void SGXCrypto::prg(const AESBlock& seed, uint8_t* output, size_t outputLength) {
    // 使用AES-CTR模式作为PRG
    AESBlock counter = {0};
    AESBlock block;
    
    for (size_t i = 0; i < outputLength; i += 16) {
        // 加密计数器
        aesEcbEncrypt(seed, counter, block);
        
        // 复制到输出
        size_t copySize = std::min(size_t(16), outputLength - i);
        std::memcpy(output + i, block.data(), copySize);
        
        // 增加计数器
        for (int j = 15; j >= 0; --j) {
            if (++counter[j] != 0) break;
        }
    }
}

// 固定密钥AES（用于PRG）
AESBlock SGXCrypto::fixedKeyAES(const AESBlock& input) {
    AESBlock output;
    
#ifdef USE_SGX
    if (!aesHandle_) {
        initCryptoContext();
    }
    
    sgx_status_t status = sgx_rijndael128_ecb_encrypt(
        reinterpret_cast<const sgx_aes_gcm_128bit_key_t*>(fixedKey_.data()),
        const_cast<uint8_t*>(input.data()),
        input.size(),
        output.data());
    
    if (status != SGX_SUCCESS) {
        std::memset(output.data(), 0, output.size());
    }
#else
    if (!isInitialized_) {
        initCryptoContext();
    }
    
    // 使用OpenSSL 3.0兼容的API
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (!ctx) {
        std::memset(output.data(), 0, output.size());
        return output;
    }
    
    int outlen = 0;
    
    if (EVP_EncryptInit_ex(ctx, EVP_aes_128_ecb(), NULL, fixedKey_.data(), NULL) &&
        EVP_CIPHER_CTX_set_padding(ctx, 0) &&
        EVP_EncryptUpdate(ctx, output.data(), &outlen, input.data(), input.size()) &&
        EVP_EncryptFinal_ex(ctx, output.data() + outlen, &outlen)) {
        // 成功加密
    } else {
        std::memset(output.data(), 0, output.size());
    }
    
    EVP_CIPHER_CTX_free(ctx);
#endif
    
    return output;
}

} // namespace ibdcf