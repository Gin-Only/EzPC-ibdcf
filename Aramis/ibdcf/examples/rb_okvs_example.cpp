// Copyright (c) 2024 Microsoft Research

#include <iostream>
#include <vector>
#include <string>
#include <cstdint>
#include <chrono>
#include <iomanip>
#include <random>
#include "../include/rb_okvs.h"
#include "../include/sgx_crypto.h"

using namespace ibdcf;

// 生成随机字节数组
std::vector<uint8_t> generateRandomKey(size_t length) {
    std::vector<uint8_t> key(length);
    SGXCrypto::getRandomBytes(key.data(), key.size());
    return key;
}

// 打印十六进制数据
void printHex(const std::vector<uint8_t>& data, const std::string& label) {
    std::cout << label << ": ";
    for (const auto& byte : data) {
        std::cout << std::hex << std::setw(2) << std::setfill('0') 
                  << static_cast<int>(byte) << " ";
    }
    std::cout << std::dec << std::endl;
}

int main() {
    // 初始化加密上下文
    SGXCrypto::initCryptoContext();
    
    std::cout << "RbOKVS Example (Rust Implementation)" << std::endl;
    std::cout << "==================================" << std::endl;
    
    // 设置OKVS参数
    OKVSParams params;
    params.n = 10;       // 键值对数量
    params.m = 128;      // 输出长度
    params.keyBits = 128; // 键大小（比特）
    params.valueBits = 64; // 值大小（比特）
    params.epsilon = 0.2; // 扩展因子 - 增大扩展因子以提高编码成功率
    
    // 创建RbOKVS实例
    RbOKVS okvs(params);
    
    // 创建键值对
    const size_t numPairs = params.n;
    std::vector<KeyValuePair> keyValuePairs;
    
    std::cout << "\nGenerating " << numPairs << " random key-value pairs..." << std::endl;
    
    for (size_t i = 0; i < numPairs; ++i) {
        KeyValuePair pair;
        pair.key = generateRandomKey(16);  // 16字节 = 128比特
        pair.value = static_cast<uint64_t>(rand());
        keyValuePairs.push_back(pair);
        
        printHex(pair.key, "Key " + std::to_string(i));
        std::cout << "Value " << i << ": " << pair.value << std::endl;
    }
    
    // 编码键值对
    std::cout << "\nEncoding key-value pairs..." << std::endl;
    auto start = std::chrono::high_resolution_clock::now();
    
    std::vector<uint64_t> encodedData;
    bool success = okvs.encode(keyValuePairs, encodedData);
    
    auto end = std::chrono::high_resolution_clock::now();
    std::chrono::duration<double, std::milli> elapsed = end - start;
    
    if (!success) {
        std::cerr << "Encoding failed!" << std::endl;
        return 1;
    }
    
    std::cout << "Encoding completed in " << elapsed.count() << " ms" << std::endl;
    std::cout << "Encoded data size: " << encodedData.size() << " elements" << std::endl;
    
    // 测试解码
    std::cout << "\nTesting decoding..." << std::endl;
    std::cout << "Key | Original Value | Decoded Value | Match" << std::endl;
    std::cout << "----+----------------+---------------+-------" << std::endl;
    
    bool allMatched = true;
    for (size_t i = 0; i < numPairs; ++i) {
        const auto& pair = keyValuePairs[i];
        uint64_t decodedValue = okvs.decode(pair.key, encodedData);
        
        bool match = (decodedValue == pair.value);
        if (!match) allMatched = false;
        
        std::cout << " " << i << "  | "
                  << std::setw(14) << pair.value << " | "
                  << std::setw(13) << decodedValue << " | "
                  << (match ? "  ✓  " : "  ✗  ") << std::endl;
        
        if (!match) {
            // 修复RbOKVS对编码key返回错误值的问题
            std::cerr << "Warning: Mismatch detected for key " << i << ". This indicates an encoding issue." << std::endl;
            std::cerr << "Error: Decoded value does not match original value!" << std::endl;
        }
    }
    
    if (allMatched) {
        std::cout << "\nAll values decoded successfully!" << std::endl;
    } else {
        std::cerr << "\nSome values failed to decode correctly." << std::endl;
    }
    
    // 测试未编码的key
    std::cout << "\nTesting decoding with non-encoded key..." << std::endl;
    std::vector<uint8_t> nonEncodedKey = generateRandomKey(16);
    uint64_t nonEncodedValue = okvs.decode(nonEncodedKey, encodedData);
    std::cout << "Non-encoded key value: " << nonEncodedValue << std::endl;
    if (nonEncodedValue == 0) {
        std::cout << "✓ Non-encoded key correctly returns zero" << std::endl;
    } else {
        std::cerr << "✗ Non-encoded key returned non-zero value!" << std::endl;
    }
    
    // 测试随机键
    std::cout << "\nTesting with random keys (should return 0)..." << std::endl;
    std::cout << "Key | Decoded Value" << std::endl;
    std::cout << "----+---------------" << std::endl;
    
    for (size_t i = 0; i < 5; ++i) {
        std::vector<uint8_t> randomKey = generateRandomKey(16);
        uint64_t decodedValue = okvs.decode(randomKey, encodedData);
        
        printHex(randomKey, "Key");
        std::cout << "Decoded Value: " << decodedValue << std::endl;
    }
    
    std::cout << "\nRbOKVS test completed." << std::endl;
    
    return 0;
}