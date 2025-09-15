// Copyright (c) 2024 Microsoft Research

#include <iostream>
#include <vector>
#include <cstdint>
#include <chrono>
#include <iomanip>
#include "../include/ibdcf.h"
#include "../include/sgx_crypto.h"

using namespace ibdcf;

// 打印二进制数据的辅助函数
void printHex(const uint8_t* data, size_t len) {
    for (size_t i = 0; i < len; ++i) {
        std::cout << std::hex << std::setw(2) << std::setfill('0') 
                  << static_cast<int>(data[i]) << " ";
        if ((i + 1) % 16 == 0) std::cout << std::endl;
    }
    std::cout << std::dec << std::endl;
}

int main() {
    // 初始化加密上下文
    SGXCrypto::initCryptoContext();
    
    std::cout << "ibDCF Example" << std::endl;
    std::cout << "============="<< std::endl;
    
    // 设置ibDCF参数
    ibDCFParams params;
    params.n = 32;  // 输入位数
    params.m = 1;   // 输出位数
    params.a = 2;   // 区间下界
    params.b = 8;   // 区间上界
    params.u = 32;  // 上界参数
    params.d = 4;   // 维度参数
    params.t = 2;   // 阈值参数
    params.N = 2;   // 密钥数量
    
    std::cout << "Parameters:" << std::endl;
    std::cout << "  Input bits (n): " << params.n << std::endl;
    std::cout << "  Output bits (m): " << params.m << std::endl;
    std::cout << "  Interval: [" << params.a << ", " << params.b << "]" << std::endl;
    
    // 生成ibDCF密钥
    std::cout << "\nGenerating ibDCF keys..." << std::endl;
    auto start = std::chrono::high_resolution_clock::now();
    
    ibDCFKey keys[2];
    // 为两方生成不同的密钥，传入不同的role参数
    if (!generateIbDCFKeys(params, keys, 0, 1)) {
        std::cerr << "Failed to generate ibDCF keys" << std::endl;
        return 1;
    }
    
    auto end = std::chrono::high_resolution_clock::now();
    std::chrono::duration<double, std::milli> elapsed = end - start;
    std::cout << "Key generation completed in " << elapsed.count() << " ms" << std::endl;
    
    // 测试不同输入值的ibDCF评估
    std::vector<uint32_t> testValues = {1, 2, 4, 8, 10};
    
    std::cout << "\nTesting ibDCF evaluation:" << std::endl;
    std::cout << "------------------------" << std::endl;
    std::cout << "Input | Party 0 | Party 1 | XOR Result | Expected" << std::endl;
    std::cout << "------+----------+----------+------------+---------" << std::endl;
    
    for (uint32_t x : testValues) {
        // 评估两方的ibDCF
        uint8_t result0 = evaluateIbDCF(keys[0], x);
        uint8_t result1 = evaluateIbDCF(keys[1], x);
        uint8_t combined = result0 ^ result1;
        
        // 计算预期结果（区间测试）
        bool expected = (x >= params.a && x <= params.b);
        
        std::cout << std::setw(5) << x << " | "
                  << std::setw(8) << static_cast<int>(result0) << " | "
                  << std::setw(8) << static_cast<int>(result1) << " | "
                  << std::setw(10) << static_cast<int>(combined) << " | "
                  << std::setw(8) << (expected ? "1" : "0") << std::endl;
    }
    
    // 清理加密上下文
    SGXCrypto::cleanupCryptoContext();
    
    return 0;
}