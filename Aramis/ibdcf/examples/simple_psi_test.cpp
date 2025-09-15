#include "../include/ibdcf.h"
#include "../include/sgx_crypto.h"
#include <iostream>
#include <vector>
#include <chrono>
#include <iomanip>

using namespace std;
using namespace ibdcf;

int main() {
    cout << "===== 简化的ibDCF测试 =====" << endl;
    
    // 初始化加密上下文
    if (!ibdcf::SGXCrypto::initCryptoContext()) {
        cerr << "初始化加密上下文失败" << endl;
        return 1;
    }
    
    // 设置ibDCF参数
    ibDCFParams params;
    params.n = 32;
    params.m = 1;
    params.u = 32;  // 上界参数
    params.d = 4;   // 维度参数
    params.t = 2;   // 阈值参数
    params.a = 40; // 区间下界
    params.b = 60; // 区间上界
    params.N = 2;   // 密钥数量
    
    cout << "测试区间: [" << params.a << ", " << params.b << "]" << endl;
    
    // 生成密钥
    ibDCFKey keys[2];
    auto start = chrono::high_resolution_clock::now();
    
    // 为两方生成不同的密钥，传入不同的role参数
    bool key_gen_success = generateIbDCFKeys(params, keys, 0, 1);
    
    auto end = chrono::high_resolution_clock::now();
    
    if (!key_gen_success) {
        cerr << "生成ibDCF密钥失败" << endl;
        return 1;
    }
    
    double key_gen_time = chrono::duration_cast<chrono::microseconds>(end - start).count() / 1000.0;
    cout << "密钥生成耗时: " << key_gen_time << " ms" << endl;
    
    // 测试值
    vector<uint32_t> test_values = {30, 40, 50, 60, 70};
    
    cout << "\n测试ibDCF评估:" << endl;
    cout << "------------------------" << endl;
    cout << "输入值 | Party 0 | Party 1 | XOR结果 | 预期结果" << endl;
    cout << "------+----------+----------+------------+---------" << endl;
    
    for (uint32_t value : test_values) {
        // 评估两方的ibDCF
        uint8_t result0 = evaluateIbDCF(keys[0], value);
        uint8_t result1 = evaluateIbDCF(keys[1], value);
        uint8_t combined = result0 ^ result1;
        
        // 计算预期结果（区间测试）
        bool expected = (value >= params.a && value <= params.b);
        
        cout << setw(5) << value << " | "
             << setw(8) << static_cast<int>(result0) << " | "
             << setw(8) << static_cast<int>(result1) << " | "
             << setw(10) << static_cast<int>(combined) << " | "
             << setw(8) << (expected ? "1" : "0") << endl;
    }
    
    // 清理加密上下文
    ibdcf::SGXCrypto::cleanupCryptoContext();
    
    return 0;
}