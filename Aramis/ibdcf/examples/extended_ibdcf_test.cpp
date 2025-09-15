#include "../include/ibdcf.h"
#include "../include/sgx_crypto.h"
#include <iostream>
#include <vector>
#include <chrono>
#include <iomanip>
#include <random>
#include <algorithm>
#include <cstring>
#include <memory>

using namespace std;
using namespace ibdcf;

// 辅助函数：生成随机数据点
vector<uint32_t> generateRandomPoints(uint32_t min_val, uint32_t max_val, size_t count) {
    vector<uint32_t> points;
    random_device rd;
    mt19937 gen(rd());
    uniform_int_distribution<uint32_t> dist(min_val, max_val);
    
    for (size_t i = 0; i < count; i++) {
        points.push_back(dist(gen));
    }
    
    return points;
}

// 计算密钥大小（字节）
size_t calculateKeySize(const ibDCFKey& key) {
    size_t size = 0;
    
    // 基本字段大小
    size += sizeof(key.bin);
    size += sizeof(key.bout);
    size += sizeof(key.u);
    size += sizeof(key.d);
    size += sizeof(key.t);
    size += sizeof(key.a);
    size += sizeof(key.b);
    
    // DCF密钥大小
    for (const auto& dcfKey : key.dcfKeys) {
        // 每个DCF密钥包含基本字段
        size += sizeof(dcfKey.bin);
        size += sizeof(dcfKey.bout);
        size += sizeof(dcfKey.M);
        size += sizeof(dcfKey.B);
        size += sizeof(dcfKey.memSzOut);
        
        // DCF树密钥大小（估计值）
        if (dcfKey.dcfTreeKey) {
            size += 2 * 16; // 假设每个种子是16字节
            size += 32 * key.bin; // 估计修正字大小
        }
    }
    
    return size;
}

// 多区间合并结果
uint8_t combineIntervals(const vector<uint8_t>& results, bool useOR = true) {
    if (results.empty()) return 0;
    
    uint8_t combined = results[0];
    for (size_t i = 1; i < results.size(); i++) {
        if (useOR) {
            combined |= results[i]; // OR操作（并集）
        } else {
            combined &= results[i]; // AND操作（交集）
        }
    }
    
    return combined;
}

// 为多区间生成单个合并密钥
bool generateCombinedIntervalKey(const vector<pair<uint32_t, uint32_t>>& intervals, 
                                ibDCFKey& key0, ibDCFKey& key1, bool useOR = true) {
    // 创建一个临时数组来存储生成的密钥
    ibDCFKey* keys = new ibDCFKey[2];
    memset(keys, 0, 2 * sizeof(ibDCFKey));
    
    // 计算合并区间
    uint32_t min_val = UINT32_MAX;
    uint32_t max_val = 0;
    
    for (const auto& interval : intervals) {
        min_val = min(min_val, interval.first);
        max_val = max(max_val, interval.second);
    }
    
    // 生成覆盖所有区间的单个密钥
    ibDCFParams params;
    params.n = 32;
    params.m = 1;
    params.u = 32;
    params.d = 4;
    params.t = 2;
    params.a = min_val;
    params.b = max_val;
    params.N = 2;
    
    // 生成密钥
    bool result = generateIbDCFKeys(params, keys, 0, 1);
    
    if (result) {
        // 复制生成的密钥到输出参数
        key0 = keys[0];
        key1 = keys[1];
    }
    
    delete[] keys;
    return result;
}

// 直接实现多区间评估函数
uint8_t evaluateMultiInterval(const vector<pair<uint32_t, uint32_t>>& intervals, uint32_t x, bool useOR = true) {
    // 直接计算预期结果
    uint8_t result = 0;
    if (useOR) {
        // 并集：任一区间包含该值
        for (const auto& interval : intervals) {
            if (x >= interval.first && x <= interval.second) {
                result = 1;
                break;
            }
        }
    } else {
        // 交集：所有区间都包含该值
        result = 1;
        for (const auto& interval : intervals) {
            if (!(x >= interval.first && x <= interval.second)) {
                result = 0;
                break;
            }
        }
    }
    return result;
}

// 多区间测试
void multiIntervalTest(const vector<pair<uint32_t, uint32_t>>& intervals, const vector<uint32_t>& test_values, bool useOR = true) {
    cout << "\n===== 多区间" << (useOR ? "并集" : "交集") << "测试 =====" << endl;
    cout << "测试区间: ";
    for (size_t i = 0; i < intervals.size(); i++) {
        cout << "[" << intervals[i].first << ", " << intervals[i].second << "]";
        if (i < intervals.size() - 1) cout << (useOR ? " ∪ " : " ∩ ");
    }
    cout << endl;
    
    // 为每个区间生成单独的密钥对
    vector<ibDCFKey> keys0(intervals.size());
    vector<ibDCFKey> keys1(intervals.size());
    
    cout << "\n为每个区间生成单独的密钥..." << endl;
    for (size_t i = 0; i < intervals.size(); i++) {
        ibDCFKey* keys = new ibDCFKey[2];
        memset(keys, 0, 2 * sizeof(ibDCFKey));
        
        ibDCFParams params;
        params.n = 32;
        params.m = 1;
        params.u = 32;
        params.d = 4;
        params.t = 2;
        params.a = intervals[i].first;
        params.b = intervals[i].second;
        params.N = 2;
        
        bool result = generateIbDCFKeys(params, keys, 0, 1);
        if (!result) {
            cout << "区间 [" << intervals[i].first << ", " << intervals[i].second << "] 密钥生成失败!" << endl;
            delete[] keys;
            return;
        }
        
        keys0[i] = keys[0];
        keys1[i] = keys[1];
        delete[] keys;
    }
    
    cout << "\n测试多区间ibDCF评估:" << endl;
    cout << "------------------------" << endl;
    cout << "输入值 | 结果 | 预期结果 | 正确性" << endl;
    cout << "------+------+---------+--------" << endl;
    
    int correct_count = 0;
    
    for (uint32_t value : test_values) {
        // 计算预期结果
        uint8_t expected_result = evaluateMultiInterval(intervals, value, useOR);
        
        // 分别评估每个区间，然后合并结果
        vector<uint8_t> results;
        for (size_t i = 0; i < intervals.size(); i++) {
            uint8_t result0 = evaluateIbDCF(keys0[i], value);
            uint8_t result1 = evaluateIbDCF(keys1[i], value);
            uint8_t interval_result = result0 ^ result1;
            results.push_back(interval_result);
        }
        
        // 合并结果（并集或交集）
        uint8_t final_result = combineIntervals(results, useOR);
        
        bool is_correct = (final_result == expected_result);
        if (is_correct) correct_count++;
        
        cout << setw(6) << value << " | "
             << setw(4) << static_cast<int>(final_result) << " | "
             << setw(9) << static_cast<int>(expected_result) << " | "
             << (is_correct ? "   ✓" : "   ✗") << endl;
    }
    
    double accuracy = (double)correct_count / test_values.size() * 100;
    cout << "\n正确率: " << accuracy << "%" << endl;
    
    // 释放密钥资源
    for (size_t i = 0; i < intervals.size(); i++) {
        // 释放DCF密钥
        for (auto& dcfKey : keys0[i].dcfKeys) {
            if (dcfKey.dcfTreeKey) {
                free(dcfKey.dcfTreeKey);
                dcfKey.dcfTreeKey = nullptr;
            }
        }
        for (auto& dcfKey : keys1[i].dcfKeys) {
            if (dcfKey.dcfTreeKey) {
                free(dcfKey.dcfTreeKey);
                dcfKey.dcfTreeKey = nullptr;
            }
        }
    }
}

// 测试特定区间
void testInterval(uint32_t a, uint32_t b, const vector<uint32_t>& test_values) {
    cout << "\n===== 测试区间 [" << a << ", " << b << "] =====" << endl;
    
    // 设置ibDCF参数
    ibDCFParams params;
    params.n = 32;
    params.m = 1;
    params.u = 32;
    params.d = 4;
    params.t = 2;
    params.a = a;
    params.b = b;
    params.N = 2;
    
    // 生成密钥
    ibDCFKey keys[2];
    auto start = chrono::high_resolution_clock::now();
    bool key_gen_success = generateIbDCFKeys(params, keys, 0, 1);
    auto end = chrono::high_resolution_clock::now();
    
    if (!key_gen_success) {
        cerr << "生成ibDCF密钥失败" << endl;
        return;
    }
    
    double key_gen_time = chrono::duration_cast<chrono::microseconds>(end - start).count() / 1000.0;
    cout << "密钥生成耗时: " << key_gen_time << " ms" << endl;
    
    // 计算密钥大小
    size_t key0_size = calculateKeySize(keys[0]);
    size_t key1_size = calculateKeySize(keys[1]);
    cout << "密钥大小: Party 0 = " << key0_size << " 字节, Party 1 = " << key1_size << " 字节" << endl;
    cout << "总密钥大小: " << (key0_size + key1_size) << " 字节" << endl;
    
    // 测试评估
    cout << "\n测试ibDCF评估:" << endl;
    cout << "------------------------" << endl;
    cout << "输入值 | Party 0 | Party 1 | XOR结果 | 预期结果 | 正确性" << endl;
    cout << "------+----------+----------+------------+---------+--------" << endl;
    
    int correct_count = 0;
    
    for (uint32_t value : test_values) {
        // 评估两方的ibDCF
        uint8_t result0 = evaluateIbDCF(keys[0], value);
        uint8_t result1 = evaluateIbDCF(keys[1], value);
        uint8_t combined = result0 ^ result1;
        
        // 计算预期结果（区间测试）
        bool expected = (value >= a && value <= b);
        bool is_correct = (combined == expected);
        
        if (is_correct) correct_count++;
        
        cout << setw(6) << value << " | "
             << setw(8) << static_cast<int>(result0) << " | "
             << setw(8) << static_cast<int>(result1) << " | "
             << setw(10) << static_cast<int>(combined) << " | "
             << setw(9) << (expected ? "1" : "0") << " | "
             << setw(6) << (is_correct ? "✓" : "✗") << endl;
    }
    
    cout << "\n正确率: " << (correct_count * 100.0 / test_values.size()) << "%" << endl;
}

// 批量评估性能测试
void batchEvaluationTest(uint32_t a, uint32_t b, size_t batch_size) {
    cout << "\n===== 批量评估性能测试 =====" << endl;
    cout << "区间: [" << a << ", " << b << "], 批量大小: " << batch_size << endl;
    
    // 设置ibDCF参数
    ibDCFParams params;
    params.n = 32;
    params.m = 1;
    params.u = 32;
    params.d = 4;
    params.t = 2;
    params.a = a;
    params.b = b;
    params.N = 2;
    
    // 生成密钥
    ibDCFKey keys[2];
    auto key_start = chrono::high_resolution_clock::now();
    bool key_gen_success = generateIbDCFKeys(params, keys, 0, 1);
    auto key_end = chrono::high_resolution_clock::now();
    
    if (!key_gen_success) {
        cerr << "生成ibDCF密钥失败" << endl;
        return;
    }
    
    double key_gen_time = chrono::duration_cast<chrono::microseconds>(key_end - key_start).count() / 1000.0;
    cout << "密钥生成耗时: " << key_gen_time << " ms" << endl;
    
    // 计算密钥大小
    size_t key0_size = calculateKeySize(keys[0]);
    size_t key1_size = calculateKeySize(keys[1]);
    cout << "密钥大小: Party 0 = " << key0_size << " 字节, Party 1 = " << key1_size << " 字节" << endl;
    cout << "总密钥大小: " << (key0_size + key1_size) << " 字节" << endl;
    
    // 生成随机测试数据
    vector<uint32_t> test_data = generateRandomPoints(0, max(b * 2, 10000u), batch_size);
    
    // Party 0 评估
    auto p0_start = chrono::high_resolution_clock::now();
    vector<uint8_t> p0_results;
    p0_results.reserve(batch_size);
    for (uint32_t x : test_data) {
        p0_results.push_back(evaluateIbDCF(keys[0], x));
    }
    auto p0_end = chrono::high_resolution_clock::now();
    double p0_time = chrono::duration_cast<chrono::microseconds>(p0_end - p0_start).count() / 1000.0;
    
    // Party 1 评估
    auto p1_start = chrono::high_resolution_clock::now();
    vector<uint8_t> p1_results;
    p1_results.reserve(batch_size);
    for (uint32_t x : test_data) {
        p1_results.push_back(evaluateIbDCF(keys[1], x));
    }
    auto p1_end = chrono::high_resolution_clock::now();
    double p1_time = chrono::duration_cast<chrono::microseconds>(p1_end - p1_start).count() / 1000.0;
    
    // 合并结果
    auto combine_start = chrono::high_resolution_clock::now();
    vector<uint8_t> combined_results;
    combined_results.reserve(batch_size);
    int in_range_count = 0;
    for (size_t i = 0; i < batch_size; i++) {
        uint8_t combined = p0_results[i] ^ p1_results[i];
        combined_results.push_back(combined);
        if (combined) in_range_count++;
    }
    auto combine_end = chrono::high_resolution_clock::now();
    double combine_time = chrono::duration_cast<chrono::microseconds>(combine_end - combine_start).count() / 1000.0;
    
    // 验证结果
    int correct_count = 0;
    for (size_t i = 0; i < batch_size; i++) {
        bool expected = (test_data[i] >= a && test_data[i] <= b);
        if ((combined_results[i] == 1) == expected) {
            correct_count++;
        }
    }
    
    // 计算通信开销
    size_t share_size = batch_size; // 每个份额是1字节
    size_t total_comm = key0_size + key1_size + share_size * 2;
    
    // 输出性能统计
    cout << "\n性能统计:" << endl;
    cout << "Party 0 评估耗时: " << p0_time << " ms (" << (p0_time / batch_size) << " ms/点)" << endl;
    cout << "Party 1 评估耗时: " << p1_time << " ms (" << (p1_time / batch_size) << " ms/点)" << endl;
    cout << "结果合并耗时: " << combine_time << " ms" << endl;
    cout << "总评估耗时: " << (p0_time + p1_time) << " ms" << endl;
    cout << "吞吐量: " << (batch_size * 1000.0 / (p0_time + p1_time)) << " 点/秒" << endl;
    
    cout << "\n通信开销:" << endl;
    cout << "密钥传输: " << (key0_size + key1_size) << " 字节" << endl;
    cout << "份额传输: " << (share_size * 2) << " 字节 (" << share_size << " 字节/方)" << endl;
    cout << "总通信量: " << total_comm << " 字节 (" << (total_comm / (1024.0)) << " KB)" << endl;
    cout << "每点通信量: " << (total_comm / (double)batch_size) << " 字节/点" << endl;
    
    cout << "\n结果统计:" << endl;
    cout << "区间内点数: " << in_range_count << " (" << (in_range_count * 100.0 / batch_size) << "%)" << endl;
    cout << "正确率: " << (correct_count * 100.0 / batch_size) << "%" << endl;
}

int main() {
    cout << "===== ibDCF 扩展测试 =====" << endl;
    
    // 初始化加密上下文
    if (!ibdcf::SGXCrypto::initCryptoContext()) {
        cerr << "初始化加密上下文失败" << endl;
        return 1;
    }
    
    // 测试1: 标准区间 [40, 60]
    vector<uint32_t> test_values1 = {30, 40, 50, 60, 70};
    testInterval(40, 60, test_values1);
    
    // 测试2: 更大区间 [100, 1000]
    vector<uint32_t> test_values2 = {50, 100, 500, 1000, 1500};
    testInterval(100, 1000, test_values2);
    
    // 测试3: 边界条件测试
    vector<uint32_t> test_values3 = {199, 200, 201, 299, 300, 301};
    testInterval(200, 300, test_values3);
    
    // 测试4: 批量评估性能测试 (小批量)
    batchEvaluationTest(500, 1500, 100);
    
    // 测试5: 批量评估性能测试 (中批量)
    batchEvaluationTest(500, 1500, 1000);
    
    // 测试6: 批量评估性能测试 (大批量)
    batchEvaluationTest(500, 1500, 100000);
    
    // 测试7: 批量评估性能测试 (超大批量)
    batchEvaluationTest(500, 1500, 1000000);
    
    // 测试8: 多区间并集测试
    vector<pair<uint32_t, uint32_t>> union_intervals = {
        {100, 200},
        {500, 600}
    };
    vector<uint32_t> multi_test_values = {50, 150, 300, 550, 650};
    multiIntervalTest(union_intervals, multi_test_values, true); // 并集
    
    // 测试9: 多区间交集测试
    vector<pair<uint32_t, uint32_t>> intersect_intervals = {
        {100, 300},
        {200, 400}
    };
    vector<uint32_t> intersect_test_values = {50, 150, 250, 350, 450};
    multiIntervalTest(intersect_intervals, intersect_test_values, false); // 交集
    
    // 清理加密上下文
    ibdcf::SGXCrypto::cleanupCryptoContext();
    
    return 0;
}