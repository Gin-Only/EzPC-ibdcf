#include "../include/structured_psi.h"
#include "../include/ibdcf.h"
#include <iostream>
#include <vector>
#include <chrono>
#include <random>
#include <iomanip>

using namespace structured_psi;
using namespace std;

// 辅助函数：生成随机点
vector<SpatialPoint> generateRandomPoints(size_t count, uint32_t dimensions, 
                                         uint32_t min_val, uint32_t max_val) {
    vector<SpatialPoint> points;
    random_device rd;
    mt19937 gen(rd());
    uniform_int_distribution<uint32_t> dist(min_val, max_val);
    
    for (size_t i = 0; i < count; i++) {
        SpatialPoint point;
        point.coordinates.resize(dimensions);
        for (uint32_t j = 0; j < dimensions; j++) {
            point.coordinates[j] = dist(gen);
        }
        points.push_back(point);
    }
    
    return points;
}

// 辅助函数：打印点
void printPoint(const SpatialPoint& point) {
    cout << "(";
    for (size_t i = 0; i < point.coordinates.size(); i++) {
        cout << point.coordinates[i];
        if (i < point.coordinates.size() - 1) {
            cout << ", ";
        }
    }
    cout << ")";
}

// 测试空间网格哈希功能
void testSpatialGridHashing() {
    cout << "\n===== 测试空间网格哈希 =====\n" << endl;
    
    // 创建2D网格
    SpatialGrid grid;
    grid.dimensions = 2;
    grid.grid_size = 10;
    grid.min_bounds = {0, 0};
    grid.max_bounds = {100, 100};
    
    // 创建测试点
    vector<SpatialPoint> test_points = {
        {{0, 0}},    // 左下角
        {{100, 100}}, // 右上角
        {{50, 50}},  // 中心
        {{25, 75}},  // 第一象限
        {{75, 25}}   // 第四象限
    };
    
    // 计算并打印哈希值
    cout << "点坐标 -> 区域ID:" << endl;
    for (const auto& point : test_points) {
        uint32_t region_id = spatialHash(point, grid);
        cout << "  ";
        printPoint(point);
        cout << " -> " << region_id << endl;
    }
}

// 测试前缀匹配功能
void testPrefixMatching() {
    cout << "\n===== 测试前缀匹配 =====\n" << endl;
    
    // 测试前缀
    uint32_t prefix_length = 8; // 使用8位前缀
    vector<uint32_t> prefixes = {
        0x80000000, // 1000...
        0x40000000, // 0100...
        0xC0000000  // 1100...
    };
    
    // 测试值
    vector<uint32_t> test_values = {
        0x80123456, // 应匹配第一个前缀
        0x40ABCDEF, // 应匹配第二个前缀
        0xC0567890, // 应匹配第三个前缀
        0x20FEDCBA  // 不应匹配任何前缀
    };
    
    // 测试匹配
    cout << "值 -> 匹配前缀:" << endl;
    for (uint32_t value : test_values) {
        cout << "  0x" << hex << setw(8) << setfill('0') << value << " -> ";
        bool matched = false;
        
        for (uint32_t prefix : prefixes) {
            if (matchPrefix(value, prefix, prefix_length)) {
                cout << "匹配 0x" << hex << setw(8) << setfill('0') << prefix << endl;
                matched = true;
                break;
            }
        }
        
        if (!matched) {
            cout << "无匹配" << endl;
        }
    }
    cout << dec; // 恢复十进制输出
}

// 测试结构化PSI完整流程
void testStructuredPSI() {
    cout << "\n===== 测试结构化PSI完整流程 =====\n" << endl;
    
    // 设置参数
    StructuredPSIParams params;
    params.use_spatial_grid = true;
    params.grid.dimensions = 2;
    params.grid.grid_size = 10;
    params.grid.min_bounds = {0, 0};
    params.grid.max_bounds = {100, 100};
    
    // 设置ibDCF参数
    params.ibdcf_params.n = 32;
    params.ibdcf_params.m = 1;
    params.ibdcf_params.u = 1;
    params.ibdcf_params.d = 1;
    params.ibdcf_params.t = 1;
    params.ibdcf_params.a = 40; // 区间下界
    params.ibdcf_params.b = 60; // 区间上界
    params.ibdcf_params.N = 1;
    
    // 初始化
    if (!initStructuredPSI(params)) {
        cerr << "初始化结构化PSI失败" << endl;
        return;
    }
    
    // 生成密钥
    StructuredPSIKey keys[2];
    if (!generateStructuredPSIKeys(params, keys, 0, 1)) {
        cerr << "生成结构化PSI密钥失败" << endl;
        return;
    }
    
    cout << "成功生成结构化PSI密钥，区域数量: " << keys[0].region_keys.size() << endl;
    
    // 生成测试点
    vector<SpatialPoint> test_points = generateRandomPoints(10, 2, 0, 100);
    
    // Party 0 评估
    vector<uint8_t> results_party0;
    cout << "\nParty 0 评估结果:" << endl;
    for (const auto& point : test_points) {
        uint8_t result = evaluateStructuredPSI(keys[0], point);
        results_party0.push_back(result);
        
        cout << "  ";
        printPoint(point);
        cout << " -> " << (int)result;
        
        // 检查点是否在区间内
        bool in_range = (point.coordinates[0] >= params.ibdcf_params.a && 
                         point.coordinates[0] <= params.ibdcf_params.b);
        cout << " (实际应为: " << (in_range ? "1" : "0") << ")" << endl;
    }
    
    // Party 1 评估
    vector<uint8_t> results_party1;
    cout << "\nParty 1 评估结果:" << endl;
    for (const auto& point : test_points) {
        uint8_t result = evaluateStructuredPSI(keys[1], point);
        results_party1.push_back(result);
        
        cout << "  ";
        printPoint(point);
        cout << " -> " << (int)result << endl;
    }
    
    // 合并结果（XOR）
    cout << "\n合并结果 (XOR):" << endl;
    for (size_t i = 0; i < test_points.size(); i++) {
        uint8_t combined = results_party0[i] ^ results_party1[i];
        
        cout << "  ";
        printPoint(test_points[i]);
        cout << " -> " << (int)combined;
        
        // 检查点是否在区间内
        bool in_range = (test_points[i].coordinates[0] >= params.ibdcf_params.a && 
                         test_points[i].coordinates[0] <= params.ibdcf_params.b);
        cout << " (实际应为: " << (in_range ? "1" : "0") << ")" << endl;
    }
    
    // 测试OKVS编码
    uint64_t* encoded_data = nullptr;
    size_t encoded_size = 0;
    
    cout << "\n测试OKVS编码..." << endl;
    auto start = chrono::high_resolution_clock::now();
    bool encode_success = encodeStructuredPSIResults(test_points, results_party0, &encoded_data, &encoded_size);
    auto end = chrono::high_resolution_clock::now();
    
    if (encode_success) {
        cout << "OKVS编码成功，编码大小: " << encoded_size << " 字节" << endl;
        cout << "编码耗时: " << chrono::duration_cast<chrono::microseconds>(end - start).count() / 1000.0 << " ms" << endl;
        
        // 测试OKVS解码
        vector<uint8_t> decoded_results;
        start = chrono::high_resolution_clock::now();
        bool decode_success = decodeStructuredPSIResults(encoded_data, encoded_size, test_points, &decoded_results);
        end = chrono::high_resolution_clock::now();
        
        if (decode_success) {
            cout << "OKVS解码成功" << endl;
            cout << "解码耗时: " << chrono::duration_cast<chrono::microseconds>(end - start).count() / 1000.0 << " ms" << endl;
            
            // 验证解码结果
            bool all_correct = true;
            for (size_t i = 0; i < results_party0.size(); i++) {
                if (results_party0[i] != decoded_results[i]) {
                    all_correct = false;
                    cout << "解码结果不匹配，索引: " << i << endl;
                }
            }
            
            if (all_correct) {
                cout << "所有解码结果与原始结果匹配" << endl;
            }
        } else {
            cerr << "OKVS解码失败" << endl;
        }
        
        // 释放编码数据
        free(encoded_data);
    } else {
        cerr << "OKVS编码失败" << endl;
    }
}

// 性能测试
void performanceTest() {
    cout << "\n===== 性能测试 =====\n" << endl;
    
    // 测试参数
    vector<size_t> point_counts = {10, 100, 1000};
    
    // 设置参数
    StructuredPSIParams params;
    params.use_spatial_grid = true;
    params.grid.dimensions = 2;
    params.grid.grid_size = 10;
    params.grid.min_bounds = {0, 0};
    params.grid.max_bounds = {100, 100};
    
    // 设置ibDCF参数
    params.ibdcf_params.n = 32;
    params.ibdcf_params.m = 1;
    params.ibdcf_params.u = 1;
    params.ibdcf_params.d = 1;
    params.ibdcf_params.t = 1;
    params.ibdcf_params.a = 40;
    params.ibdcf_params.b = 60;
    params.ibdcf_params.N = 1;
    
    // 初始化
    if (!initStructuredPSI(params)) {
        cerr << "初始化结构化PSI失败" << endl;
        return;
    }
    
    // 生成密钥
    StructuredPSIKey keys[2];
    auto start = chrono::high_resolution_clock::now();
    bool key_gen_success = generateStructuredPSIKeys(params, keys, 0, 1);
    auto end = chrono::high_resolution_clock::now();
    
    if (!key_gen_success) {
        cerr << "生成结构化PSI密钥失败" << endl;
        return;
    }
    
    double key_gen_time = chrono::duration_cast<chrono::microseconds>(end - start).count() / 1000.0;
    cout << "密钥生成耗时: " << key_gen_time << " ms" << endl;
    
    // 对不同数量的点进行测试
    for (size_t count : point_counts) {
        cout << "\n测试 " << count << " 个点:" << endl;
        
        // 生成随机点
        vector<SpatialPoint> points = generateRandomPoints(count, 2, 0, 100);
        
        // 测试评估性能
        start = chrono::high_resolution_clock::now();
        vector<uint8_t> results;
        for (const auto& point : points) {
            results.push_back(evaluateStructuredPSI(keys[0], point));
        }
        end = chrono::high_resolution_clock::now();
        
        double eval_time = chrono::duration_cast<chrono::microseconds>(end - start).count() / 1000.0;
        cout << "评估耗时: " << eval_time << " ms (" << eval_time / count << " ms/点)" << endl;
        
        // 测试OKVS编码性能
        uint64_t* encoded_data = nullptr;
        size_t encoded_size = 0;
        
        start = chrono::high_resolution_clock::now();
        bool encode_success = encodeStructuredPSIResults(points, results, &encoded_data, &encoded_size);
        end = chrono::high_resolution_clock::now();
        
        if (encode_success) {
            double encode_time = chrono::duration_cast<chrono::microseconds>(end - start).count() / 1000.0;
            cout << "OKVS编码耗时: " << encode_time << " ms (" << encode_time / count << " ms/点)" << endl;
            cout << "编码大小: " << encoded_size << " 字节 (" << (double)encoded_size / count << " 字节/点)" << endl;
            
            // 测试OKVS解码性能
            vector<uint8_t> decoded_results;
            start = chrono::high_resolution_clock::now();
            bool decode_success = decodeStructuredPSIResults(encoded_data, encoded_size, points, &decoded_results);
            end = chrono::high_resolution_clock::now();
            
            if (decode_success) {
                double decode_time = chrono::duration_cast<chrono::microseconds>(end - start).count() / 1000.0;
                cout << "OKVS解码耗时: " << decode_time << " ms (" << decode_time / count << " ms/点)" << endl;
            }
            
            // 释放编码数据
            free(encoded_data);
        }
    }
}

int main() {
    cout << "===== 结构化PSI测试 =====" << endl;
    
    // 测试空间网格哈希
    testSpatialGridHashing();
    
    // 测试前缀匹配
    testPrefixMatching();
    
    // 测试结构化PSI完整流程
    testStructuredPSI();
    
    // 性能测试
    performanceTest();
    
    return 0;
}