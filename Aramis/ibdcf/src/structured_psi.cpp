// Copyright (c) 2024 Microsoft Research
// 
// Permission is hereby granted, free of charge, to any person obtaining a copy
// of this software and associated documentation files (the "Software"), to deal
// in the Software without restriction, including without limitation the rights
// to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
// copies of the Software, and to permit persons to whom the Software is
// furnished to do so, subject to the following conditions:
// The above copyright notice and this permission notice shall be included in all
// copies or substantial portions of the Software.
// THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
// IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
// FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
// AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
// LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
// OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
// SOFTWARE.

#include "../include/structured_psi.h"
#include "../include/sgx_crypto.h"
#include <iostream>
#include <cmath>
#include <algorithm>
#include <cassert>

namespace structured_psi {

using namespace std;

// 初始化结构化PSI
bool initStructuredPSI(const StructuredPSIParams& params) {
    // 初始化加密上下文
    SGXCrypto::initCryptoContext();
    
    // 验证参数
    if (params.use_spatial_grid) {
        // 验证空间网格参数
        if (params.grid.dimensions == 0 || params.grid.grid_size == 0) {
            std::cerr << "Invalid grid parameters" << std::endl;
            return false;
        }
        
        // 验证边界参数
        if (params.grid.min_bounds.size() != params.grid.dimensions || 
            params.grid.max_bounds.size() != params.grid.dimensions) {
            std::cerr << "Grid bounds dimensions mismatch" << std::endl;
            return false;
        }
        
        // 验证边界值
        for (size_t i = 0; i < params.grid.dimensions; i++) {
            if (params.grid.min_bounds[i] >= params.grid.max_bounds[i]) {
                std::cerr << "Invalid grid bounds: min >= max" << std::endl;
                return false;
            }
        }
    } else {
        // 验证前缀集合参数
        if (params.prefix_set.prefix_length == 0 || params.prefix_set.prefixes.empty()) {
            std::cerr << "Invalid prefix set parameters" << std::endl;
            return false;
        }
    }
    
    return true;
}

// 空间哈希函数 - 将点映射到区域ID
uint32_t spatialHash(const SpatialPoint& point, const SpatialGrid& grid) {
    // 验证点的维度与网格维度匹配
    if (point.coordinates.size() != grid.dimensions) {
        std::cerr << "Point dimensions mismatch with grid" << std::endl;
        return UINT32_MAX; // 返回无效值
    }
    
    uint32_t region_id = 0;
    uint32_t multiplier = 1;
    
    // 计算每个维度的网格索引，并组合成区域ID
    for (size_t i = 0; i < grid.dimensions; i++) {
        // 确保点在网格边界内
        uint32_t coord = std::max(grid.min_bounds[i], 
                                 std::min(point.coordinates[i], grid.max_bounds[i]));
        
        // 计算该维度的网格索引
        double range = static_cast<double>(grid.max_bounds[i] - grid.min_bounds[i]);
        double normalized = static_cast<double>(coord - grid.min_bounds[i]) / range;
        uint32_t index = static_cast<uint32_t>(normalized * grid.grid_size);
        
        // 限制索引在有效范围内
        index = std::min(index, grid.grid_size - 1);
        
        // 组合到区域ID中
        region_id += index * multiplier;
        multiplier *= grid.grid_size;
    }
    
    return region_id;
}

// 前缀匹配函数 - 检查值是否匹配前缀
bool matchPrefix(uint32_t value, uint32_t prefix, uint32_t prefix_length) {
    // 创建掩码，只保留前prefix_length位
    uint32_t mask = (1 << prefix_length) - 1;
    mask <<= (32 - prefix_length);
    
    // 应用掩码并比较
    uint32_t value_prefix = value & mask;
    uint32_t shifted_prefix = prefix << (32 - prefix_length);
    
    return value_prefix == shifted_prefix;
}

// 生成结构化PSI密钥
bool generateStructuredPSIKeys(const StructuredPSIParams& params, 
                              StructuredPSIKey* keys, 
                              int role0, 
                              int role1) {
    // 验证参数
    if (!keys) {
        std::cerr << "Invalid keys pointer" << std::endl;
        return false;
    }
    
    // 确定需要生成的区域数量
    size_t region_count = 0;
    std::vector<uint32_t> region_ids;
    
    if (params.use_spatial_grid) {
        // 计算网格总数
        region_count = static_cast<size_t>(std::pow(params.grid.grid_size, params.grid.dimensions));
        
        // 为每个区域生成ID
        for (size_t i = 0; i < region_count; i++) {
            region_ids.push_back(static_cast<uint32_t>(i));
        }
    } else {
        // 使用前缀集合
        region_count = params.prefix_set.prefixes.size();
        region_ids = params.prefix_set.prefixes;
    }
    
    // 为每个区域生成ibDCF密钥
    keys[0].region_keys.resize(region_count);
    keys[1].region_keys.resize(region_count);
    
    // 为每个区域生成密钥
    for (size_t i = 0; i < region_count; i++) {
        // 使用ibDCF参数生成密钥
        if (!ibdcf::generateIbDCFKeys(params.ibdcf_params, 
                                     &keys[0].region_keys[i], 
                                     &keys[1].region_keys[i], 
                                     role0, 
                                     role1)) {
            std::cerr << "Failed to generate ibDCF keys for region " << i << std::endl;
            return false;
        }
        
        // 添加到区域映射
        keys[0].region_map[region_ids[i]] = i;
        keys[1].region_map[region_ids[i]] = i;
    }
    
    return true;
}

// 评估结构化PSI - 对点进行评估
uint8_t evaluateStructuredPSI(const StructuredPSIKey& key, const SpatialPoint& point) {
    // 假设key中包含了必要的参数信息
    // 这里我们简化实现，直接使用点的第一个坐标作为查询值
    
    if (point.coordinates.empty()) {
        std::cerr << "Empty point coordinates" << std::endl;
        return 0;
    }
    
    uint32_t value = point.coordinates[0];
    
    // 遍历所有区域密钥，找到匹配的区域
    for (size_t i = 0; i < key.region_keys.size(); i++) {
        // 使用ibDCF评估
        uint8_t result = ibdcf::evaluateIbDCF(key.region_keys[i], value);
        if (result == 1) {
            return 1;
        }
    }
    
    return 0;
}
}

// 使用OKVS编码结构化PSI结果
bool encodeStructuredPSIResults(const std::vector<SpatialPoint>& points,
                               const std::vector<uint8_t>& results,
                               uint64_t** encoded_data,
                               size_t* encoded_size) {
    // 验证参数
    if (points.size() != results.size() || !encoded_data || !encoded_size) {
        std::cerr << "Invalid parameters for encoding" << std::endl;
        return false;
    }
    
    // 创建OKVS实例
    RbOkvsHandle* okvs = rb_okvs_new(points.size());
    if (!okvs) {
        std::cerr << "Failed to create OKVS instance" << std::endl;
        return false;
    }
    
    // 准备键值对
    std::vector<RbOkvsKeyValuePair> pairs(points.size());
    std::vector<std::vector<uint8_t>> serialized_points(points.size());
    
    for (size_t i = 0; i < points.size(); i++) {
        // 序列化点作为键
        serialized_points[i].resize(points[i].coordinates.size() * sizeof(uint32_t));
        memcpy(serialized_points[i].data(), points[i].coordinates.data(), serialized_points[i].size());
        
        // 设置键值对
        pairs[i].key = serialized_points[i].data();
        pairs[i].key_len = serialized_points[i].size();
        pairs[i].value = results[i];
    }
    
    // 编码
    int success = rb_okvs_encode(okvs, pairs.data(), pairs.size(), encoded_data, encoded_size);
    
    // 释放OKVS实例
    rb_okvs_free(okvs);
    
    return success != 0;
}

// 解码OKVS编码的结构化PSI结果
bool decodeStructuredPSIResults(const std::vector<SpatialPoint>& query_points, 
                                const uint64_t* encoded_data, 
                                size_t encoded_size,
                                std::vector<uint8_t>* results) {
    // 验证参数
    if (!encoded_data || encoded_size == 0 || !results) {
        std::cerr << "Invalid parameters for decoding" << std::endl;
        return false;
    }
    
    // 创建OKVS实例
    RbOkvsHandle* okvs = rb_okvs_new(query_points.size());
    if (!okvs) {
        std::cerr << "Failed to create OKVS instance" << std::endl;
        return false;
    }
    
    // 设置结果向量大小
    results->resize(query_points.size());
    
    // 对每个查询点进行解码
    for (size_t i = 0; i < query_points.size(); i++) {
        // 序列化点作为键
        std::vector<uint8_t> serialized_point(query_points[i].coordinates.size() * sizeof(uint32_t));
        memcpy(serialized_point.data(), query_points[i].coordinates.data(), serialized_point.size());
        
        // 解码
        uint64_t value = rb_okvs_decode(okvs, 
                                      serialized_point.data(), 
                                      serialized_point.size(), 
                                      encoded_data, 
                                      encoded_size);
        
        // 存储结果
        (*results)[i] = static_cast<uint8_t>(value);
    }
    
    // 释放OKVS实例
    rb_okvs_free(okvs);
    
    return true;
}

} // namespace structured_psi