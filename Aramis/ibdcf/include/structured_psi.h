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

#pragma once

#include "ibdcf.h"
#include "rb_okvs_ffi.h"
#include <vector>
#include <unordered_map>
#include <memory>
#include <cstdint>

namespace structured_psi {

// 空间哈希网格定义
struct SpatialGrid {
    uint32_t dimensions;     // 空间维度
    uint32_t grid_size;      // 每个维度的网格数量
    std::vector<uint32_t> min_bounds;  // 每个维度的最小边界
    std::vector<uint32_t> max_bounds;  // 每个维度的最大边界
};

// 前缀集合定义
struct PrefixSet {
    uint32_t prefix_length;  // 前缀长度（位）
    std::vector<uint32_t> prefixes;  // 前缀列表
};

// 结构化PSI参数
struct StructuredPSIParams {
    bool use_spatial_grid;   // 是否使用空间网格
    SpatialGrid grid;        // 空间网格参数
    PrefixSet prefix_set;    // 前缀集合参数
    ibdcf::ibDCFParams ibdcf_params;  // ibDCF参数
};

// 结构化PSI密钥
struct StructuredPSIKey {
    std::vector<ibdcf::ibDCFKey> region_keys;  // 每个区域的ibDCF密钥
    std::unordered_map<uint32_t, size_t> region_map;  // 区域ID到密钥索引的映射
};

// 空间点结构
struct SpatialPoint {
    std::vector<uint32_t> coordinates;  // 空间坐标
};

// 初始化结构化PSI
bool initStructuredPSI(const StructuredPSIParams& params);

// 生成结构化PSI密钥
bool generateStructuredPSIKeys(const StructuredPSIParams& params, 
                              StructuredPSIKey* keys, 
                              int role0 = 0, 
                              int role1 = 1);

// 空间哈希函数 - 将点映射到区域ID
uint32_t spatialHash(const SpatialPoint& point, const SpatialGrid& grid);

// 前缀匹配函数 - 检查值是否匹配前缀
bool matchPrefix(uint32_t value, uint32_t prefix, uint32_t prefix_length);

// 评估结构化PSI - 对点进行评估
uint8_t evaluateStructuredPSI(const StructuredPSIKey& key, const SpatialPoint& point);

// 使用OKVS编码结构化PSI结果
bool encodeStructuredPSIResults(const std::vector<SpatialPoint>& points,
                               const std::vector<uint8_t>& results,
                               uint64_t** encoded_data,
                               size_t* encoded_size);

// 解码OKVS编码的结构化PSI结果
bool decodeStructuredPSIResults(const uint64_t* encoded_data,
                               size_t encoded_size,
                               const std::vector<SpatialPoint>& query_points,
                               std::vector<uint8_t>* results);

} // namespace structured_psi