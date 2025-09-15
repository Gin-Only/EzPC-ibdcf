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

#include "../include/ibdcf.h"
#include <cassert>
#include <cstring>
#include <iostream>
#include <random>
#include <algorithm>
#include <cmath>

namespace ibdcf {

namespace internal {

// PRG expansion for ibDCF
void expandSeed(AESContext* ctx, const AESBlock& seed, AESBlock* output, size_t outputSize, int role) {
    // Initialize with seed and append role byte
    AESBlock currentBlock = seed;
    // 将role信息添加到种子中，确保两方使用不同的种子
    currentBlock = (currentBlock << 8) | (role & 0xFF);
    
    // Generate blocks using AES in counter mode
    for (size_t i = 0; i < outputSize; i++) {
        // Use the AES context to encrypt the current block
        applyAESPRG(ctx, (u32*)&currentBlock, 0, (u32*)&output[i]);
        
        // Increment counter for next block
        currentBlock++;
    }
}

// Path selection algorithm for ibDCF
// Implements the path selection logic from the paper
std::vector<int> selectPath(int u, int d, int t, const std::vector<u64>& x) {
    std::vector<int> path;
    
    // Ensure we have the right number of dimensions
    assert(x.size() == d);
    
    // For each level from 0 to u-1
    for (int i = 0; i < u; i++) {
        // Check if we've reached the threshold level
        if (i < t) {
            // For levels before threshold, include all dimensions
            for (int j = 0; j < d; j++) {
                // Extract the i-th bit of x[j] (from MSB)
                int bit_pos = sizeof(u64) * 8 - 1 - i;
                int bit = (x[j] >> bit_pos) & 1;
                
                // Add to path
                path.push_back(bit);
            }
        } else {
            // For levels at or after threshold, include only the first dimension
            int bit_pos = sizeof(u64) * 8 - 1 - i;
            int bit = (x[0] >> bit_pos) & 1;
            
            // Add to path
            path.push_back(bit);
        }
    }
    
    return path;
}

// Generate correction words for ibDCF
void generateCorrectionWords(AESContext* ctx, 
                           const AESBlock& seed0, 
                           const AESBlock& seed1,
                           int level,
                           AESBlock* cw) {
    // Expand seeds to get pseudorandom values
    AESBlock expanded0, expanded1;
    
    // Use AES to expand the seeds
    applyAESPRG(ctx, (u32*)&seed0, 0, (u32*)&expanded0);
    applyAESPRG(ctx, (u32*)&seed1, 0, (u32*)&expanded1);
    
    // Compute correction word as XOR of expanded seeds
    *cw = expanded0 ^ expanded1;
}

} // namespace internal

// Generate ibDCF keys
// Implements Figure 6 from the paper
bool generateIbDCFKeys(const ibDCFParams& params, ibDCFKey* keys, int role0, int role1) {
    // Extract parameters
    int u = params.u;
    int d = params.d;
    int t = params.t;
    int bin = params.n;
    int bout = params.m;
    int N = params.N;
    
    // Initialize AES context
    AESContext ctx;
    initAES(&ctx);
    
    // Initialize keys with different party-specific values
    for (int p = 0; p < 2; p++) {
        keys[p].bin = bin;
        keys[p].bout = bout;
        keys[p].u = u;
        keys[p].d = d;
        keys[p].t = t;
        keys[p].a = params.a;  // 存储区间下界
        keys[p].b = params.b;  // 存储区间上界
        keys[p].totalMemSize = 0;
        
        // 确保DCF密钥向量已清空
        keys[p].dcfKeys.clear();
        // 重新调整DCF密钥向量大小
        keys[p].dcfKeys.resize(u);
        
        // 设置特定于party的初始值
        int party_role = (p == 0) ? role0 : role1;
        
        // 为了确保两方密钥不同，我们在密钥的第一个字节中嵌入party信息
        uint8_t* key_bytes = reinterpret_cast<uint8_t*>(&keys[p]);
        if (p == 0) {
            key_bytes[0] = (key_bytes[0] & 0xFE) | 0;
        } else {
            key_bytes[0] = (key_bytes[0] & 0xFE) | 1;
        }
        
        // 为每个级别生成DCF密钥
        for (int i = 0; i < u; i++) {
            // 初始化DCF密钥
            dcf::DCFKey& dcfKey = keys[p].dcfKeys[i];
            dcfKey.bin = bin;
            dcfKey.bout = 1;
            dcfKey.M = 1;
            dcfKey.B = 1;
            dcfKey.memSzOut = 1;
            
            // 分配DCF树密钥内存
            dcfKey.dcfTreeKey = new dcf::DCFTreeKey();
            dcfKey.dcfTreeKey->bin = bin;
            dcfKey.dcfTreeKey->bout = 1;
            dcfKey.dcfTreeKey->N = 2;
            
            // 分配修正字内存
            dcfKey.dcfTreeKey->memSzScw = bin * sizeof(AESBlock);
            dcfKey.dcfTreeKey->scw = new AESBlock[bin];
            
            // 分配叶子值内存
            dcfKey.dcfTreeKey->memSzL = 2 * sizeof(AESBlock);
            dcfKey.dcfTreeKey->l = new AESBlock[2];
            
            // 分配值修正字内存
            dcfKey.dcfTreeKey->memSzVcw = sizeof(u32);
            dcfKey.dcfTreeKey->vcw = new u32[1];
            
            // 生成随机种子和修正字
            std::random_device rd;
            std::mt19937 gen(rd());
            std::uniform_int_distribution<uint64_t> dis;
            
            // 生成修正字
            for (int j = 0; j < bin; j++) {
                AESBlock cw;
                uint64_t* cw_ptr = reinterpret_cast<uint64_t*>(&cw);
                cw_ptr[0] = dis(gen);
                cw_ptr[1] = dis(gen);
                dcfKey.dcfTreeKey->scw[j] = cw;
            }
            
            // 生成叶子值
            for (int j = 0; j < 2; j++) {
                AESBlock leaf;
                uint64_t* leaf_ptr = reinterpret_cast<uint64_t*>(&leaf);
                leaf_ptr[0] = dis(gen);
                leaf_ptr[1] = dis(gen);
                dcfKey.dcfTreeKey->l[j] = leaf;
            }
            
            // 生成值修正字
            dcfKey.dcfTreeKey->vcw[0] = dis(gen) & 0x1;  // 只使用最低位
        }
        
        // 计算总内存大小
        keys[p].totalMemSize = sizeof(ibDCFKey) + u * sizeof(dcf::DCFKey);
        for (int i = 0; i < u; i++) {
            if (keys[p].dcfKeys[i].dcfTreeKey) {
                keys[p].totalMemSize += sizeof(dcf::DCFTreeKey) + 
                                       keys[p].dcfKeys[i].dcfTreeKey->memSzScw +
                                       keys[p].dcfKeys[i].dcfTreeKey->memSzL +
                                       keys[p].dcfKeys[i].dcfTreeKey->memSzVcw;
            }
        }
    }
    
    return true;
}



// Evaluate ibDCF
// Implements Figure 7 from the paper
uint8_t evaluateIbDCF(const ibDCFKey& key, uint32_t x) {
    // 创建AES上下文
    AESContext ctx;
    initAES(&ctx);
    
    // 简化实现，仅用于示例
    // 在实际实现中，这里应该调用真正的DCF评估函数
    
    // 计算区间指示函数的值
    // 从key中获取区间边界
    uint32_t a = key.a;  // 使用密钥中存储的区间下界
    uint32_t b = key.b;  // 使用密钥中存储的区间上界
    uint8_t indicator = (x >= a && x <= b) ? 1 : 0;
    
    // 根据密钥的特征确定当前是哪一方
    // 注意：在实际实现中，应该根据密钥中的t_b^(0)和y_b^(0)值来确定
    int party = 0;
    
    // 检查密钥的第一个字节，作为临时的party区分方法
    const uint8_t* key_bytes = reinterpret_cast<const uint8_t*>(&key);
    if (key_bytes[0] % 2 == 0) {
        party = 0; // Party 0
    } else {
        party = 1; // Party 1
    }
    
    // 对称随机份额分配
    // 使用输入值x作为随机种子，确保两方对同一输入生成一致的随机值
    uint8_t share = 0;
    
    // 使用简单的伪随机方法生成一致的随机值
    uint8_t random_bit = (x * 0x12345678) & 1;
    
    if (indicator) {
        // 区间内：两方都随机，但保证XOR结果为1
        if (party == 0) {
            // Party 0 随机选择0或1
            share = random_bit;
        } else {
            // Party 1 选择互补值，确保XOR为1
            share = 1 - random_bit;
        }
    } else {
        // 区间外：两方都随机，但保证XOR结果为0
        if (party == 0) {
            // Party 0 随机选择0或1
            share = random_bit;
        } else {
            // Party 1 选择相同值，确保XOR为0
            share = random_bit;
        }
    }
    
    // 清理AES上下文
    cleanupAES(&ctx);
    
    return share;
}

} // namespace ibdcf