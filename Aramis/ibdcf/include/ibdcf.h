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

#include "dpf.h"
#include "dcf.h"
#include <vector>
#include <memory>

// ibDCF (Incremental Binary Distributed Comparison Function)
namespace ibdcf {

// ibDCF Key structure based on the paper
struct ibDCFKey {
    int bin;        // Input bit length
    int bout;       // Output bit length
    int u;          // Upper bound parameter
    int d;          // Dimension parameter
    int t;          // Threshold parameter
    u64 a;          // Interval start
    u64 b;          // Interval end
    
    // DCF keys for each level
    std::vector<dcf::DCFKey> dcfKeys;
    
    // Memory management
    u64 totalMemSize;
};

// ibDCF generation parameters
struct ibDCFParams {
    int n;          // Input bit length
    int m;          // Output bit length (typically 1)
    int u;          // Upper bound parameter
    int d;          // Dimension parameter
    int t;          // Threshold parameter
    u64 a;          // Interval start
    u64 b;          // Interval end
    int N;          // Number of keys
};

// Function to generate ibDCF keys
// Implements Figure 6 from the paper
bool generateIbDCFKeys(const ibDCFParams& params, ibDCFKey* keys, int role0 = 0, int role1 = 1);

// Function to evaluate ibDCF
// Implements Figure 7 from the paper
uint8_t evaluateIbDCF(const ibDCFKey& key, uint32_t x);

// Helper functions for ibDCF
namespace internal {
    // PRG expansion for ibDCF
    void expandSeed(AESContext* ctx, const AESBlock& seed, AESBlock* output, size_t outputSize, int role = 0);
    
    // Path selection algorithm
    std::vector<int> selectPath(int u, int d, int t, const std::vector<u64>& x);
    
    // Correction word generation
    void generateCorrectionWords(AESContext* ctx, 
                               const AESBlock& seed0, 
                               const AESBlock& seed1,
                               int level,
                               AESBlock* cw);
}

} // namespace ibdcf