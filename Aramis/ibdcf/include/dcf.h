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
#include <cassert>

// Define packing constants
#define PACKING_SIZE 32
typedef u32 PACK_TYPE;

namespace dcf {

// DCF Tree Key structure
struct DCFTreeKey {
    int bin;    // Input bit length
    int bout;   // Output bit length
    int N;      // Number of keys
    AESBlock* scw;  // Correction words
    AESBlock* l;    // Leaf values
    u32* vcw;       // Value correction words
    
    // Memory sizes for allocation/deallocation
    u64 memSzScw;
    u64 memSzVcw;
    u64 memSzL;
    u64 memSzOut;
};

// DCF Key structure
struct DCFKey {
    int bin;    // Input bit length
    int bout;   // Output bit length
    int M;      // Number of elements
    int B;      // Number of batches
    u64 memSzOut;
    DCFTreeKey* dcfTreeKey;
};

// Function declarations
DCFTreeKey readDCFTreeKey(uint8_t** key_as_bytes);
DCFKey readDCFKey(uint8_t** key_as_bytes);

// Helper functions
u64 getGroupElementFromAESBlock(AESBlock b, int bout, int vector_elem_pos);

// DCF evaluation functions
AESBlock traverseOneDCF(int bin, int bout, int party,
                       const AESBlock s,
                       const AESBlock cw,
                       const u8 keep,
                       u64* v_share,
                       u64 vcw,
                       uint64_t level,
                       AESContext* ctx);

// DCF key generation (to be implemented)
void generateDCFKeys(int bin, int bout, int N, u64* alphas, u64* betas, DCFKey* keys);

} // namespace dcf