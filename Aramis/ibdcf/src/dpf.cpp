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

#include "../include/dpf.h"
#include <cassert>
#include <cstring>
#include <iostream>
#include <random>
#include <algorithm>

// SGX compatible AES implementation
// This is a placeholder that will be replaced with SGX crypto library
void initAES(AESContext* ctx) {
    // Initialize AES context
    ctx->ctx = nullptr;
    // In SGX implementation, this will use mbedtls or Intel crypto library
}

void cleanupAES(AESContext* ctx) {
    // Cleanup AES context
    ctx->ctx = nullptr;
    // In SGX implementation, this will free mbedtls or Intel crypto resources
}

// AES-PRG implementation (placeholder)
void applyAESPRG(AESContext* ctx, const u32* input, int keep, u32* output) {
    // This is a placeholder for AES encryption
    // In SGX implementation, this will use mbedtls_aes_crypt_ecb or similar
    
    // For now, we'll use a simple deterministic function for testing
    // This MUST be replaced with proper AES in SGX
    const u32* in = input + (keep * 2);
    output[0] = in[0] ^ 0x12345678;
    output[1] = in[1] ^ 0x87654321;
    output[2] = in[2] ^ 0xabcdef01;
    output[3] = in[3] ^ 0x10fedcba;
}

void applyAESPRGTwoTimes(AESContext* ctx, const u32* input, int keep, u32* output1, u32* output2) {
    // Apply AES twice with different offsets
    applyAESPRG(ctx, input, keep, output1);
    applyAESPRG(ctx, input, keep + 1, output2);
}

// DPF Tree Node expansion
AESBlock expandDPFTreeNode(int bin, int party,
                          const AESBlock s,
                          const AESBlock cw,
                          const AESBlock l0,
                          const AESBlock l1,
                          u32 tR,
                          const u8 keep,
                          int i,
                          AESContext* ctx) {
    const AESBlock notOneAESBlock = ~(AESBlock)1;
    const AESBlock zeroAndAllOne[2] = {0, static_cast<AESBlock>(~0)};
    const AESBlock OneAESBlock = 1;

    AESBlock tau = 0, stcw;
    u8 t_previous = lsb(s);
    
    // Remove the last two bits from the AES seed
    auto ss = s & notOneAESBlock;

    // Get the seed for this level (tau)
    applyAESPRG(ctx, (u32 *)&ss, keep * 2, (u32 *)&tau);
    
    AESBlock scw = 0;
    if (i < bin - LOG_AES_BLOCK_LEN - 1) {
        // Zero out the last two bits of the correction word for s
        scw = (cw & notOneAESBlock);
        
        // Separate the correction bits for t0 and t1
        AESBlock ds[2] = {cw & OneAESBlock, AESBlock(tR)};
        scw ^= ds[keep];
    } else {
        AESBlock ds[2] = {l0, l1};
        scw = ds[keep];
    }

    const auto mask = zeroAndAllOne[t_previous];

    // Correct the seed for the next level if necessary
    stcw = tau ^ (scw & mask);
    return stcw;
}

// Get DPF output bit
u8 getDPFOutput(AESBlock* s, u64 x) {
    // Extract the bit at position x from the AES block
    mod(x, LOG_AES_BLOCK_LEN);
    return u8(*s >> x) & 1;
}

// Read DPF Tree Key from byte array
DPFTreeKey readDPFTreeKey(uint8_t** key_as_bytes) {
    DPFTreeKey k;
    std::memcpy((char *)&k, *key_as_bytes, 2 * sizeof(int));
    *key_as_bytes += 2 * sizeof(int);

    int b2 = k.bin - LOG_AES_BLOCK_LEN;
    size_t szScw = k.N * b2;
    k.memSzScw = szScw * sizeof(AESBlock);
    k.memSzL = 2 * k.N * sizeof(AESBlock);
    k.memSzTR = ((k.N - 1) / 32 + 1) * sizeof(u32) * (b2 - 1);

    k.scw = (AESBlock *)*key_as_bytes;
    *key_as_bytes += k.memSzScw;
    k.l0 = (AESBlock *)*key_as_bytes;
    *key_as_bytes += k.N * sizeof(AESBlock);
    k.l1 = (AESBlock *)*key_as_bytes;
    *key_as_bytes += k.N * sizeof(AESBlock);
    k.tR = (u32 *)*key_as_bytes;
    *key_as_bytes += k.memSzTR;
    
    return k;
}

// Read DPF Key from byte array
DPFKey readDPFKey(uint8_t** key_as_bytes) {
    DPFKey k;
    std::memcpy((char *)&k, *key_as_bytes, 3 * sizeof(int));
    *key_as_bytes += 3 * sizeof(int);
    
    k.dpfTreeKey = new DPFTreeKey();
    *k.dpfTreeKey = readDPFTreeKey(key_as_bytes);
    
    return k;
}

// DPF evaluation for a single point
u8 evaluateDPF(const DPFKey& key, int party, u64 x, AESContext* ctx) {
    const DPFTreeKey& treeKey = *key.dpfTreeKey;
    int bin = treeKey.bin;
    
    // Initialize seed
    AESBlock s = 0;
    
    // Traverse the tree
    for (int i = 0; i < bin - LOG_AES_BLOCK_LEN; i++) {
        u8 keep = (x >> (bin - i - 1)) & 1;
        u32 tR_val = 0;
        
        // Get correction bit if needed
        if (i > 0) {
            int idx = i - 1;
            int blockIdx = idx / 32;
            int bitIdx = idx % 32;
            tR_val = (treeKey.tR[blockIdx] >> bitIdx) & 1;
        }
        
        // Expand the node
        s = expandDPFTreeNode(
            bin, party, s, 
            treeKey.scw[i], 
            treeKey.l0[0], treeKey.l1[0], 
            tR_val, keep, i, ctx
        );
    }
    
    // Get the output bit
    return getDPFOutput(&s, x);
}

// Generate DPF keys for multiple points
void generateDPFKeys(int bin, int N, u64* alphas, u8* betas, DPFKey* keys) {
    // This is a placeholder for the key generation algorithm
    // Will be implemented in the next phase
    
    // For now, we'll just initialize the keys with empty structures
    for (int p = 0; p < 2; p++) {
        keys[p].bin = bin;
        keys[p].N = N;
        keys[p].evalAll = false;
        keys[p].dpfTreeKey = new DPFTreeKey();
        keys[p].dpfTreeKey->bin = bin;
        keys[p].dpfTreeKey->N = N;
    }
}