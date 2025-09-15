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

#include <cstdint>
#include <vector>
#include <memory>
#include <string>
#include <cstring>

// SGX compatible types
typedef uint8_t u8;
typedef uint32_t u32;
typedef uint64_t u64;

// AES block size constants
#define AES_BLOCK_SIZE 16
#define AES_BLOCK_LEN_IN_BITS 128
#define LOG_AES_BLOCK_LEN 7 // log2(128) = 7

// Define party identifiers
#define SERVER0 0
#define SERVER1 1

// AES Block type (128-bit)
typedef __uint128_t AESBlock;

// DPF Tree Key structure
struct DPFTreeKey {
    int bin;    // Input bit length
    int N;      // Number of keys
    AESBlock* scw;  // Correction words
    AESBlock* l0;   // Leaf values for 0
    AESBlock* l1;   // Leaf values for 1
    u32* tR;        // Correction bits
    
    // Memory sizes for allocation/deallocation
    u64 memSzScw;
    u64 memSzTR;
    u64 memSzL;
};

// DPF Key structure
struct DPFKey {
    int bin;    // Input bit length
    int N;      // Number of keys
    bool evalAll; // Whether to evaluate all points
    DPFTreeKey* dpfTreeKey;
};

// Function declarations
DPFTreeKey readDPFTreeKey(uint8_t** key_as_bytes);
DPFKey readDPFKey(uint8_t** key_as_bytes);

// Helper functions
inline u8 lsb(const AESBlock& x) {
    return static_cast<u8>(x & 1);
}

// Modulo operation
inline void mod(u64& x, int bits) {
    x &= ((1ULL << bits) - 1);
}

// AES encryption context for SGX
struct AESContext {
    // Will be implemented based on SGX crypto library
    void* ctx;
};

// AES encryption functions (to be implemented with SGX crypto)
void initAES(AESContext* ctx);
void applyAESPRG(AESContext* ctx, const u32* input, int keep, u32* output);
void applyAESPRGTwoTimes(AESContext* ctx, const u32* input, int keep, u32* output1, u32* output2);
void cleanupAES(AESContext* ctx);

// DPF evaluation functions
AESBlock expandDPFTreeNode(int bin, int party,
                          const AESBlock s,
                          const AESBlock cw,
                          const AESBlock l0,
                          const AESBlock l1,
                          u32 tR,
                          const u8 keep,
                          int i,
                          AESContext* ctx);

u8 getDPFOutput(AESBlock* s, u64 x);

// DPF key generation (to be implemented)
void generateDPFKeys(int bin, int N, u64* alphas, u8* betas, DPFKey* keys);