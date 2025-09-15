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

#include "../include/dcf.h"
#include <cassert>
#include <cstring>
#include <iostream>
#include <random>
#include <algorithm>

namespace dcf {

// Extract group element from AES block
u64 getGroupElementFromAESBlock(AESBlock b, int bout, int vector_elem_pos) {
    assert((vector_elem_pos + 1) * bout <= AES_BLOCK_LEN_IN_BITS);
    u64 g = static_cast<u64>(b >> (vector_elem_pos * bout));
    mod(g, bout);
    return g;
}

// DCF tree traversal for one node
AESBlock traverseOneDCF(int bin, int bout, int party,
                       const AESBlock s,
                       const AESBlock cw,
                       const u8 keep,
                       u64* v_share,
                       u64 vcw,
                       uint64_t level,
                       AESContext* ctx) {
    // Constants
    const AESBlock notThreeAESBlock = ~(AESBlock)3;
    const AESBlock zeroAndAllOne[2] = {0, static_cast<AESBlock>(~0)};
    const AESBlock OneAESBlock = 1;

    AESBlock tau = 0, cur_v = 0, stcw;
    u8 t_previous = lsb(s);
    auto ss = s & notThreeAESBlock;
    
    // Apply AES PRG to get tau and cur_v
    applyAESPRGTwoTimes(ctx, (u32 *)&ss, keep, (u32 *)&tau, (u32 *)&cur_v);
    
    const auto scw = (cw & notThreeAESBlock);
    AESBlock ds[] = {((cw >> 1) & OneAESBlock), (cw & OneAESBlock)};
    const auto mask = zeroAndAllOne[t_previous];
    stcw = tau ^ ((scw ^ ds[keep]) & mask);

    // Update v_share based on party
    uint64_t sign = (party == SERVER1) ? -1 : 1;
    u64 v = getGroupElementFromAESBlock(cur_v, bout, 0);
    *v_share += (sign * (v + (static_cast<u64>(mask) & vcw)));
    
    return stcw;
}

// Read DCF Tree Key from byte array
DCFTreeKey readDCFTreeKey(uint8_t** key_as_bytes) {
    DCFTreeKey k;
    std::memcpy((char *)&k, *key_as_bytes, 3 * sizeof(int));
    *key_as_bytes += 3 * sizeof(int);

    int elemsPerBlock = AES_BLOCK_LEN_IN_BITS / k.bout;
    int b2 = k.bin - int(ceil(log2(elemsPerBlock)));

    size_t szScw = k.N * b2;
    k.memSzScw = szScw * sizeof(AESBlock);
    k.memSzL = 2 * k.N * sizeof(AESBlock);
    k.memSzVcw = ((k.bout * k.N - 1) / PACKING_SIZE + 1) * sizeof(PACK_TYPE) * (b2 - 1);
    k.memSzOut = ((k.bout * k.N - 1) / PACKING_SIZE + 1) * sizeof(PACK_TYPE);

    k.scw = (AESBlock *)*key_as_bytes;
    *key_as_bytes += k.memSzScw;
    k.l = (AESBlock *)*key_as_bytes;
    *key_as_bytes += k.memSzL;
    k.vcw = (u32 *)*key_as_bytes;
    *key_as_bytes += k.memSzVcw;
    
    return k;
}

// Read DCF Key from byte array
DCFKey readDCFKey(uint8_t** key_as_bytes) {
    DCFKey k;
    k.bin = *((int *)*key_as_bytes);
    
    // Special case for small bin values
    if (k.bin <= 8) {
        // This is a special case that would use SSTab in the original code
        // For simplicity, we'll just initialize with basic values
        k.bout = 1;
        k.M = 1;
        k.B = 1;
        k.memSzOut = sizeof(u32);
        *key_as_bytes += (4 * sizeof(int));
    } else {
        memcpy(&k, *key_as_bytes, 4 * sizeof(int));
        *key_as_bytes += (4 * sizeof(int));

        k.dcfTreeKey = new DCFTreeKey[k.B];
        k.memSzOut = 0;
        for (int b = 0; b < k.B; b++) {
            k.dcfTreeKey[b] = readDCFTreeKey(key_as_bytes);
            k.memSzOut += k.dcfTreeKey[b].memSzOut;
        }
    }
    
    return k;
}

// DCF evaluation for a single point
u64 evaluateDCF(const DCFKey& key, int party, u64 x, AESContext* ctx) {
    // Only handle the case where bin > 8 (using DCF tree)
    if (key.bin <= 8) {
        // This would use SSTab in the original code
        // For simplicity, we'll return 0
        return 0;
    }
    
    // For simplicity, we'll only handle the first batch
    const DCFTreeKey& treeKey = key.dcfTreeKey[0];
    int bin = treeKey.bin;
    int bout = treeKey.bout;
    
    // Initialize seed and value share
    AESBlock s = 0;
    u64 v_share = 0;
    
    // Traverse the tree
    int elemsPerBlock = AES_BLOCK_LEN_IN_BITS / bout;
    int b2 = bin - int(ceil(log2(elemsPerBlock)));
    
    for (int i = 0; i < b2; i++) {
        u8 keep = (x >> (bin - i - 1)) & 1;
        u64 vcw_val = 0;
        
        // Get value correction word if needed
        if (i > 0) {
            int idx = i - 1;
            int blockIdx = idx / 32;
            int bitIdx = idx % 32;
            vcw_val = (treeKey.vcw[blockIdx] >> bitIdx) & ((1ULL << bout) - 1);
        }
        
        // Traverse one node
        s = traverseOneDCF(
            bin, bout, party, s, 
            treeKey.scw[i], 
            keep, &v_share, vcw_val, i, ctx
        );
    }
    
    // Apply final correction from leaf values
    u64 leaf_val = getGroupElementFromAESBlock(treeKey.l[party], bout, 0);
    v_share += leaf_val;
    
    // Apply modulo to the result
    v_share &= ((1ULL << bout) - 1);
    
    return v_share;
}

// Generate DCF keys for multiple points
void generateDCFKeys(int bin, int bout, int N, u64* alphas, u64* betas, DCFKey* keys) {
    // This is a placeholder for the key generation algorithm
    // Will be implemented in the next phase
    
    // For now, we'll just initialize the keys with empty structures
    for (int p = 0; p < 2; p++) {
        keys[p].bin = bin;
        keys[p].bout = bout;
        keys[p].M = N;
        keys[p].B = 1;
        keys[p].memSzOut = ((bout * N - 1) / PACKING_SIZE + 1) * sizeof(PACK_TYPE);
        
        keys[p].dcfTreeKey = new DCFTreeKey[1];
        keys[p].dcfTreeKey[0].bin = bin;
        keys[p].dcfTreeKey[0].bout = bout;
        keys[p].dcfTreeKey[0].N = N;
    }
}

} // namespace dcf