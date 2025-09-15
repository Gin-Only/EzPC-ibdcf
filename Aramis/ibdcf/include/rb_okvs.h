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

#include <vector>
#include <cstdint>
#include <memory>
#include "rb_okvs_ffi.h"

namespace ibdcf {

// Type definitions
using Key = std::vector<uint8_t>;
using Value = uint64_t;

// Key-Value pair
struct KeyValuePair {
    Key key;
    Value value;
};

// OKVS parameters
struct OKVSParams {
    size_t n;           // Number of key-value pairs
    size_t m;           // Output length (m > n)
    size_t keyBits;     // Number of bits in each key
    size_t valueBits;   // Number of bits in each value
    double epsilon;     // Expansion factor (default: 0.1)
};

// RbOKVS class - C++ wrapper for Rust rb-okvs library
class RbOKVS {
public:
    // Constructor
    RbOKVS(const OKVSParams& params);
    
    // Destructor
    ~RbOKVS();
    
    // Encode key-value pairs into an OKVS
    bool encode(const std::vector<KeyValuePair>& keyValuePairs, std::vector<uint64_t>& encodedData);
    
    // Decode a value from an OKVS using a key
    uint64_t decode(const std::vector<uint8_t>& key, const std::vector<uint64_t>& encodedData);
    
    // Get parameters
    const OKVSParams& getParams() const { return params_; }
    
private:
    OKVSParams params_;
    RbOkvsHandle* handle_;
};

} // namespace ibdcf