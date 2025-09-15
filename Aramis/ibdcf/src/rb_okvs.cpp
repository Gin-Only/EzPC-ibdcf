// Copyright (c) 2024 Microsoft Research

#include "../include/rb_okvs.h"
#include <stdexcept>
#include <algorithm>

namespace ibdcf {

// Constructor
RbOKVS::RbOKVS(const OKVSParams& params) : params_(params) {
    // 计算键值对数量，考虑epsilon因子
    size_t kv_count = params.n;
    
    // 创建Rust RbOkvs实例
    handle_ = rb_okvs_new(kv_count);
    if (!handle_) {
        throw std::runtime_error("Failed to create RbOkvs instance");
    }
}

// Destructor
RbOKVS::~RbOKVS() {
    if (handle_) {
        rb_okvs_free(handle_);
        handle_ = nullptr;
    }
}

// Encode key-value pairs into an OKVS
bool RbOKVS::encode(const std::vector<KeyValuePair>& keyValuePairs, std::vector<uint64_t>& encodedData) {
    size_t n = keyValuePairs.size();
    
    // 检查参数有效性
    if (n > params_.m) {
        return false; // 键值对数量不能超过输出长度
    }
    
    // 转换为C FFI格式的键值对
    std::vector<RbOkvsKeyValuePair> ffiPairs(n);
    for (size_t i = 0; i < n; ++i) {
        ffiPairs[i].key = keyValuePairs[i].key.data();
        ffiPairs[i].key_len = keyValuePairs[i].key.size();
        ffiPairs[i].value = keyValuePairs[i].value;
    }
    
    // 调用Rust编码函数
    uint64_t* encoded_data = nullptr;
    size_t encoded_len = 0;
    int success = rb_okvs_encode(
        handle_,
        ffiPairs.data(),
        ffiPairs.size(),
        &encoded_data,
        &encoded_len
    );
    
    if (!success || !encoded_data) {
        return false;
    }
    
    // 复制结果到输出向量
    encodedData.resize(encoded_len);
    std::copy(encoded_data, encoded_data + encoded_len, encodedData.begin());
    
    // 释放Rust分配的内存
    rb_okvs_free_encoded_data(encoded_data);
    
    return true;
}

// Decode a value from an OKVS using a key
uint64_t RbOKVS::decode(const std::vector<uint8_t>& key, const std::vector<uint64_t>& encodedData) {
    // 调用Rust解码函数
    return rb_okvs_decode(
        handle_,
        key.data(),
        key.size(),
        encodedData.data(),
        encodedData.size()
    );
}

} // namespace ibdcf