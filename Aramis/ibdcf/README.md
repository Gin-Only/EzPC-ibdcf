# ibDCF: 区间二进制分布式比较函数库

## 简介

ibDCF是一个C++库，实现了区间二进制分布式比较函数（Interval Binary Distributed Comparison Function）和相关的函数秘密共享（FSS）技术。该库基于EzPC-ibdcf项目，专为Aramis安全计算框架设计，支持SGX可信执行环境。

## 主要功能

- **DPF (分布式点函数)**: 实现了分布式点函数的密钥生成和评估
- **DCF (分布式比较函数)**: 实现了分布式比较函数的密钥生成和评估
- **ibDCF (区间二进制分布式比较函数)**: 实现了区间二进制分布式比较函数的密钥生成和评估
- **OKVS (正交键值存储)**: 实现了基于线性代数的正交键值存储编码和解码
- **SGX支持**: 提供了SGX环境下的加密原语支持

## 构建说明

### 依赖项

- C++17兼容的编译器
- CMake 3.10或更高版本
- OpenSSL（非SGX环境）
- SGX SDK（SGX环境）

### 编译

```bash
# 创建构建目录
mkdir -p build && cd build

# 配置项目（非SGX环境）
cmake ..

# 配置项目（SGX环境）
cmake -DUSE_SGX=ON ..

# 编译
make

# 安装（可选）
make install
```

## 使用示例

### ibDCF示例

```cpp
#include <ibdcf/ibdcf.h>
#include <ibdcf/sgx_crypto.h>

using namespace ibdcf;

int main() {
    // 初始化加密上下文
    SGXCrypto::initCryptoContext();
    
    // 设置ibDCF参数
    ibDCFParams params;
    params.n = 32;  // 输入位数
    params.m = 1;   // 输出位数
    params.a = 10;  // 区间下界
    params.b = 20;  // 区间上界
    
    // 生成ibDCF密钥
    ibDCFKey keys[2];
    generateIbDCFKeys(params, keys);
    
    // 评估ibDCF
    uint32_t x = 15;
    uint8_t result0 = evaluateIbDCF(keys[0], x);
    uint8_t result1 = evaluateIbDCF(keys[1], x);
    
    // 组合结果
    uint8_t combined = result0 ^ result1;
    
    // 清理加密上下文
    SGXCrypto::cleanupCryptoContext();
    
    return 0;
}
```

### OKVS示例

```cpp
#include <ibdcf/okvs.h>

using namespace ibdcf;

int main() {
    // 设置OKVS参数
    OKVSParams params;
    params.m = 128;     // 输出长度
    params.keySize = 16; // 键大小（字节）
    
    // 创建OKVS实例
    OKVS okvs(params);
    
    // 创建键值对
    std::vector<KeyValuePair> keyValuePairs;
    // ... 添加键值对 ...
    
    // 编码键值对
    std::vector<uint64_t> encodedData;
    okvs.encode(keyValuePairs, encodedData);
    
    // 解码特定键
    std::vector<uint8_t> key = /* ... */;
    uint64_t value = okvs.decode(key, encodedData);
    
    return 0;
}
```

## 文件结构

```
ibdcf/
├── include/           # 头文件
│   ├── dpf.h          # 分布式点函数
│   ├── dcf.h          # 分布式比较函数
│   ├── ibdcf.h        # 区间二进制分布式比较函数
│   ├── okvs.h         # 正交键值存储
│   └── sgx_crypto.h   # SGX加密工具
├── src/               # 源文件
│   ├── dpf.cpp
│   ├── dcf.cpp
│   ├── ibdcf.cpp
│   ├── okvs.cpp
│   └── sgx_crypto.cpp
├── examples/          # 示例程序
│   ├── extended_ibdcf_test.cpp
│   ├── ibdcf_example.cpp
│   ├── rb_okvs_example.cpp
│   ├── simple_psi_test.cpp
│   └── structured_psi_example.cpp
└── CMakeLists.txt     # CMake构建文件
```

## 参考文献

- 区间二进制分布式比较函数 (ibDCF): [eprint.iacr.org/2024/842.pdf](https://eprint.iacr.org/2024/842.pdf)
- 函数秘密共享 (FSS): [https://eprint.iacr.org/2015/1105.pdf](https://eprint.iacr.org/2015/1105.pdf)

## 许可证

版权所有 © 2024 Microsoft Research
