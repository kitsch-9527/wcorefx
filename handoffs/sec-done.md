# sec: 多签名枚举 — 完成摘要

## 改动文件

| 文件 | 操作 | 说明 |
|------|------|------|
| `E:\code\go\wcorefx\sec\crypt32.go` | 修改 | 新增 `_CMSG_SIGNER_INFO_PARAM = 6` 常量 |
| `E:\code\go\wcorefx\sec\signer.go` | **新增** | 多签名枚举核心实现 |
| `E:\code\go\wcorefx\sec\signer_test.go` | **新增** | 8 个测试用例 |

## 新增公开 API

### 类型

```go
type SignerInfo struct {
    SubjectCN   string // 签名者通用名（OID 2.5.4.3）
    SubjectO    string // 签名者组织（OID 2.5.4.10）
    SubjectOU   string // 签名者组织单位（OID 2.5.4.11），可选
    IssuerCN    string // 颁发者通用名
    IssuerO     string // 颁发者组织
    Serial      string // 证书序列号（十六进制）
    HashOID     string // 摘要算法 OID，如 "2.16.840.1.101.3.4.2.1"
    HashAlgo    string // 摘要算法可读名（如 "sha256"），由 OID→Name 映射表产生
    Timestamp   string // 该签名的签名时间（RFC3339），来自 countersignature
    TimestampCN string // 时间戳签名者 CN（可选）
    IsValid     bool   // 该条签名是否通过验证
    StatusMsg   string // 验证状态描述（空字符串 = 有效）
}

type FileSignature struct {
    Signers     []SignerInfo // 所有签名者列表（按文件中的顺序）
    SigningTime string       // 最早签名时间 RFC3339
}

func VerifyFileSignatures(path string) (FileSignature, error)
```

### 算法

1. **WinVerifyTrustEx** → 验证整体签名有效性
2. **CryptQueryObject** → 打开 PKCS#7 消息句柄（hMsg）和证书存储句柄（hStore）
3. **CryptMsgGetParam(CMSG_SIGNER_INFO_PARAM, i)** → 按索引枚举所有 CMSG_SIGNER_INFO
4. 从每个 CMSG_SIGNER_INFO 解析：
   - Issuer blob + SerialNumber blob → 在 hStore 中查找匹配证书
   - HashAlgorithm.pszObjId → OID 字符串
   - UnauthAttrs → 调用 `decodeTimestampFromAttrs` 提取 countersignature 时间戳
5. 匹配证书后，调用 `CertGetNameString` 提取 SubjectCN/SubjectO/IssuerCN/IssuerO
6. **SigningTime** = 所有签名者中最早的 Timestamp

### 内部 helpers

| 函数 | 说明 |
|------|------|
| `enumerateSigners(path)` | CryptQueryObject → 循环解析所有 CMSG_SIGNER_INFO |
| `parseSignerInfo(data, hStore, hMsg, index, ps, offsets)` | 单条 CMSG_SIGNER_INFO 解析 |
| `findCertInStoreByIssuerAndSerial(hStore, issuerBytes, serialBytes)` | 在证书存储中按 Issuer+Serial 查找匹配证书 |
| `extractTimestampForSigner(hMsg, index)` | 按签名者索引提取时间戳 |
| `signerInfoOffsets(ps)` | 32/64 位 CMSG_SIGNER_INFO 字段偏移表 |
| `pointerByteSize()` | 运行时判断指针大小（4 或 8） |

### OID→HashAlgo 映射表（内置）

支持 sha1、sha256、sha384、sha512、sha224、md5 的常见 OID 变体。

## 测试覆盖

| 测试 | 说明 |
|------|------|
| `TestVerifyFileSignatures_KnownSignedFile_ReturnsAtLeastOneSigner` | kernel32.dll → 至少一个签名者 |
| `TestVerifyFileSignatures_UnsignedFile_ReturnsEmptySigners` | 未签名文件 → 空 Signers |
| `TestVerifyFileSignatures_NonExistentPath_ReturnsError` | 不存在的路径 → error |
| `TestVerifyFileSignatures_MultipleSigners_ReflectsAllSigners` | 验证 IsValid=true |
| `TestVerifyFileSignatures_SigningTime_NotEmpty` | SigningTime 存在且为 RFC3339 |
| `TestSignerInfo_ZeroValues` | 零值类型校验 |
| `TestFileSignature_ZeroValues` | 零值类型校验 |
| `TestVerifyFileSignatures_ConsistentWithVerifyFileSignature` | 与旧 API 结果一致 |

## 已知限制

1. **多签名文件验证**：当前系统（Win11）的 kernel32.dll 只有 1 个签名者（SHA256）。未测试实际的双签名（SHA1 + SHA256）枚举场景。逻辑上 `CryptMsgGetParam(CMSG_SIGNER_INFO_PARAM, 0..N)` 正确枚举所有签名者。
2. **时间戳签名者 CN**：`TimestampCN` 字段暂未实现（需要从 countersignature 中提取签名证书的 SubjectCN）。
3. **Issuer 匹配**：`findCertInStoreByIssuerAndSerial` 先匹配 SerialNumber，再匹配 Issuer raw bytes。若证书存储中有序列号冲突的理论情况（同一 CA 签发内部不可能），可能匹配到错误证书。
4. **XP 兼容**：`SignerOU` 字段不在测试覆盖范围内；`readAnsiString` 的回退限制为 64 字节。
5. **OID→HashAlgo 映射表**：硬编码在包内，不在运行时动态扩展。
6. **WoW64**：函数内部调用 `fs.NormalizePath` 处理 System32→Sysnative 重定向；CryptQueryObject 不受 WoW64 FS 重定向影响。
7. **CMSG_SIGNER_INFO 结构解析**：使用偏移量计算而非结构体序列化，通过 `unsafe.Sizeof(uintptr(0))` 在运行时选择 32/64 位布局。

## 与现有 API 的关系

- 保留 `SignatureInfo` / `VerifyFileSignature` 不动
- `SignerInfo` 是 `SignatureInfo` 的超集（多了 HashOID、HashAlgo、IsValid、StatusMsg 字段）
- `VerifyFileSignatures` 是 `VerifyFileSignature` 的多签名版本
