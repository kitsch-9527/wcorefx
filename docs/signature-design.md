# 文件数字签名验证模块

`sec.VerifyFileSignature(path)` 使用 Windows `WinVerifyTrustEx` 验证 PE/驱动文件的数字签名，并通过 `CryptQueryObject` 提取签名者证书信息。

## API

```go
func VerifyFileSignature(path string) (SignatureInfo, error)
```

- `error` 仅在**操作层面失败**时返回（文件不存在、权限不足等）
- "未签名"或"签名无效"**不属于错误**，体现在 `SignatureInfo.Status` 中

## SignatureInfo

| 字段 | 类型 | 说明 | 示例 |
|------|------|------|------|
| `Status` | `SignatureStatus` | unsigned / valid / invalid | `StatusValid` |
| `SubjectCN` | `string` | 签名者通用名称 | `"Microsoft Windows"` |
| `SubjectO` | `string` | 签名者组织 | `"Microsoft Corporation"` |
| `IssuerCN` | `string` | 颁发者通用名称 | `"Microsoft Windows Production PCA 2011"` |
| `IssuerO` | `string` | 颁发者组织 | `"Microsoft Corporation"` |
| `Serial` | `string` | 签名证书序列号（十六进制） | `"d604000000006a72..."` |
| `Timestamp` | `string` | RFC3339 时间戳 | `"2025-10-24T03:42:39Z"` |

SignatureStatus:

| 值 | 含义 |
|----|------|
| `StatusUnsigned` (0) | 文件未签名，或非 PE 格式 |
| `StatusValid` (1) | 签名有效 |
| `StatusInvalid` (2) | 签名存在但验证失败（篡改、证书不可信、已过期等） |

## 实现流程

```
VerifyFileSignature(path)
  ├─ verifyWithWinTrust(path)
  │   └─ WinVerifyTrustEx → HRESULT 映射
  │       ├─ TRUST_E_NOSIGNATURE (0x800B0100) → StatusUnsigned
  │       ├─ TRUST_E_SUBJECT_FORMAT_UNKNOWN (0x800B0003) → StatusUnsigned
  │       ├─ Success (0) → StatusValid, then extract signer info
  │       └─ Other errors → StatusInvalid
  │
  └─ extractSignerInfo(path) [only when StatusValid]
      ├─ CryptQueryObject → hStore (HCERTSTORE) + hMsg (HCRYPTMSG)
      ├─ Enum certs in store → last cert = signer cert (leaf)
      ├─ CertGetNameString → SubjectCN, SubjectO (OID 2.5.4.10)
      ├─ CertGetNameString (+ISSUER_FLAG) → IssuerCN, IssuerO
      └─ CertInfo.SerialNumber → hex string
```

## 设计决策

### （T, error）模式

遵循 Go 标准库惯例，`error` 只表示操作失败（I/O 错误、权限不足）。签名状态通过 `SignatureInfo.Status` 表达，调用方检查：

```go
info, err := sec.VerifyFileSignature(path)
if err != nil {
    // 操作失败：文件不存在、权限不足等
    return err
}
switch info.Status {
case sec.StatusUnsigned:
    // 文件未签名或非 PE
case sec.StatusValid:
    // 签名有效，info.SubjectCN 等有值
case sec.StatusInvalid:
    // 签名无效
}
```

### 零值有意义

`SignatureInfo{}` 零值中 `Status == StatusUnsigned`（零值），其余字段为空，调用方可安全地检查或显示。

### 签名者证书选取

使用 `CertEnumCertificatesInStore` 枚举证书，取最后一个。在 Authenticode 场景中，证书链依次为根 → 中间 CA → 叶子（签名者），叶子证书是最后一个。

`CERT_FIND_SIGNER` 在此场景不可靠（返回 `CRYPT_E_NOT_FOUND(0x80092004)`），故未使用。

### 颁发者字段

使用 `CertGetNameStringW` + `CERT_NAME_ATTR_TYPE (3)` 按 OID 提取 Organization。
注意：即使函数名带 `W` 后缀，`pvTypePara` 参数需要 **ANSI 字符串**（非 UTF-16）。

### 关于时间戳

`Timestamp` 字段使用 RFC 3161 TimeStampToken 提取签名时间。实现流程：

1. `CryptMsgGetParam(CMSG_SIGNER_UNAUTH_ATTR_PARAM)` 获取已解码的 `CRYPT_ATTRIBUTES` 结构
2. 遍历属性，寻找 OID `1.3.6.1.4.1.311.3.3.1`（SPC_RFC3161_OBJID）
3. 属性值为 DER-encoded PKCS7 ContentInfo（TimeStampToken）
4. 逐层解析 ContentInfo → SignedData → encapContentInfo → eContent → TSTInfo → genTime
5. 返回 RFC3339 格式字符串

已知限制：

- 小数秒被截断（e.g. `.072Z` → `Z`），因为 `time.RFC3339` 格式不含纳秒
- `encoding/asn1` 对含小数秒的 GeneralizedTime 会报 round-trip 警告，当前忽略

### 文件结构

| 文件 | 内容 |
|------|------|
| `signature.go` | 公开 API、类型定义、核心实现 |
| `crypt32.go` | crypt32.dll syscall 封装（`CryptMsgClose`）|
| `signature_test.go` | 测试（unsigned file + signed system DLL）|
| `security.go` | 移除旧的 `VerifyFileSignature`（单返回 error）|
