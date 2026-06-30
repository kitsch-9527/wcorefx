# sec 多签名枚举 — 审查报告

## 结论

**已批准**（1 个 bug 已修复，无未解决问题）

---

## 审查清单

### [x] CMSG_SIGNER_INFO 64-bit 布局 — 发现并修复 bug

**发现**：64 位布局中 `IssuerCB` 偏移值为 4，实际应为 8。

原因：`CMSG_SIGNER_INFO` 的第二个字段 `Issuer`（`CERT_NAME_BLOB` = `CRYPT_DATA_BLOB`）在 64 位上有 8 字节对齐要求（因含指针成员 `pbData`），因此在 `dwVersion`（4 字节）之后编译器插入 4 字节 padding：

```
offset 0: dwVersion         (4 bytes)
offset 4: padding           (4 bytes)  ← Issuer 的 alignof=8
offset 8: Issuer.cbData     (4 bytes)  ← 原代码从这里读成 offset 4
offset 12: padding          (4 bytes)
offset 16: Issuer.pbData    (8 bytes)
...
```

**影响**：`IssuerCB: 4` 读到的是 padding 字节（典型值为 0），导致 `issuerBytes` 为 nil，`findCertInStoreByIssuerAndSerial` 跳过颁发者比对，仅靠序列号匹配证书。SubjectCN/IssuerCN/Serial 仍能正确提取（序列号匹配成功），因此测试未暴露此问题。

**修复**：`signer.go:114` 中 `IssuerCB: 4` → `IssuerCB: 8`

其余所有偏移值已验证正确：
| 偏移值 | 代码值 | 理论值 | 状态 |
|--------|--------|--------|------|
| IssuerCB | 8（已修复） | 8 | 已修复 |
| IssuerPB | 16 | 16 | 正确 |
| SerialCB | 24 | 24 | 正确 |
| SerialPB | 32 | 32 | 正确 |
| HashOID | 40 | 40 | 正确 |
| UnauthCAttr | 120 | 120 | 正确 |
| UnauthRAttr | 128 | 128 | 正确 |
| Size | 136 | 136 | 正确 |

### [x] 多签名枚举循环 — 无问题

循环 `for i := 0; ; i++` 的终止条件：
- `cryptMsgGetParam` 返回 error（超出索引时 Windows 返回 CRYPT_E_INVALID_INDEX）
- `len(siData) < offsets.Size`（数据异常保护）
- `cryptMsgGetParam` 返回 `nil, nil`（size=0）→ `len(nil) < offsets.Size` → break

不存在死循环风险。

### [x] 签名有效时 Signers 非空 — 正确

- 内嵌签名文件通过 WinVerifyTrust 后调用 `enumerateSigners`，至少能找到一个签名者
- Catalog 签名的文件：`CryptQueryObject` 失败 → 返回空的 `FileSignature{}`（非错误，符合设计）
- `signers` slice 在 nil 时保证非 nil（`signers = []SignerInfo{}`）

### [x] XP 兼容 — 可接受

| API | 加载方式 | XP 可用性 |
|-----|----------|-----------|
| `CryptMsgGetParam` / `CryptMsgClose` | `winapi.NewProc` 懒加载 | XP SP2+ |
| `CryptQueryObject` / `WinVerifyTrustEx` | `golang.org/x/sys/windows` 预加载 | XP SP2+ |
| `CertCloseStore` / `CertEnumCertificatesInStore` / `CertGetNameString` / `CertFreeCertificateContext` | `golang.org/x/sys/windows` 预加载 | XP+ |

`golang.org/x/sys/windows` 使用 `MustLoadDLL`（非懒加载），但所有调用的函数均在 XP SP2+ 上可用。新 API 单独增加的懒加载函数通过 `winapi.NewProc`，无 XP 风险。

### [x] WoW64 — 正确

`VerifyFileSignatures` 首行调用 `fs.NormalizePath(path)`，在 WoW64 下将 `\System32\` 替换为 `\Sysnative\`。`verifyWithWinTrust` 中也有冗余调用（幂等）。

### [x] 已有的单签名 API 未被破坏 — 确认

- `SignatureInfo` / `VerifyFileSignature` 未修改
- `TestVerifySignedSystemDLL_ReturnsValidWithSignerInfo` — 通过
- `TestVerifyUnsignedFile_ReturnsUnsignedStatus` — 通过
- `TestVerifyFileSignatures_ConsistentWithVerifyFileSignature` — 通过（新旧 API 的 SubjectCN/SubjectO/IssuerCN/IssuerO 一致）

### [x] 测试覆盖 — 充分（有已知限制）

8 个测试用例覆盖：

| 测试 | 场景 |
|------|------|
| `TestVerifyFileSignatures_KnownSignedFile_ReturnsAtLeastOneSigner` | kernel32.dll → >=1 签名者 |
| `TestVerifyFileSignatures_UnsignedFile_ReturnsEmptySigners` | 未签名文件 → 空列表 |
| `TestVerifyFileSignatures_NonExistentPath_ReturnsError` | 路径不存在 → error |
| `TestVerifyFileSignatures_MultipleSigners_ReflectsAllSigners` | 所有签名者 IsValid=true |
| `TestVerifyFileSignatures_SigningTime_NotEmpty` | SigningTime 为 RFC3339 |
| `TestSignerInfo_ZeroValues` | 零值类型 |
| `TestFileSignature_ZeroValues` | 零值类型 |
| `TestVerifyFileSignatures_ConsistentWithVerifyFileSignature` | 向后兼容 |

**已知限制**：当前系统（Win11）的 kernel32.dll 只有 1 个签名者，`TestVerifyFileSignatures_MultipleSigners_ReflectsAllSigners` 仅验证了单签名场景。双签名（SHA1+SHA256）枚举路径在逻辑上正确（`CryptMsgGetParam(CMSG_SIGNER_INFO_PARAM, i)` 枚举），但缺少实际测试数据。这是 handoff 中已记录的已知限制。

## 已修改文件

- `E:\code\go\wcorefx\sec\signer.go` — 修复 64-bit 布局 `IssuerCB` 偏移值 4→8

## go test 结果

全部 28 个测试通过（含修复后的回归测试）。
