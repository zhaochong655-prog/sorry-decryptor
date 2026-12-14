# 一次文件恢复的证据与局限

[English](#recovery-case-study)

以下内容摘自既有的脱敏报告。历史现场比对和私下恢复均由独立流程完成。公开版可以复核密文关联，并在另行提供密钥后尝试恢复。

**v1.1.0 复测**　将 6 份本地密文样本及两份已有转储交给 `recover`，不提供密钥。结果为同一组，`MSBuild.DMP` 未命中，`MSBuild (2).DMP` 命中完整原始字节及 UTF-16LE Base64。报告的 `need_key` 为 6，`recovered` 为 0。复测覆盖了转储关联。下文的 8 段计数及 `ExactInitMatches` 来自历史日志，公开版不输出这两个值。

## 报告记录了什么

- **文件头比对**　参考样本与 10 个待恢复文件中，各有一段 2,048 字节的加密字段。该字段的 SHA-256 摘要在所有样本中一致。比对范围仅限这个字段。
- **转储比对**　在用户提供的 6 份转储中，仅 `MSBuild (2).DMP` 同时命中了完整的原始字节和以 UTF-16LE 编码的 Base64 文本。以 ASCII 编码的 Base64 文本未命中。分段复核中 8 段全部命中。其余 5 份转储均无命中。
- **恢复记录**　另一次私下恢复的日志记录了 `ExactInitMatches=1`，随后文件恢复成功。恢复后的文件名仍可能带有 `.rox` 后缀。该计数属于私下流程，不能用作公开工具的验收标准。

## 如何确认恢复成功

加密字段命中只表明相同的密文字节出现过，无法据此得到可用密钥。应单独验证解密结果。对有可信原件的样本，逐字节比对恢复内容与原件。对采用 GCM 的文件，确认认证标签验证通过。文件名或后缀本身无法证明内容已恢复。

## 交给授权人员处理

保留原始密文、转储、日志和可信原件，限制访问，只在副本上操作。授权响应人员可通过安全渠道提供已备妥的 2,048 位 RSA 私钥（未加密的 PKCS#1 或 PKCS#8 PEM），或适用于指定文件的 32 字节原始 AES 密钥。密钥和转储均应保密，请勿上传到公开仓库或问题区。缺少适用密钥或验证失败时，保留现场并联系获授权的事件响应或数据恢复人员。

---

# Recovery case study

This summary draws on a redacted report. The comparisons and private recovery took place outside the public tool. The reported matches alone cannot decrypt a file.

A separate v1.1.0 run with six encrypted samples and two existing dumps reproduced the full raw and UTF-16LE matches for the second dump only. Without an external key, all six samples were reported as `NEED_KEY`. The historical split count and `ExactInitMatches` counter are not part of the public workflow.

## What the report recorded

- **File headers.** The reference sample and 10 affected files had the same SHA-256 digest for an opaque 2,048-byte encrypted header field. The comparison covered only that field.
- **Dump comparisons.** Of six user-supplied dumps, only `MSBuild (2).DMP` matched both the complete raw field and its Base64 text encoded as UTF-16LE. The ASCII encoding of the Base64 text did not match. A separate split check matched all eight parts. The other five dumps had no matches.
- **Recovery log.** A separate private process reported `ExactInitMatches=1` and subsequently recovered files. Recovered filenames may still end in `.rox`. The counter belongs to that private process and is not an acceptance criterion for the public tool.

## Verifying recovery

A match establishes that the same ciphertext appeared elsewhere. It supplies no usable key. Verify decryption independently. Where a trusted original exists, compare the recovered bytes with it. For files using GCM, confirm that authentication tag verification succeeds. A filename or extension alone cannot establish recovery.

## Preservation and referral

Preserve the original encrypted files, dumps, logs and trusted originals. Restrict access and work on copies. An authorized responder can supply a ready-to-use 2,048-bit RSA private key in unencrypted PKCS#1 or PKCS#8 PEM format, or a raw 32-byte AES key for a specific file, through a secure channel. Keep keys and dumps private and out of public repositories and issue trackers. If the appropriate key is unavailable or verification fails, preserve the evidence and consult an authorized incident responder or data recovery specialist.
