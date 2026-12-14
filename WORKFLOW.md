# 从密文样本到恢复结果

[返回首页](README.md) · [案例记录](CASE-STUDY.md) · [English](#offline-recovery-workflow)

## 手里的文件够不够

只需一份 `.sorry` 副本即可开始。没有密钥时能完成结构检查、分组和已有转储的密文关联。**恢复文件还需匹配的密钥。** 已有密钥时无需转储。不要把受影响的文件、转储、报告或密钥发到 GitHub。

| 已有材料 | 最多可以确认什么 |
| --- | --- |
| 只有密文 | 格式是否受支持、是否明显截断、是否与其他样本同组 |
| 密文与可信原件 | 有可核对的参照物。原件不会用于推算密钥 |
| 密文与一份或多份已有 DMP | 完整的密文封装是否曾出现在转储中 |
| 密文与已取得的适用密钥 | 逐条验证和输出解密内容 |
| 密文、适用密钥与可信原件或摘要 | 额外检查整份输出是否符合预期 |

<a id="existing-dumps"></a>

## 到哪里找已有的 MSBuild (2).DMP

在[这个案例](CASE-STUDY.md)中，用户在原服务器上已经留存了多份进程转储，并在重装前把其中一份复制到另一台电脑。记录能确认该文件曾在当时的 Windows 用户临时目录中，但无法确认最初由哪个工具生成。`(2)` 只是这份文件名的一部分，其他设备上的文件名和目录可能不同。

1. **先看当时保留的资料。** 在你有权访问的事件归档、转存目录或原系统备份副本中，用文件资源管理器搜索 `MSBuild*.dmp`。若当时改过文件名，可在同一归档内搜索 `*.dmp`，根据采集记录、时间和来源电脑确认归属。不要从网上下载同名转储。
2. **若由别人处置过事件，** 向负责当时事件的管理员或响应人员索取已经保存的副本，说明原电脑和事发时间。请使用私密渠道。转储可能包含内存中的业务内容，切勿上传到公开问题区。
3. **只用相关副本做关联检查。** 保留原件，复制一份到解压目录下的 `Input`，同时放入同一事件的 `.sorry` 副本。双击 `Start-Recovery.cmd`，查看最新结果目录中 `report.json` 的 `evidence`。文件名无需改成 `MSBuild (2).DMP`。匹配仅表示出现过相同密文。
4. **找不到也可以继续。** [微软说明](https://learn.microsoft.com/en-us/visualstudio/debugger/using-dump-files?view=visualstudio)指出，转储记录特定时刻的进程状态。重装后重新启动同名程序不能重现当时的内存。不要为了制作转储重新运行可疑程序。可只放密文做检查，或同时提供已有的匹配密钥直接恢复。

## 1. 在干净电脑上准备材料

- 如果感染仍在发生，请先让有权限的响应团队处置。保留原始证据及其采集记录，只在副本上操作。参考 [CISA 勒索软件事件响应指南](https://www.cisa.gov/stopransomware/ransomware-guide)。
- 若已保存多个转储，保留原文件名，避免把同一进程的不同时间点混为一谈。请勿为获取转储而重新运行可疑程序。
- 核对安装包来源和 SHA-256。解压到本地私密目录。选择支持硬链接的文件系统，确保有足够空间。避免公共共享盘、云同步目录及源码仓库。
- 若尚无密钥，向保管已有恢复材料的人员或获授权的响应团队查询可用密钥及其适用范围。也可通过 [No More Ransom](https://www.nomoreransom.org/en/decryption-tools.html) 核对是否有适用的官方恢复工具。本工具不会连接这些站点。

## 2. 放入文件，双击运行

示例 A 适用于一批文件和一份现成的会话密钥。转储、可信原件均可省略。

```text
Start-Recovery.cmd
sorry-decryptor.exe
Input/
  document.pdf.sorry
  document.pdf.sorry.original
  archive.bin.rox.sorry
  session.pem
  MSBuild (2).DMP
```

示例 B 适用于一个文件和该文件自己的 AES 密钥。最后一行是可选的可信明文摘要。

```text
Input/
  invoice.bin.sorry
  invoice.bin.sorry.key
  invoice.bin.sorry.sha256
```

首次启动若没有样本，会创建并打开 `Input`。放好副本后再双击 **Start-Recovery.cmd**。也可以运行 `sorry-decryptor.exe recover ".\Input"`。无需管理员权限。仅处理顶层文件，不递归，不修改输入，不自动运行恢复出来的任何程序。

## 3. 程序如何处理

```mermaid
flowchart TD
    A["读取 .sorry 副本"] --> B{"格式和记录边界有效？"}
    B -->|否| C["记录失败并继续其他文件"]
    B -->|是| D["按密文封装摘要分组"]
    D --> E["如有 DMP 则比对密文并单独记录"]
    E --> F{"提供了适用密钥？"}
    F -->|否| G["NEED_KEY"]
    F -->|是| H["逐记录认证，写入临时文件"]
    H --> I{"认证通过？"}
    I -->|否| C
    I -->|是| J{"有可信原件或摘要？"}
    J -->|否| K["AUTHENTICATED"]
    J -->|是| L{"整份 SHA-256 一致？"}
    L -->|否| C
    L -->|是| M["VERIFIED"]
    K --> N["保存为新文件"]
    M --> N
    N --> O["生成本地报告"]
    C --> O
    G --> O
```

1. [recover.go](recover.go) 读取普通文件副本，使用 [container.go](container.go) 验证文件头、长度、结束标记和文件尾。按 2,048 字节加密封装的 SHA-256 在本次运行中编号。分组编号仅对本次报告有效。
2. [evidence.go](evidence.go) 在用户主动放入的既有转储中比对整段加密封装。报告仅记录转储文件名、组号、完整原始字节或两种 Base64 表示是否匹配，以及读取错误。程序不连接进程、不寻找或导出秘密、不保存转储内容和附近字节。
3. `example.bin.sorry` 优先使用 `example.bin.sorry.key`，其次是仅限单样本的 `file.key`，最后才是 `session.pem`。前两种必须恰好是 32 字节二进制数据。会话私钥必须为未加口令的 2048 位 RSA PKCS#1 或 PKCS#8 PEM。指定的优先密钥无效时请修正该文件。不同会话的材料可分目录运行。
4. 可选的 `.sorry.sha256` 只放一行 64 位十六进制摘要。可选的 `.sorry.original` 放可信原件副本。两者同时提供时必须相符。若原文件多层加密，参照物必须是仅移除最外层后应得到的内容。
5. 密钥解封装和 AES-GCM 认证按 [FORMAT.md](FORMAT.md) 执行。临时输出与最终文件在同一目录。只有认证和所有已指定的摘要检查通过后才创建正式文件名。异常中断可能留下敏感的 `.partial` 文件。
6. 每次运行在输入目录旁新建 `Result-*`。成功的文件进入 `files`，完整状态写入 `report.json`。报告包含本地文件名及恢复内容摘要，请留在本地。

## 4. 读懂结果

| 结果 | 含义和处理建议 |
| --- | --- |
| `ENVELOPE_MATCH_ONLY` | 转储含对应密文。不能据此判定有可用密钥 |
| `NO_MATCH` | 未见完整封装。即使未匹配，程序仍会使用已提供的密钥 |
| `DUMP_READ_FAILED` | 转储不可读取。检查副本是否为可访问的普通文件 |
| `NEED_KEY` | 没有适用的命名密钥文件。保留材料供授权人员处理 |
| `UNSUPPORTED_OR_DAMAGED` | 无法读取、格式不符、截断或不属于限定构建的分组 |
| `INVALID_KEY_FILE` | 密钥格式或长度不符合要求 |
| `INVALID_REFERENCE` | 参照材料不可读取、格式无效或彼此矛盾 |
| `AUTH_FAILED` | 密钥不匹配或密文损坏。不会发布该文件 |
| `DIGEST_MISMATCH` | 所得完整内容与预期不符。核对参照物及加密层级 |
| `UNSAFE_NAME`、`READ_OR_WRITE_FAILED` | 检查文件名、空间、硬链接支持以及本地读写权限 |
| `AUTHENTICATED` | 现存记录均通过认证。仍可能存在整块截尾，需另核实完整性 |
| `VERIFIED` | 认证通过，且完整解密流的 SHA-256 与可信参照一致 |

只要有缺密钥、文件失败或转储读取失败，命令都会返回非零退出码。其他成功文件会保留。缺密钥时靠增加同组密文数量不会自动生成密钥。

## 5. 使用恢复文件

保留原始副本。独立检查内容和业务一致性。若输出仍以 `.rox` 结尾，说明还有另一层需要独立处理。只有具备适用的另一把密钥时，才考虑使用 [ROX Decryptor](https://github.com/zhaochong655-prog/rox-decryptor) 检查支持情况。

---

# Offline recovery workflow

### Finding existing dumps

The [case study](CASE-STUDY.md#recovery-case-study) used a dump already saved on the original machine and copied elsewhere before reinstallation. Its name and the original user's temporary directory were specific to that incident. The record does not establish which tool originally produced it.

Search retained incident folders or authorized backup copies for `MSBuild*.dmp` in File Explorer. If files were renamed, check `*.dmp` against the collection time and source machine. Alternatively, ask the incident responder for an existing copy through a private channel. Keep dump files private. Do not download unrelated dumps or rerun suspicious software.

Place a relevant copy alongside a related `.sorry` file in `Input`, run the launcher and review `evidence` in the new report. The filename need not match the example. A dump reflects [one moment in a process](https://learn.microsoft.com/en-us/visualstudio/debugger/using-dump-files?view=visualstudio). If none was preserved, skip this optional check.

### Running the recovery

1. Work on private copies in an isolated, trusted environment. Preserve original evidence. Do not rerun suspicious programs to obtain additional dumps.
2. Place one or more `.sorry` files in `Input`. Optional existing `.DMP` copies are checked for complete ciphertext matches only. See the [case study](CASE-STUDY.md#recovery-case-study). Neither a match nor an original file produces a decryption key.
3. Supply a matching `session.pem` or the per-file binary key named after the full encrypted filename plus `.key`. The per-file key has priority. With one input, `file.key` also works. Contact the authorized responder or key custodian if necessary.
4. If available, append `.original` or `.sha256` to the encrypted filename for a trusted reference copy or its 64-digit digest. The reference must correspond to the next inner layer.
5. Run **Start-Recovery.cmd** or `./sorry-decryptor recover ./Input`. Read `Result-*/report.json`. The tool checks each record and publishes successful files under `files`. A failed file, absent key or unreadable dump gives a nonzero exit status without discarding other successes.
6. `AUTHENTICATED` covers the records present. `VERIFIED` also requires an independent whole-file digest match. Check application consistency separately and keep reports, keys and all recovery material private.
