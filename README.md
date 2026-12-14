# Sorry Decryptor

离线恢复工具，处理一种以 `0xFF` 开头的 `.sorry` 文件格式。提供格式检查、持钥验证、单文件解密、批量恢复和本地构建。只使用 Go 标准库。

**先用一份 `.sorry` 副本就能开始检查。** 若已有相关的 `.DMP` 副本，程序还可以检查两者是否关联。实际解密需要匹配的 RSA 会话私钥或单文件 AES 密钥。仅凭扩展名、密文、原件或转储命中结果不能保证解密。

[下载 Windows x64 版](https://github.com/zhaochong655-prog/sorry-decryptor/releases/latest) · [完整处理流程](WORKFLOW.md) · [MSBuild (2).DMP 案例](CASE-STUDY.md) · [English](README.en.md) · [文件格式](FORMAT.md) · [MIT 许可](LICENSE)

## Windows 双击恢复

**到哪里找 `MSBuild (2).DMP`？** 这是一次事件中已经保存的进程转储文件名，安装包里没有这份文件。请先查找当时留下的[转储副本或备份](WORKFLOW.md#existing-dumps)。没有转储也可以直接使用密钥恢复。

1. 下载 [Windows x64 ZIP](https://github.com/zhaochong655-prog/sorry-decryptor/releases/download/v1.1.0/sorry-decryptor-v1.1.0-windows-amd64.zip)，完整解压到私密的本地目录。双击 **Start-Recovery.cmd** 打开 `Input`。
2. 放入一份或多份 `.sorry` 副本。按下表添加你已有的材料。无需上传任何文件。
3. 再次双击 **Start-Recovery.cmd**。查看新建的 `Result-*\report.json` 和 `Result-*\files\`。每次运行都生成独立的结果目录。

| 放入 Input 的文件 | 程序能做什么 |
| --- | --- |
| `example.bin.sorry` | 检查结构、统计记录、按加密封装分组 |
| 另附 `MSBuild (2).DMP` 等已有转储（可选） | 只比对完整的密文封装，报告关联，不提取私钥 |
| 另附 `session.pem`（RSA 会话私钥） | 逐文件试解并检查所有记录的认证标签 |
| 或附 `example.bin.sorry.key`（32 字节原始 AES） | 只尝试与它同名的文件。仅有一个样本时也可命名为 `file.key` |
| 另附 `example.bin.sorry.original` 或 `example.bin.sorry.sha256`（可选） | 对成功试解的结果核对可信原件或其 SHA-256 |

**看结果时先看每个文件的状态。** `ENVELOPE_MATCH_ONLY` 仅表示转储里出现过对应密文。`NEED_KEY` 表示缺少密钥。`AUTHENTICATED` 表示现存记录均通过认证。`VERIFIED` 还要求整份结果与提供的可信摘要或原件匹配。没有密钥时请保留原件和已有转储，在私密渠道联系获授权的事件响应人员。

公开程序不从感染机或内存转储提取密钥。如何看待转储命中、哪些步骤能复现、哪些材料还缺，请看 [完整处理流程](WORKFLOW.md) 和 [案例记录](CASE-STUDY.md)。

## 1. 获取或生成解密器

Windows 64 位（x64）用户也可在解压目录打开 PowerShell，运行 `.\sorry-decryptor.exe recover ".\Input"` 或使用第 2 步以后的单项命令。

在干净的电脑上安装 [Go](https://go.dev/doc/install)（1.23 或更高版本）。下载仓库 ZIP 并解压，进入包含 `go.mod` 的目录。Windows 可直接双击 **build.cmd**。也可以在 PowerShell 运行以下命令。

```powershell
go run build.go
.\sorry-decryptor.exe --help
```

构建器先运行合成测试，然后生成当前操作系统和架构的程序，并打印 SHA-256。已存在同名程序时用 `-out` 指定新文件。Linux 和 macOS 可执行 `go run build.go`，随后运行 `./sorry-decryptor`。

如只想处理与某份样本同组的文件，可另生成一个限定分组的版本。

```powershell
go run build.go -sample "D:\copies\example.bin.sorry" -out "sorry-one-group.exe"
```

这个选项只读取样本头，把会话封装的 SHA-256 写入程序作为筛选条件。它不会嵌入密钥，也不会验证样本正文。分组指纹可能关联同一次事件，限定版请自己保管。

## 2. 先检查一个副本

仅处理自己拥有或获准恢复的文件。保留原件，使用本地副本。密钥和待恢复数据都应存放在仓库之外。示例路径需替换为实际路径，参数放在输入路径前。

```powershell
.\sorry-decryptor.exe inspect "D:\copies\example.bin.sorry"
```

`structure=OK authenticated=false` 表示记录长度和结束标记可解析。没有验证密钥或文件内容。

## 3. 验证和解密

| 你已有的材料 | 使用方式 |
| --- | --- |
| 与该批文件匹配的 2048 位 RSA 会话私钥 | `-rsa` 后接未加口令的 PKCS#1 或 PKCS#8 PEM 文件路径 |
| 单个文件的 32 字节 AES-256 原始密钥 | `-key` 后接二进制密钥文件路径，不能用十六进制文本代替 |

下例先做内存验证，再将结果写到新文件。输出文件的父目录须已存在。

```powershell
.\sorry-decryptor.exe verify -rsa "D:\private\session.pem" "D:\copies\example.bin.sorry"
.\sorry-decryptor.exe decrypt -rsa "D:\private\session.pem" -out "D:\result\example.bin" "D:\copies\example.bin.sorry"
```

若持有单文件密钥，可用以下命令替换上面的解密命令。

```powershell
.\sorry-decryptor.exe decrypt -key "D:\private\example.key" -out "D:\result\example.bin" "D:\copies\example.bin.sorry"
```

若已知移除这一层后的可信 SHA-256，在 `verify` 或 `decrypt` 的输入文件前加 `-sha256` 和 64 位十六进制摘要。逐块认证本身无法检测所有整块截尾情况。

## 4. 批量恢复

```powershell
.\sorry-decryptor.exe batch -rsa "D:\private\session.pem" -out "D:\recovered-new" "D:\copies"
```

- 输出目录必须尚不存在。只处理输入目录顶层的普通 `.sorry` 文件，不递归。每个成功的文件仅去掉最后一个 `.sorry` 后缀。
- 文件逐一处理。某个文件失败时继续其他文件。退出码 0 表示命令成功，1 表示出错、部分失败或有跳过。已成功输出的文件保留。
- `example.mdf.rox.sorry` 会得到 `example.mdf.rox`。内层可能仍有加密或损坏，本工具不修复数据库。
- 在仅自己可访问且支持硬链接的本地目录（例如 NTFS）构建和输出。工具先写临时文件，认证通过后才创建正式文件名，拒绝覆盖。异常断电或强制退出后，目录中可能有含敏感数据的 `.partial` 文件，勿分享或当成完整结果。

## 故障与反馈

`unsupported .sorry header` 表示文件头不符合本项目支持的格式。`authentication failed` 可能与密钥、变种或文件损坏有关。不要跳过认证。该程序只适用于本机离线恢复，请勿将它部署为网络解密接口。

提交问题时仅提供操作系统、版本、命令名称和脱敏错误信息。请勿上传私钥、密钥文件、内存转储、业务样本、真实路径、完整日志或可关联事件的指纹。本项目不包含密钥提取工具、受害者数据或万能密钥。

## 开发验证

```sh
go test -count=1 -cover ./...
go vet ./...
```

测试使用公开测试向量和临时合成数据。覆盖多块文件、错误密钥、认证失败、截断、输出冲突、分组筛选及批量部分失败。
