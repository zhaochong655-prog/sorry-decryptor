# Sorry Decryptor

An offline recovery tool for **one** file format with the `.sorry` suffix. It uses only the Go standard library. Use it on copies of files you own or have authorization to recover.

**You need a matching key to decrypt.** Building a program cannot recover a missing key. With only the affected file you can run `inspect` to check its structure. This tool removes one outer layer. For example, the result of recovering `example.bin.rox.sorry` may still be encrypted as `example.bin.rox`.

[中文说明](README.md) · [Format and limitations](FORMAT.md) · [MIT license](LICENSE)

## Get the program

For Windows x64, extract the ZIP from [Releases](https://github.com/zhaochong655-prog/sorry-decryptor/releases) and open PowerShell in the extracted folder.

To build from source, install [Go](https://go.dev/doc/install) 1.23 or newer. In the directory with `go.mod`, double-click `build.cmd` on Windows or run the following command on Windows, Linux or macOS.

```sh
go run build.go
```

The builder runs the synthetic tests, builds a native executable and prints its SHA-256. Choose a fresh output path with `-out` for a second build. The optional command below restricts the program to files with a matching header fingerprint.

```sh
go run build.go -sample example.bin.sorry -out one-group.exe
```

The filter reads the header only. It embeds the SHA-256 of the session envelope and still needs a key at runtime. Keep group-specific builds private.

## Use a local copy

Keep keys, original files and results outside your checkout. Replace the example paths below. Put options before the input path. On Linux and macOS use `./sorry-decryptor` in place of `.\sorry-decryptor.exe`.

```powershell
.\sorry-decryptor.exe inspect "D:\copies\example.bin.sorry"
.\sorry-decryptor.exe verify -rsa "D:\private\session.pem" "D:\copies\example.bin.sorry"
.\sorry-decryptor.exe decrypt -rsa "D:\private\session.pem" -out "D:\result\example.bin" "D:\copies\example.bin.sorry"
.\sorry-decryptor.exe batch -rsa "D:\private\session.pem" -out "D:\new-results" "D:\copies"
```

- `inspect` checks framing without authenticating any content. `verify` authenticates records without saving output.
- `-rsa` expects a single unencrypted 2048-bit session RSA private key in a PKCS#1 or PKCS#8 PEM file. For a single file, `verify` and `decrypt` also accept `-key` with the path to a binary file of exactly 32 bytes containing the corresponding AES key.
- If you have a trusted SHA-256 of the expected inner file, pass `-sha256` followed by its 64 hex digits to `verify` or `decrypt`. This detects missing complete trailing records that per-record authentication alone cannot detect.
- `decrypt` needs a new filename in an existing directory. `batch` needs a new directory. It scans the top level only and removes just the final `.sorry` suffix. Successful files survive a partial failure. Exit code 1 indicates failure or skipped entries, 0 indicates success.
- Build and recover on a private, local filesystem with hard links, such as NTFS. No existing output is overwritten. A crash or forced exit may leave sensitive incomplete `.partial` files.

## Development and support

Run `go test -count=1 -cover ./...` and `go vet ./...` in the source directory. Tests use synthetic data. Report problems with the OS, version, command name and a redacted error. Never post keys, real files, memory dumps, private paths, full logs or fingerprints. Keep the program offline. Do not offer it as a decryption service.
