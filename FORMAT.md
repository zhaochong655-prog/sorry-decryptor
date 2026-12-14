# Supported container and verification limits

This describes the subset accepted by version 1.0.0. A filename extension alone cannot identify the format. Offsets are zero-based. All four-byte integers are unsigned and big-endian.

| Offset | Bytes | Meaning |
| ---: | ---: | --- |
| 0 | 1 | Marker `FF` |
| 1 | 4 | Expected length 2048 |
| 5 | 2048 | Opaque session envelope |
| 2053 | 4 | Expected length 256 |
| 2057 | 256 | Wrapped per-file material |
| 2313 | variable | Length-prefixed records, then a zero length and EOF |

## Reading the records

The group fingerprint is the SHA-256 of the 2048-byte field. The reader treats this field as opaque. A match only provides a way to group files.

With the supplied RSA session key the reader unwraps the 256-byte field using RSA-2048 PKCS#1 v1.5. It uses the first 32 unwrapped bytes for AES-256. A supplied raw 32-byte file key bypasses this step. This legacy padding scheme is only supported for compatibility. Keep the tool offline and never expose error or timing behavior as a remote API. See the [Go RSA documentation](https://pkg.go.dev/crypto/rsa#DecryptPKCS1v15).

The reader accepts 1 through 4,294,967,295 records. Each four-byte length counts the ciphertext and the final 16-byte [GCM](https://pkg.go.dev/crypto/cipher#NewGCM) tag. It must be between 17 and 65,552 inclusive. Only the last record may be shorter than 65,552 bytes. The 12-byte nonce is the zero-based record index in big-endian form. No additional authenticated data is supplied.

## What a successful check means

| Operation | Checks |
| --- | --- |
| `inspect` | Header shape, optional group filter, lengths, terminator and EOF |
| `verify` | All structural checks plus each record's authentication tag |
| `decrypt` | Same checks as verification, with publication at a new path after success |
| `-sha256` | Additional match against a trusted digest of the entire inner file |

The record tags do not authenticate the outer header, filename or total record count. Loss of complete trailing records followed by a valid terminator can go undetected without an independent digest. A digest printed by this program describes the recovered bytes. It cannot establish completeness on its own.

The tool does not interpret the inner file, remove additional layers, validate application data or recover missing keys. Tests in [recovery_test.go](https://github.com/zhaochong655-prog/sorry-decryptor/blob/main/recovery_test.go) include an independent AES-GCM vector, generated multi-record samples and rejection cases.
