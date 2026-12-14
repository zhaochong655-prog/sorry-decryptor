// SPDX-License-Identifier: MIT
package main

import (
	"bufio"
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"strings"
)

// Set by build.go only for group-specific builds. A group is a filter, not a secret.
var boundGroup string

const (
	chunkSize  = 65536
	tagSize    = 16
	maxRecords = 1<<32 - 1
)

var errAuth = errors.New("authentication failed: check the key, file variant and file integrity")
var errDigest = errors.New("inner file does not match the supplied SHA-256")

type material struct {
	rsaKey  *rsa.PrivateKey
	fileKey []byte
}

// Keys stay external to both the project and the built executable.
func loadKey(pemPath, rawPath string) (*material, error) {
	if (pemPath == "") == (rawPath == "") {
		return nil, errors.New("supply exactly one of -rsa (PEM path) or -key (32-byte binary file path)")
	}
	path := pemPath
	if path == "" {
		path = rawPath
	}
	f, err := openRegular(path)
	if err != nil {
		return nil, errors.New("cannot open key file; supply a path, not the key itself")
	}
	defer f.Close()
	const limit = 16384
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, errors.New("cannot read key file")
	}
	defer clear(data)
	if rawPath != "" {
		if len(data) != 32 {
			return nil, errors.New("expected a 32-byte binary file key")
		}
		return &material{fileKey: bytes.Clone(data)}, nil
	}
	if len(data) > limit {
		return nil, errors.New("PEM file too large")
	}
	block, rest := pem.Decode(data)
	if block == nil || len(bytes.TrimSpace(rest)) != 0 || len(block.Headers) != 0 {
		return nil, errors.New("expected a single unencrypted RSA PEM key (PKCS#1 or PKCS#8)")
	}
	defer clear(block.Bytes)
	var key *rsa.PrivateKey
	switch block.Type {
	case "RSA PRIVATE KEY":
		key, err = x509.ParsePKCS1PrivateKey(block.Bytes)
	case "PRIVATE KEY":
		var k any
		k, err = x509.ParsePKCS8PrivateKey(block.Bytes)
		key, _ = k.(*rsa.PrivateKey)
	}
	if err != nil || key == nil || key.N.BitLen() != 2048 || key.Validate() != nil {
		return nil, errors.New("expected a valid 2048-bit RSA private key")
	}
	return &material{rsaKey: key}, nil
}

func (m *material) gcm(wrapped []byte) (cipher.AEAD, error) {
	key := m.fileKey
	if m.rsaKey != nil {
		// Legacy format only. Do not expose this local operation as a service.
		plain, err := rsa.DecryptPKCS1v15(nil, m.rsaKey, wrapped)
		defer clear(plain)
		if err != nil || len(plain) < 32 {
			return nil, errAuth
		}
		key = plain[:32]
	}
	if len(key) != 32 {
		return nil, errAuth
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, errAuth
	}
	return cipher.NewGCM(block)
}

type report struct {
	group   string
	records uint64
	size    uint64
	sum     string
}

func readHeader(r io.Reader) (string, []byte, error) {
	var header [2313]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		return "", nil, fmt.Errorf("incomplete header: %w", err)
	}
	if header[0] != 0xff || binary.BigEndian.Uint32(header[1:5]) != 2048 || binary.BigEndian.Uint32(header[2053:2057]) != 256 {
		return "", nil, errors.New("unsupported .sorry header")
	}
	id := fmt.Sprintf("%x", sha256.Sum256(header[5:2053]))
	if boundGroup != "" && id != boundGroup {
		return "", nil, errors.New("different group from this build's sample")
	}
	return id, header[2057:], nil
}

// A nil key only checks framing. No record length is allowed to drive allocation.
func process(in io.Reader, out io.Writer, m *material, expected string) (res report, err error) {
	r := bufio.NewReaderSize(in, chunkSize+tagSize)
	group, wrapped, err := readHeader(r)
	if err != nil {
		return res, err
	}
	res.group = group
	var g cipher.AEAD
	if m != nil {
		g, err = m.gcm(wrapped)
		if err != nil {
			return res, err
		}
	}
	hash := sha256.New()
	buf := make([]byte, chunkSize+tagSize)
	defer clear(buf)
	var word [4]byte
	short := false
	for {
		if _, err = io.ReadFull(r, word[:]); err != nil {
			return res, fmt.Errorf("missing record length or terminator: %w", err)
		}
		n := binary.BigEndian.Uint32(word[:])
		if n == 0 {
			if res.records == 0 {
				return res, errors.New("empty record stream")
			}
			if _, err = r.ReadByte(); err != io.EOF {
				return res, errors.New("expected EOF after terminator")
			}
			break
		}
		if short || n <= tagSize || n > chunkSize+tagSize || res.records >= maxRecords {
			return res, fmt.Errorf("unexpected record length or count at record %d", res.records+1)
		}
		short = n < chunkSize+tagSize
		data := buf[:n]
		if _, err = io.ReadFull(r, data); err != nil {
			return res, fmt.Errorf("incomplete record %d: %w", res.records+1, err)
		}
		if g != nil {
			var nonce [12]byte
			binary.BigEndian.PutUint64(nonce[4:], res.records)
			plain, e := g.Open(data[:0], nonce[:], data, nil)
			if e != nil {
				return res, errAuth
			}
			hash.Write(plain)
			written, e := out.Write(plain)
			if e != nil {
				return res, e
			}
			if written != len(plain) {
				return res, io.ErrShortWrite
			}
		}
		res.records++
		res.size += uint64(n) - tagSize
	}
	if g != nil {
		res.sum = hex.EncodeToString(hash.Sum(nil))
		if expected != "" && !strings.EqualFold(expected, res.sum) {
			return res, errDigest
		}
	}
	return res, nil
}
