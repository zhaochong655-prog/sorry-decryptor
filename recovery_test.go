// SPDX-License-Identifier: MIT
package main

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func must(t *testing.T, e error) {
	t.Helper()
	if e != nil {
		t.Fatal(e)
	}
}
func put(t *testing.T, path string, data []byte) { t.Helper(); must(t, os.WriteFile(path, data, 0600)) }
func read(t *testing.T, path string) []byte {
	t.Helper()
	b, e := os.ReadFile(path)
	must(t, e)
	return b
}

func testHeader() []byte {
	b := make([]byte, 2313)
	b[0] = 255
	b[3] = 8
	b[2055] = 1
	return b
}

// Fixed AES-256-GCM example, zero key and nonce, 16 zero plaintext bytes.
func vector(t *testing.T) []byte {
	tail, err := hex.DecodeString("00000020cea7403d4d606b6e074ec5d3baf39d18d0d1c8a799996bf0265b98b5d48ab91900000000")
	must(t, err)
	return append(testHeader(), tail...)
}

func TestKnownVector(t *testing.T) {
	var out bytes.Buffer
	r, err := process(bytes.NewReader(vector(t)), &out, &material{fileKey: make([]byte, 32)}, "")
	must(t, err)
	if r.records != 1 || r.size != 16 || !bytes.Equal(out.Bytes(), make([]byte, 16)) {
		t.Fatal("wrong inner file")
	}
}

func TestInvalidStreams(t *testing.T) {
	valid := vector(t)
	for _, n := range []int{0, 1, 5, 2056, 2312, 2313, 2315, 2317, len(valid) - 4, len(valid) - 1} {
		if _, err := process(bytes.NewReader(valid[:n]), io.Discard, nil, ""); err == nil {
			t.Errorf("accepted truncation at %d", n)
		}
	}
	for _, off := range []int{0, 4, 2056, 2313, 2316, len(valid) - 1} {
		b := bytes.Clone(valid)
		b[off] ^= 1
		if _, err := process(bytes.NewReader(b), io.Discard, nil, ""); err == nil {
			t.Errorf("accepted malformed byte %d", off)
		}
	}
	for _, n := range []uint32{0, 1, 16, 65553, 0xffffffff} {
		b := testHeader()
		b = binary.BigEndian.AppendUint32(b, n)
		if _, err := process(bytes.NewReader(b), io.Discard, nil, ""); err == nil {
			t.Errorf("accepted length %d", n)
		}
	}
	for _, b := range [][]byte{append(bytes.Clone(valid), 0), append(bytes.Clone(valid[:len(valid)-4]), valid[2313:]...)} {
		if _, err := process(bytes.NewReader(b), io.Discard, nil, ""); err == nil {
			t.Error("accepted trailing or out-of-order data")
		}
	}
}

func TestCLI(t *testing.T) {
	d := t.TempDir()
	key := filepath.Join(d, "file.key")
	src := filepath.Join(d, "sample.rox.sorry")
	dst := filepath.Join(d, "sample.rox")
	put(t, key, make([]byte, 32))
	put(t, src, vector(t))
	var log bytes.Buffer
	must(t, run([]string{"inspect", src}, &log))
	if !strings.Contains(log.String(), "authenticated=false") {
		t.Fatal("misleading inspect result")
	}
	args := []string{"decrypt", "-key", key, "-out", dst, src}
	must(t, run([]string{"verify", "-key", key, src}, io.Discard))
	must(t, run(args, io.Discard))
	put(t, dst, []byte("do not replace"))
	if run(args, io.Discard) == nil || string(read(t, dst)) != "do not replace" {
		t.Fatal("overwrote existing destination")
	}
	if !bytes.Equal(read(t, src), vector(t)) {
		t.Fatal("changed input")
	}
	if run([]string{"decrypt", "-out", dst, src}, io.Discard) == nil {
		t.Fatal("accepted missing key")
	}
	if run([]string{"verify", "-rsa", key, "-key", key, src}, io.Discard) == nil {
		t.Fatal("accepted mixed key types")
	}
	put(t, key, make([]byte, 31))
	if run([]string{"verify", "-key", key, src}, io.Discard) == nil {
		t.Fatal("accepted wrong key size")
	}
	put(t, key, bytes.Repeat([]byte{7}, 32))
	if run([]string{"verify", "-key", key, src}, io.Discard) == nil {
		t.Fatal("accepted wrong key")
	}
}

func TestGroupFilter(t *testing.T) {
	before := boundGroup
	defer func() { boundGroup = before }()
	v := vector(t)
	boundGroup = fmt.Sprintf("%x", sha256.Sum256(v[5:2053]))
	_, err := process(bytes.NewReader(v), io.Discard, nil, "")
	must(t, err)
	v[5]++
	if _, err = process(bytes.NewReader(v), io.Discard, nil, ""); err == nil {
		t.Error("ignored group filter")
	}
}

// Only synthetic, fixed-size, in-memory test data. No external files as input.
func TestMultiRecordAndBatch(t *testing.T) {
	d := t.TempDir()
	dir := filepath.Join(d, "input")
	must(t, os.Mkdir(dir, 0700))
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	must(t, err)
	raw := make([]byte, 32)
	_, err = rand.Read(raw)
	must(t, err)
	wrapped, err := rsa.EncryptPKCS1v15(rand.Reader, &key.PublicKey, append(bytes.Clone(raw), 0x7f))
	must(t, err)
	block, err := aes.NewCipher(raw)
	must(t, err)
	g, err := cipher.NewGCM(block)
	must(t, err)
	v := testHeader()
	copy(v[2057:], wrapped)
	msg := append(bytes.Repeat([]byte{42}, 65536), []byte("test")...)
	for i, data := range [][]byte{msg[:65536], msg[65536:]} {
		var nonce [12]byte
		nonce[11] = byte(i)
		v = binary.BigEndian.AppendUint32(v, uint32(len(data)+16))
		v = g.Seal(v, nonce[:], data, nil)
	}
	v = append(v, 0, 0, 0, 0)
	in := filepath.Join(dir, "copy.rox.sorry")
	put(t, in, v)
	pk8, err := x509.MarshalPKCS8PrivateKey(key)
	must(t, err)
	keyfile := filepath.Join(d, "test.pem")
	sum := fmt.Sprintf("%X", sha256.Sum256(msg))
	for kind, der := range map[string][]byte{"RSA PRIVATE KEY": x509.MarshalPKCS1PrivateKey(key), "PRIVATE KEY": pk8} {
		put(t, keyfile, pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: der}))
		must(t, run([]string{"verify", "-rsa", keyfile, "-sha256", sum, in}, io.Discard))
	}
	bad := bytes.Clone(v)
	bad[len(bad)-5] ^= 1
	corrupt := filepath.Join(dir, "broken.sorry")
	put(t, corrupt, bad)
	failed := filepath.Join(d, "failure")
	for _, f := range []string{in, corrupt} {
		if run([]string{"decrypt", "-rsa", keyfile, "-sha256", strings.Repeat("0", 64), "-out", failed, f}, io.Discard) == nil {
			t.Fatal("invalid digest or tag passed")
		}
	}
	if _, e := os.Lstat(failed); !os.IsNotExist(e) {
		t.Fatal("partial file was published")
	}
	entries, err := os.ReadDir(d)
	must(t, err)
	if len(entries) != 2 {
		t.Fatal("temporary file left behind")
	}
	// Removing a complete tail record still leaves valid per-record tags.
	shortened := append(bytes.Clone(v[:2313+4+65552]), 0, 0, 0, 0)
	if _, e := process(bytes.NewReader(shortened), io.Discard, &material{fileKey: raw}, sum); e == nil {
		t.Fatal("trusted hash failed to catch lost tail")
	}
	put(t, filepath.Join(dir, "ignore.txt"), []byte("other"))
	dest := filepath.Join(d, "recovered")
	args := []string{"batch", "-rsa", keyfile, "-out", dest, dir}
	var log bytes.Buffer
	if run(args, &log) == nil || !strings.Contains(log.String(), "recovered=1 failed_or_skipped=1") {
		t.Fatal(log.String())
	}
	if !bytes.Equal(read(t, filepath.Join(dest, "copy.rox")), msg) {
		t.Fatal("multi-record mismatch")
	}
	entries, err = os.ReadDir(dest)
	must(t, err)
	if len(entries) != 1 {
		t.Fatal("batch published unexpected files")
	}
	if run(args, io.Discard) == nil {
		t.Fatal("batch reused directory")
	}
}
