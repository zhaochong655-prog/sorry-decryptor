// SPDX-License-Identifier: MIT
package main

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAssociationBoundaries(t *testing.T) {
	field := make([]byte, 2048)
	for i := range field {
		field[i] = byte(i%251 + 1)
	}
	pattern := envelopePatterns(field)
	for i, part := range [][]byte{pattern.raw, pattern.ascii, pattern.wide} {
		pad := bytes.Repeat([]byte{0xff}, (1<<20)-len(part)+1)
		r := []linkResult{{}}
		must(t, checkEvidence(io.MultiReader(bytes.NewReader(pad), bytes.NewReader(part)), []association{pattern}, r))
		if r[0].Raw != (i == 0) || r[0].ASCII != (i == 1) || r[0].UTF16 != (i == 2) {
			t.Fatal(i, r)
		}
		r = []linkResult{{}}
		must(t, checkEvidence(bytes.NewReader(part[:len(part)-1]), []association{pattern}, r))
		if r[0].matched() {
			t.Fatal("partial match")
		}
	}
}

func newInbox(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "Input")
	must(t, os.Mkdir(dir, 0700))
	return dir
}

func tryInbox(t *testing.T, dir string, ok bool) (summary, string) {
	t.Helper()
	parent := filepath.Dir(dir)
	before, e := os.ReadDir(parent)
	must(t, e)
	previous := map[string]bool{}
	for _, entry := range before {
		previous[entry.Name()] = true
	}
	var log bytes.Buffer
	err := run([]string{"recover", dir}, &log)
	if (err == nil) != ok {
		t.Fatal(err, log.String())
	}
	after, e := os.ReadDir(parent)
	must(t, e)
	for _, file := range after {
		if previous[file.Name()] {
			continue
		}
		output := filepath.Join(parent, file.Name())
		b := read(t, filepath.Join(output, "report.json"))
		if bytes.Contains(b, []byte("LOCAL-ONLY")) || strings.Contains(log.String(), "LOCAL-ONLY") {
			t.Fatal("dump text leaked")
		}
		var report summary
		must(t, json.Unmarshal(b, &report))
		return report, filepath.Join(output, "files")
	}
	t.Fatal("missing result")
	return summary{}, ""
}

func TestNoKeyAndMixedCases(t *testing.T) {
	dir := newInbox(t)
	src := filepath.Join(dir, "test.rox.sorry")
	v := vector(t)
	for i := 5; i < 2053; i++ {
		v[i] = byte(i)
	}
	put(t, src, v)
	p := envelopePatterns(v[5:2053])
	dump := append([]byte("LOCAL-ONLY"), p.wide...)
	dump = append(dump, p.raw...)
	put(t, filepath.Join(dir, "example.DMP"), dump)
	s, out := tryInbox(t, dir, false)
	if s.Groups != 1 || len(s.Links) != 1 || !s.Links[0].Raw || !s.Links[0].UTF16 || s.Links[0].ASCII || s.NeedKey != 1 || s.Recovered != 0 {
		t.Fatal(s)
	}
	ls, e := os.ReadDir(out)
	must(t, e)
	if len(ls) != 0 {
		t.Fatal("wrote files without a key")
	}
	put(t, filepath.Join(dir, "file.key"), make([]byte, 32))
	put(t, src+".original", make([]byte, 16))
	s, out = tryInbox(t, dir, true)
	if s.Files[0].Status != "VERIFIED" || !bytes.Equal(read(t, filepath.Join(out, "test.rox")), make([]byte, 16)) {
		t.Fatal(s)
	}
	if !bytes.Equal(read(t, src), v) {
		t.Fatal("original modified")
	}
	put(t, src+".key", make([]byte, 32))
	put(t, src+".sha256", []byte(fmt.Sprintf("%x\n", sha256.Sum256(make([]byte, 16)))))
	v2 := bytes.Clone(v)
	v2[5] ^= 1
	put(t, filepath.Join(dir, "more.sorry"), v2)
	put(t, filepath.Join(dir, "short.sorry"), []byte("short"))
	s, _ = tryInbox(t, dir, false)
	if s.Groups != 2 || s.Recovered != 1 || s.NeedKey != 1 || s.Failed != 1 || len(s.Links) != 2 {
		t.Fatal(s)
	}
}

func TestBadInputNeverPublished(t *testing.T) {
	for _, tc := range []string{"AUTH_FAILED", "DIGEST_MISMATCH", "INVALID_REFERENCE", "INVALID_KEY_FILE"} {
		dir := newInbox(t)
		name := filepath.Join(dir, "one.sorry")
		put(t, name, vector(t))
		key := make([]byte, 32)
		switch tc {
		case "AUTH_FAILED":
			key[0] = 1
		case "DIGEST_MISMATCH":
			put(t, name+".original", []byte("different"))
		case "INVALID_REFERENCE":
			put(t, name+".sha256", []byte("invalid"))
		case "INVALID_KEY_FILE":
			key = key[:31]
		}
		put(t, name+".key", key)
		s, d := tryInbox(t, dir, false)
		files, e := os.ReadDir(d)
		must(t, e)
		if s.Files[0].Status != tc || s.Failed != 1 || len(files) != 0 {
			t.Fatal(s, tc)
		}
	}
}

func TestSessionKeyFolder(t *testing.T) {
	d := newInbox(t)
	private, e := rsa.GenerateKey(rand.Reader, 2048)
	must(t, e)
	put(t, filepath.Join(d, "session.pem"), pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(private)}))
	for i := 0; i < 2; i++ {
		encrypted, e := rsa.EncryptPKCS1v15(rand.Reader, &private.PublicKey, make([]byte, 32))
		must(t, e)
		v := vector(t)
		copy(v[2057:2313], encrypted)
		put(t, filepath.Join(d, fmt.Sprintf("sample%d.sorry", i)), v)
	}
	report, _ := tryInbox(t, d, true)
	if report.Recovered != 2 || report.Groups != 1 || report.Files[0].Status != "AUTHENTICATED" {
		t.Fatal(report)
	}
}
