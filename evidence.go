// SPDX-License-Identifier: MIT
package main

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"io"
	"os"
)

// The only search targets are complete encrypted session envelopes from
// parsed .sorry files. No dump bytes, nearby memory or positions are returned.
type association struct {
	raw, ascii, wide []byte
}

func envelopePatterns(field []byte) association {
	text := []byte(base64.StdEncoding.EncodeToString(field))
	wide := make([]byte, len(text)*2)
	for i, b := range text {
		wide[2*i] = b
	}
	return association{raw: field, ascii: text, wide: wide}
}

type linkResult struct {
	Dump  string `json:"dump"`
	Group int    `json:"group"`
	Raw   bool   `json:"full_raw"`
	ASCII bool   `json:"base64_ascii"`
	UTF16 bool   `json:"base64_utf16le"`
	Error string `json:"error,omitempty"`
}

func (r linkResult) matched() bool { return r.Raw || r.ASCII || r.UTF16 }

func checkEvidence(reader io.Reader, pats []association, results []linkResult) error {
	const overlap = 5463 // longest pattern is 2 * base64.EncodedLen(2048)
	if len(results) != len(pats) || len(pats) == 0 {
		return fmt.Errorf("invalid group list")
	}
	buf := make([]byte, (1<<20)+overlap)
	defer clear(buf)
	keep := 0
	for {
		n, err := io.ReadFull(reader, buf[keep:keep+(1<<20)])
		if err != nil && err != io.EOF && err != io.ErrUnexpectedEOF {
			return err
		}
		part := buf[:keep+n]
		for j, p := range pats {
			item := &results[j]
			item.Raw = item.Raw || bytes.Contains(part, p.raw)
			item.ASCII = item.ASCII || bytes.Contains(part, p.ascii)
			item.UTF16 = item.UTF16 || bytes.Contains(part, p.wide)
		}
		if err != nil {
			return nil
		}
		keep = min(len(part), overlap)
		copy(buf[:keep], part[len(part)-keep:])
	}
}

func compareDump(path string, patterns []association, records []linkResult) error {
	f, e := openRegular(path)
	if e != nil {
		return e
	}
	defer f.Close()
	return checkEvidence(f, patterns, records)
}

func collectPattern(file *os.File) (string, association, error) {
	var header [2313]byte
	if _, err := io.ReadFull(file, header[:]); err != nil {
		return "", association{}, err
	}
	group, _, err := readHeader(bytes.NewReader(header[:]))
	if err != nil {
		return "", association{}, err
	}
	return group, envelopePatterns(header[5:2053]), nil
}
