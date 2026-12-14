// SPDX-License-Identifier: MIT
package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

type fileResult struct {
	Name   string `json:"input"`
	Group  int    `json:"group,omitempty"`
	Bytes  uint64 `json:"inner_bytes,omitempty"`
	Status string `json:"status"`
	Output string `json:"output,omitempty"`
	SHA    string `json:"sha256,omitempty"`
}
type summary struct {
	Files      []fileResult `json:"files"`
	Links      []linkResult `json:"evidence"`
	Groups     int          `json:"groups"`
	Recovered  int          `json:"recovered"`
	NeedKey    int          `json:"need_key"`
	Failed     int          `json:"failed"`
	DumpErrors int          `json:"dump_errors"`
}

func inputExists(path string) bool {
	_, err := os.Lstat(path)
	return !os.IsNotExist(err)
}

func loadExpected(path string) (string, error) {
	f, e := openRegular(path)
	if e != nil {
		return "", e
	}
	defer f.Close()
	b, e := io.ReadAll(io.LimitReader(f, 129))
	if e != nil || len(b) > 128 {
		return "", errors.New("invalid digest file")
	}
	s := strings.TrimSpace(strings.TrimPrefix(string(b), "\ufeff"))
	h, e := hex.DecodeString(s)
	if e != nil || len(h) != 32 {
		return "", errors.New("invalid SHA-256")
	}
	return strings.ToLower(s), nil
}

func hashRegular(path string) (string, error) {
	f, e := openRegular(path)
	if e != nil {
		return "", e
	}
	defer f.Close()
	h := sha256.New()
	if _, e = io.Copy(h, f); e != nil {
		return "", e
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func expectedFor(path string) (string, error) {
	var want string
	var err error
	if inputExists(path + ".sha256") {
		want, err = loadExpected(path + ".sha256")
		if err != nil {
			return "", err
		}
	}
	if inputExists(path + ".original") {
		actual, e := hashRegular(path + ".original")
		if e != nil {
			return "", e
		}
		if want != "" && actual != want {
			return "", errors.New("reference mismatch")
		}
		want = actual
	}
	return want, nil
}

func inspectCandidate(src string) (report, association, error) {
	f, err := openRegular(src)
	if err != nil {
		return report{}, association{}, err
	}
	defer f.Close()
	group, pattern, err := collectPattern(f)
	if err != nil {
		return report{}, association{}, err
	}
	if _, err = f.Seek(0, io.SeekStart); err != nil {
		return report{}, association{}, err
	}
	r, err := process(f, io.Discard, nil, "")
	if err == nil && r.group != group {
		err = errors.New("input changed during inspection")
	}
	return r, pattern, err
}

func recoverOne(srcDir, outDir string, row *fileResult, session *material, sessionError bool, only bool) {
	name := row.Name
	stem := name[:len(name)-len(".sorry")]
	if !filepath.IsLocal(stem) || stem == "." || strings.HasSuffix(stem, ".") || strings.HasSuffix(stem, " ") || strings.ContainsAny(stem, "/\\:") {
		row.Status = "UNSAFE_NAME"
		return
	}
	path := filepath.Join(srcDir, name)
	keyPath := path + ".key"
	if !inputExists(keyPath) && only {
		keyPath = filepath.Join(srcDir, "file.key")
	}
	material := session
	if inputExists(keyPath) {
		var err error
		material, err = loadKey("", keyPath)
		if err != nil {
			row.Status = "INVALID_KEY_FILE"
			return
		}
		defer clear(material.fileKey)
	} else if sessionError {
		row.Status = "INVALID_KEY_FILE"
		return
	}
	if material == nil {
		row.Status = "NEED_KEY"
		return
	}
	expected, err := expectedFor(path)
	if err != nil {
		row.Status = "INVALID_REFERENCE"
		return
	}
	target := filepath.Join(outDir, stem)
	r, err := recoverFile(path, target, material, expected)
	if err != nil {
		switch {
		case errors.Is(err, errAuth):
			row.Status = "AUTH_FAILED"
		case errors.Is(err, errDigest):
			row.Status = "DIGEST_MISMATCH"
		default:
			row.Status = "READ_OR_WRITE_FAILED"
		}
		return
	}
	row.SHA = r.sum
	row.Bytes = r.size
	row.Output = stem
	row.Status = "AUTHENTICATED"
	if expected != "" {
		row.Status = "VERIFIED"
	}
}

func recoverDirectory(dir string, w io.Writer) error {
	dir, err := filepath.Abs(dir)
	if err != nil {
		return err
	}
	st, err := os.Lstat(dir)
	if err != nil || !st.IsDir() {
		return errors.New("expected a regular input folder, not a link")
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	var total summary
	var dumps []string
	for _, entry := range entries {
		switch strings.ToLower(filepath.Ext(entry.Name())) {
		case ".sorry":
			total.Files = append(total.Files, fileResult{Name: entry.Name()})
		case ".dmp":
			dumps = append(dumps, entry.Name())
		}
	}
	if len(total.Files) == 0 {
		return errors.New("请先放入 .sorry 文件副本 / no .sorry files in Input")
	}
	dirOut, err := os.MkdirTemp(filepath.Dir(dir), "Result-*")
	if err != nil {
		return err
	}
	fmt.Fprintf(w, "结果目录 / Result directory = %q\n", dirOut)
	filesOut := filepath.Join(dirOut, "files")
	if err = os.Mkdir(filesOut, 0700); err != nil {
		return err
	}
	groups := make(map[string]int)
	var patterns []association
	for i := range total.Files {
		row := &total.Files[i]
		r, p, e := inspectCandidate(filepath.Join(dir, row.Name))
		if e != nil {
			row.Status = "UNSUPPORTED_OR_DAMAGED"
			continue
		}
		id, exists := groups[r.group]
		if !exists {
			id = len(patterns) + 1
			groups[r.group] = id
			patterns = append(patterns, p)
		}
		row.Group = id
		row.Bytes = r.size
	}
	total.Groups = len(patterns)
	fmt.Fprintf(w, "文件 / Files=%d  分组 / Groups=%d\n", len(total.Files), total.Groups)
	for _, name := range dumps {
		if len(patterns) == 0 {
			break
		}
		hits := make([]linkResult, len(patterns))
		for i := range hits {
			hits[i].Dump = name
			hits[i].Group = i + 1
		}
		e := compareDump(filepath.Join(dir, name), patterns, hits)
		if e != nil {
			total.DumpErrors++
		}
		for i, h := range hits {
			state := "NO_MATCH"
			if e != nil {
				hits[i] = linkResult{Dump: name, Group: i + 1, Error: "DUMP_READ_FAILED"}
				state = "DUMP_READ_FAILED"
			} else if h.matched() {
				state = "ENVELOPE_MATCH_ONLY"
			}
			fmt.Fprintf(w, "DMP %q group=%d %s\n", name, i+1, state)
		}
		total.Links = append(total.Links, hits...)
	}
	var session *material
	sessionPath := filepath.Join(dir, "session.pem")
	var invalid bool
	if inputExists(sessionPath) {
		session, err = loadKey(sessionPath, "")
		invalid = err != nil
	}
	for i := range total.Files {
		row := &total.Files[i]
		if row.Status == "" {
			recoverOne(dir, filesOut, row, session, invalid, len(total.Files) == 1)
		}
		switch row.Status {
		case "NEED_KEY":
			total.NeedKey++
		case "AUTHENTICATED", "VERIFIED":
			total.Recovered++
		default:
			total.Failed++
		}
		fmt.Fprintf(w, "%s %q\n", row.Status, row.Name)
	}
	file, err := os.OpenFile(filepath.Join(dirOut, "report.json"), os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	enc := json.NewEncoder(file)
	enc.SetIndent("", "  ")
	err = enc.Encode(total)
	if e := file.Close(); err == nil {
		err = e
	}
	if err != nil {
		return err
	}
	fmt.Fprintf(w, "已恢复 / Recovered=%d  缺密钥 / NeedKey=%d  失败 / Failed=%d  转储读取错误 / DumpErrors=%d\n", total.Recovered, total.NeedKey, total.Failed, total.DumpErrors)
	if total.NeedKey != 0 {
		fmt.Fprintln(w, "密文匹配不等于获得密钥。请提供 session.pem 或对应的 .sorry.key。\nEnvelope matches identify related data only. Supply session.pem or the matching .sorry.key.")
	}
	if total.Recovered != len(total.Files) || total.DumpErrors != 0 {
		return errors.New("请查看 report.json / incomplete recovery, see report.json")
	}
	return nil
}
