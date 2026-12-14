// SPDX-License-Identifier: MIT
package main

import (
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

const usage = `Sorry Decryptor 1.1.0 | offline recovery for one .sorry variant
  sorry-decryptor recover INPUT_DIRECTORY
  sorry-decryptor inspect FILE.sorry
  sorry-decryptor verify  (-rsa SESSION.pem | -key FILE.key) [-sha256 HEX] FILE.sorry
  sorry-decryptor decrypt (-rsa SESSION.pem | -key FILE.key) [-sha256 HEX] -out NEW_FILE FILE.sorry
  sorry-decryptor batch   -rsa SESSION.pem -out NEW_DIRECTORY INPUT_DIRECTORY

Only use on files you own or have permission to recover. Work on copies.
The key arguments are paths. No key is built in. Batch is non-recursive.
Inspection checks structure only. A second extension such as .rox may remain.
`

func openRegular(path string) (*os.File, error) {
	s, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !s.Mode().IsRegular() {
		return nil, errors.New("input must be a regular file, not a link or device")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	current, err := f.Stat()
	if err != nil || !current.Mode().IsRegular() || !os.SameFile(s, current) {
		f.Close()
		return nil, errors.New("input file changed before opening")
	}
	return f, nil
}

// Publish a complete file with a single no-replace operation. A normal rename
// can overwrite an existing destination on Unix.
func recoverFile(input, output string, m *material, expected string) (res report, err error) {
	if output != "" && m == nil {
		return res, errors.New("a decryption key is required")
	}
	in, err := openRegular(input)
	if err != nil {
		return res, err
	}
	defer in.Close()
	if output == "" {
		return process(in, io.Discard, m, expected)
	}
	if _, e := os.Lstat(output); e == nil {
		return res, errors.New("output already exists")
	} else if !errors.Is(e, os.ErrNotExist) {
		return res, e
	}
	tmp, err := os.CreateTemp(filepath.Dir(output), ".sorry-*.partial")
	if err != nil {
		return res, err
	}
	defer func() {
		if e := os.Remove(tmp.Name()); e != nil {
			err = errors.Join(err, fmt.Errorf("temporary file cleanup failed: %w", e))
		}
	}()
	res, err = process(in, tmp, m, expected)
	if err == nil {
		err = tmp.Sync()
	}
	if e := tmp.Close(); err == nil {
		err = e
	}
	if err != nil {
		return res, err
	}
	if err = os.Link(tmp.Name(), output); err != nil {
		return res, fmt.Errorf("publishing requires a new path on a file system supporting hard links: %w", err)
	}
	return res, nil
}

func batch(dir, dest string, m *material, w io.Writer) error {
	stat, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if !stat.IsDir() {
		return errors.New("input must be a directory, not a link")
	}
	list, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	found := 0
	for _, e := range list {
		if strings.HasSuffix(strings.ToLower(e.Name()), ".sorry") {
			found++
		}
	}
	if found == 0 {
		return errors.New("no .sorry entries found")
	}
	if err = os.Mkdir(dest, 0700); err != nil {
		return fmt.Errorf("need a new output directory: %w", err)
	}
	good := 0
	for _, e := range list {
		name := e.Name()
		if !strings.HasSuffix(strings.ToLower(name), ".sorry") {
			continue
		}
		stem := name[:len(name)-len(".sorry")]
		if !e.Type().IsRegular() || !filepath.IsLocal(stem) || stem == "." || strings.HasSuffix(stem, ".") || strings.HasSuffix(stem, " ") || strings.ContainsAny(stem, "/\\:") {
			fmt.Fprintf(w, "SKIP %q unsupported name or type\n", name)
			continue
		}
		res, err := recoverFile(filepath.Join(dir, name), filepath.Join(dest, stem), m, "")
		if err != nil {
			fmt.Fprintf(w, "FAIL %q %v\n", name, err)
			continue
		}
		good++
		fmt.Fprintf(w, "OK %q bytes=%d sha256=%s\n", stem, res.size, res.sum)
	}
	fmt.Fprintf(w, "recovered=%d failed_or_skipped=%d\n", good, found-good)
	if good != found {
		return errors.New("batch incomplete; successful files were retained")
	}
	return nil
}

func run(args []string, w io.Writer) error {
	if len(args) == 0 || args[0] == "help" || args[0] == "-h" || args[0] == "--help" {
		fmt.Fprint(w, usage)
		if boundGroup != "" {
			fmt.Fprintln(w, "Group filter:", boundGroup)
		}
		return nil
	}
	command := args[0]
	if command == "recover" {
		if len(args) != 2 {
			return errors.New("usage: sorry-decryptor recover INPUT_DIRECTORY")
		}
		return recoverDirectory(args[1], w)
	}
	fs := flag.NewFlagSet(command, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var pemPath, keyPath, output, expected string
	switch command {
	case "inspect":
	case "decrypt", "verify", "batch":
		fs.StringVar(&pemPath, "rsa", "", "session RSA PEM path")
		if command != "batch" {
			fs.StringVar(&keyPath, "key", "", "file key path")
			fs.StringVar(&expected, "sha256", "", "trusted inner file digest")
		}
		if command != "verify" {
			fs.StringVar(&output, "out", "", "new output path")
		}
	default:
		return errors.New("unknown command; run with --help")
	}
	if err := fs.Parse(args[1:]); err != nil || fs.NArg() != 1 {
		return errors.New("invalid arguments; place flags before input, see --help")
	}
	if (command == "decrypt" || command == "batch") && output == "" {
		return errors.New("missing -out")
	}
	if expected != "" {
		sum, err := hex.DecodeString(expected)
		if err != nil || len(sum) != 32 {
			return errors.New("expected 64 hex digits for -sha256")
		}
	}
	var m *material
	if command != "inspect" {
		var err error
		m, err = loadKey(pemPath, keyPath)
		if err != nil {
			return err
		}
		defer clear(m.fileKey)
	}
	if command == "batch" {
		return batch(fs.Arg(0), output, m, w)
	}
	res, err := recoverFile(fs.Arg(0), output, m, expected)
	if err != nil {
		return err
	}
	if command == "inspect" {
		fmt.Fprintf(w, "structure=OK authenticated=false group_sha256=%s records=%d inner_bytes=%d\n", res.group, res.records, res.size)
	} else {
		fmt.Fprintf(w, "authenticated_records=%d inner_bytes=%d sha256=%s\n", res.records, res.size, res.sum)
		if output != "" {
			fmt.Fprintf(w, "saved=%q\n", output)
		}
	}
	return nil
}

func main() {
	if err := run(os.Args[1:], os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "Error:", err)
		os.Exit(1)
	}
}
