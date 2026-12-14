//go:build ignore

// SPDX-License-Identifier: MIT
// Run from the project root with go run build.go [-sample FILE] [-out NAME].
package main

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
)

func build() error {
	def := "sorry-decryptor"
	if runtime.GOOS == "windows" {
		def += ".exe"
	}
	sample := flag.String("sample", "", "optionally restrict to the session envelope of this local sample")
	dest := flag.String("out", def, "new executable path")
	flag.Parse()
	if flag.NArg() != 0 || *dest == "" {
		return errors.New("see go run build.go -help")
	}
	if _, err := os.Lstat(*dest); err == nil {
		return errors.New("destination exists, choose another -out")
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	var flags []string
	if *sample != "" {
		stat, err := os.Lstat(*sample)
		if err != nil || !stat.Mode().IsRegular() {
			return errors.New("sample must be a regular file")
		}
		file, err := os.Open(*sample)
		if err != nil {
			return err
		}
		var header [2313]byte
		_, err = io.ReadFull(file, header[:])
		file.Close()
		if err != nil || header[0] != 0xff || binary.BigEndian.Uint32(header[1:5]) != 2048 || binary.BigEndian.Uint32(header[2053:]) != 256 {
			return errors.New("unsupported sample header")
		}
		sum := sha256.Sum256(header[5:2053])
		flags = []string{"-ldflags", fmt.Sprintf("-X main.boundGroup=%x", sum)}
		fmt.Printf("Local group filter: %x\n", sum)
	}
	dir, err := os.MkdirTemp(filepath.Dir(*dest), ".build-*")
	if err != nil {
		return err
	}
	temp := filepath.Join(dir, def)
	defer os.Remove(dir)
	defer os.Remove(temp)
	for _, args := range [][]string{{"test", "-count=1", "./..."}, append(append([]string{"build", "-trimpath", "-buildvcs=false", "-o", temp}, flags...), ".")} {
		cmd := exec.Command("go", args...)
		cmd.Stdout = os.Stdout
		cmd.Stderr = os.Stderr
		cmd.Env = append(os.Environ(), "CGO_ENABLED=0", "GOWORK=off", "GOTOOLCHAIN=local", "GOPROXY=off")
		if err = cmd.Run(); err != nil {
			return err
		}
	}
	f, err := os.Open(temp)
	if err != nil {
		return err
	}
	h := sha256.New()
	_, err = io.Copy(h, f)
	f.Close()
	if err != nil {
		return err
	}
	if err = os.Link(temp, *dest); err != nil {
		return err
	}
	fmt.Printf("Built %s\nSHA256 %x\n", *dest, h.Sum(nil))
	return nil
}

func main() {
	if err := build(); err != nil {
		fmt.Fprintln(os.Stderr, "Build failed:", err)
		os.Exit(1)
	}
}
