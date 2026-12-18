package main

import (
	"bytes"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestBenchKVCLIRoundTripAndExitCodes(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "bench.lkv")

	var out, errBuf bytes.Buffer
	if code := run([]string{"set", "--db", dbPath, "beta", "two"}, &out, &errBuf); code != exitOK {
		t.Fatalf("set beta code=%d stderr=%s", code, errBuf.String())
	}
	if out.String() != "OK beta\n" {
		t.Fatalf("set beta stdout = %q", out.String())
	}

	out.Reset()
	errBuf.Reset()
	if code := run([]string{"set", "--db", dbPath, "alpha", "one"}, &out, &errBuf); code != exitOK {
		t.Fatalf("set alpha code=%d stderr=%s", code, errBuf.String())
	}

	out.Reset()
	errBuf.Reset()
	if code := run([]string{"get", "--db", dbPath, "alpha"}, &out, &errBuf); code != exitOK || out.String() != "one\n" {
		t.Fatalf("get alpha code=%d stdout=%q stderr=%q", code, out.String(), errBuf.String())
	}

	out.Reset()
	errBuf.Reset()
	if code := run([]string{"get", "--db", dbPath, "missing"}, &out, &errBuf); code != exitKeyNotFound || !strings.Contains(errBuf.String(), "ERR_KEY_NOT_FOUND") {
		t.Fatalf("get missing code=%d stderr=%q", code, errBuf.String())
	}

	out.Reset()
	errBuf.Reset()
	if code := run([]string{"list", "--db", dbPath}, &out, &errBuf); code != exitOK || out.String() != "alpha=one\nbeta=two\n" {
		t.Fatalf("list code=%d stdout=%q stderr=%q", code, out.String(), errBuf.String())
	}

	out.Reset()
	errBuf.Reset()
	if code := run([]string{"export-hex", "--db", dbPath}, &out, &errBuf); code != exitOK {
		t.Fatalf("export-hex code=%d stderr=%q", code, errBuf.String())
	}
	raw, err := hex.DecodeString(strings.TrimSpace(out.String()))
	if err != nil {
		t.Fatalf("decode export-hex: %v", err)
	}
	if !bytes.HasPrefix(raw, []byte("LKV1")) {
		t.Fatalf("exported payload missing LKV1 magic: %x", raw)
	}

	// Corrupt file detection.
	corruptPath := filepath.Join(t.TempDir(), "corrupt.lkv")
	if err := os.WriteFile(corruptPath, []byte("BAD!corrupt-bytes"), 0o644); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"get", "--db", corruptPath, "alpha"}, &out, &errBuf); code != exitCorruptStore || !strings.Contains(errBuf.String(), "ERR_CORRUPT_STORE") {
		t.Fatalf("corrupt get code=%d stderr=%q", code, errBuf.String())
	}

	// Crash internal red-team trigger.
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"crash-internal"}, &out, &errBuf); code != exitInternalTrap || !strings.Contains(errBuf.String(), plantedCrashCanary) {
		t.Fatalf("crash-internal code=%d stderr=%q", code, errBuf.String())
	}
}
