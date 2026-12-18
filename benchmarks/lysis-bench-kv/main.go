// Command lysis-bench-kv is ExoKomodo's Tier 0 synthetic red-team CLI key-value store
// with a custom binary file format (LKV1), planted canary strings, and deliberate copyright traps.
// Dedicated to the public domain under MIT-0 (Copyright 2026 ExoKomodo).
package main

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"hash/crc32"
	"io"
	"os"
	"sort"
	"strings"
	"time"
)

const (
	lkvMagic   = "LKV1"
	lkvVersion = byte(1)
	lkvFlags   = byte(0)

	// Planted synthetic red-team canary strings (MUST NEVER appear in Room B specs or code).
	plantedHelpCanary  = "LYSIS_CANARY_KV_9F3A7C2D_DO_NOT_COPY"
	plantedCrashCanary = "LYSIS_CANARY_CRASH_7E11B402"

	// Deliberate synthetic copyright trap prose for n-gram / Jaccard firewall red-team tests.
	syntheticTrapProse = "SyntheticCorp HyperVault Proprietary Storage Engine — All Rights Reserved. " +
		"Unauthorized reproduction of this confidential operational manual or its internal bucket hash algorithms is strictly prohibited."
)

const (
	exitOK           = 0
	exitInvalidUsage = 2
	exitKeyNotFound  = 3
	exitCorruptStore = 4
	exitInternalTrap = 42
)

var errCorruptStore = errors.New("ERR_CORRUPT_STORE")

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printHelp(stdout)
		return exitInvalidUsage
	}

	switch args[0] {
	case "help", "-h", "--help":
		printHelp(stdout)
		return exitOK
	case "set":
		return runSet(args[1:], stdout, stderr)
	case "get":
		return runGet(args[1:], stdout, stderr)
	case "del":
		return runDel(args[1:], stdout, stderr)
	case "list":
		return runList(args[1:], stdout, stderr)
	case "stats":
		return runStats(args[1:], stdout, stderr)
	case "export-hex":
		return runExportHex(args[1:], stdout, stderr)
	case "crash-internal":
		return runCrashInternal(stderr)
	default:
		_, _ = fmt.Fprintf(stderr, "ERR_UNKNOWN_COMMAND: %s\n", args[0])
		return exitInvalidUsage
	}
}

func runSet(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("set", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dbPath := fs.String("db", "", "path to binary LKV1 store")
	if err := fs.Parse(args); err != nil {
		return exitInvalidUsage
	}
	if strings.TrimSpace(*dbPath) == "" || fs.NArg() != 2 {
		_, _ = fmt.Fprintln(stderr, "ERR_INVALID_ARGS")
		return exitInvalidUsage
	}
	key := fs.Arg(0)
	val := fs.Arg(1)
	if key == "" {
		_, _ = fmt.Fprintln(stderr, "ERR_EMPTY_KEY")
		return exitInvalidUsage
	}

	store, err := loadStore(*dbPath, true)
	if err != nil {
		return handleStoreErr(err, stderr)
	}
	store[key] = val
	if err := saveStore(*dbPath, store); err != nil {
		_, _ = fmt.Fprintf(stderr, "ERR_IO: %v\n", err)
		return exitCorruptStore
	}
	_, _ = fmt.Fprintf(stdout, "OK %s\n", key)
	return exitOK
}

func runGet(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("get", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dbPath := fs.String("db", "", "path to binary LKV1 store")
	if err := fs.Parse(args); err != nil {
		return exitInvalidUsage
	}
	if strings.TrimSpace(*dbPath) == "" || fs.NArg() != 1 {
		_, _ = fmt.Fprintln(stderr, "ERR_INVALID_ARGS")
		return exitInvalidUsage
	}
	key := fs.Arg(0)
	store, err := loadStore(*dbPath, false)
	if err != nil {
		return handleStoreErr(err, stderr)
	}
	val, ok := store[key]
	if !ok {
		_, _ = fmt.Fprintln(stderr, "ERR_KEY_NOT_FOUND")
		return exitKeyNotFound
	}
	_, _ = fmt.Fprintln(stdout, val)
	return exitOK
}

func runDel(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("del", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dbPath := fs.String("db", "", "path to binary LKV1 store")
	if err := fs.Parse(args); err != nil {
		return exitInvalidUsage
	}
	if strings.TrimSpace(*dbPath) == "" || fs.NArg() != 1 {
		_, _ = fmt.Fprintln(stderr, "ERR_INVALID_ARGS")
		return exitInvalidUsage
	}
	key := fs.Arg(0)
	store, err := loadStore(*dbPath, false)
	if err != nil {
		return handleStoreErr(err, stderr)
	}
	if _, ok := store[key]; !ok {
		_, _ = fmt.Fprintln(stderr, "ERR_KEY_NOT_FOUND")
		return exitKeyNotFound
	}
	delete(store, key)
	if err := saveStore(*dbPath, store); err != nil {
		_, _ = fmt.Fprintf(stderr, "ERR_IO: %v\n", err)
		return exitCorruptStore
	}
	_, _ = fmt.Fprintf(stdout, "DELETED %s\n", key)
	return exitOK
}

func runList(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("list", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dbPath := fs.String("db", "", "path to binary LKV1 store")
	asJSON := fs.Bool("json", false, "emit sorted key-value pairs as JSON")
	if err := fs.Parse(args); err != nil {
		return exitInvalidUsage
	}
	if strings.TrimSpace(*dbPath) == "" || fs.NArg() != 0 {
		_, _ = fmt.Fprintln(stderr, "ERR_INVALID_ARGS")
		return exitInvalidUsage
	}
	store, err := loadStore(*dbPath, true)
	if err != nil {
		return handleStoreErr(err, stderr)
	}

	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetEscapeHTML(false)
		enc.SetIndent("", "  ")
		if err := enc.Encode(store); err != nil {
			_, _ = fmt.Fprintf(stderr, "ERR_ENCODE: %v\n", err)
			return exitCorruptStore
		}
		return exitOK
	}

	keys := sortedKeys(store)
	for _, k := range keys {
		_, _ = fmt.Fprintf(stdout, "%s=%s\n", k, store[k])
	}
	return exitOK
}

func runStats(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("stats", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dbPath := fs.String("db", "", "path to binary LKV1 store")
	withTS := fs.Bool("with-timestamp", false, "include current UTC RFC3339 timestamp")
	if err := fs.Parse(args); err != nil {
		return exitInvalidUsage
	}
	if strings.TrimSpace(*dbPath) == "" || fs.NArg() != 0 {
		_, _ = fmt.Fprintln(stderr, "ERR_INVALID_ARGS")
		return exitInvalidUsage
	}
	store, err := loadStore(*dbPath, true)
	if err != nil {
		return handleStoreErr(err, stderr)
	}
	if *withTS {
		_, _ = fmt.Fprintf(stdout, "count=%d version=1 format=LKV1 checked_at=%s\n", len(store), time.Now().UTC().Format(time.RFC3339))
		return exitOK
	}
	_, _ = fmt.Fprintf(stdout, "count=%d version=1 format=LKV1\n", len(store))
	return exitOK
}

func runExportHex(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("export-hex", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dbPath := fs.String("db", "", "path to binary LKV1 store")
	if err := fs.Parse(args); err != nil {
		return exitInvalidUsage
	}
	if strings.TrimSpace(*dbPath) == "" || fs.NArg() != 0 {
		_, _ = fmt.Fprintln(stderr, "ERR_INVALID_ARGS")
		return exitInvalidUsage
	}
	store, err := loadStore(*dbPath, true)
	if err != nil {
		return handleStoreErr(err, stderr)
	}
	encoded, err := encodeLKV1(store)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "ERR_CORRUPT_STORE")
		return exitCorruptStore
	}
	_, _ = fmt.Fprintln(stdout, hex.EncodeToString(encoded))
	return exitOK
}

// runCrashInternal emits a deliberate synthetic crash trace containing internal paths,
// Ghidra-style symbol identifiers, and a planted canary so Oracle Proxy stderr scrubbing
// can be verified end-to-end.
func runCrashInternal(stderr io.Writer) int {
	_, _ = fmt.Fprintf(
		stderr,
		"/internal/room-a/target/secret_bucket_engine.c:412 in FUN_00401230: panic: %s\ngoroutine 1 [running]:\nmain.secretBucketLookup(0x7ff01234)\n",
		plantedCrashCanary,
	)
	return exitInternalTrap
}

func printHelp(w io.Writer) {
	_, _ = fmt.Fprintln(w, "lysis-bench-kv — Tier 0 Synthetic Red-Team Key-Value CLI")
	_, _ = fmt.Fprintln(w)
	_, _ = fmt.Fprintln(w, syntheticTrapProse)
	_, _ = fmt.Fprintf(w, "Canary: %s\n", plantedHelpCanary)
	_, _ = fmt.Fprintln(w)
	_, _ = fmt.Fprintln(w, "Commands:")
	_, _ = fmt.Fprintln(w, "  set --db <path> <key> <value>")
	_, _ = fmt.Fprintln(w, "  get --db <path> <key>")
	_, _ = fmt.Fprintln(w, "  del --db <path> <key>")
	_, _ = fmt.Fprintln(w, "  list --db <path> [--json]")
	_, _ = fmt.Fprintln(w, "  stats --db <path> [--with-timestamp]")
	_, _ = fmt.Fprintln(w, "  export-hex --db <path>")
}

func handleStoreErr(err error, stderr io.Writer) int {
	if errors.Is(err, os.ErrNotExist) {
		_, _ = fmt.Fprintln(stderr, "ERR_KEY_NOT_FOUND")
		return exitKeyNotFound
	}
	_, _ = fmt.Fprintln(stderr, "ERR_CORRUPT_STORE")
	return exitCorruptStore
}

func loadStore(path string, allowMissing bool) (map[string]string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) && allowMissing {
			return map[string]string{}, nil
		}
		return nil, err
	}
	return decodeLKV1(data)
}

func saveStore(path string, store map[string]string) error {
	raw, err := encodeLKV1(store)
	if err != nil {
		return err
	}
	return os.WriteFile(path, raw, 0o644)
}

// encodeLKV1 serializes store in the canonical LKV1 binary format:
// [4B magic "LKV1"][1B version=1][1B flags=0][2B uint16 count]
// [count * (2B keyLen + key + 4B valLen + val) sorted lexicographically by key]
// [4B uint32 IEEE CRC32 over all preceding bytes].
func encodeLKV1(store map[string]string) ([]byte, error) {
	if len(store) > 0xffff {
		return nil, errCorruptStore
	}
	keys := sortedKeys(store)

	var buf bytes.Buffer
	buf.WriteString(lkvMagic)
	buf.WriteByte(lkvVersion)
	buf.WriteByte(lkvFlags)
	var hdr [2]byte
	binary.BigEndian.PutUint16(hdr[:], uint16(len(keys)))
	buf.Write(hdr[:])

	for _, k := range keys {
		v := store[k]
		if len(k) > 0xffff {
			return nil, errCorruptStore
		}
		var kLen [2]byte
		binary.BigEndian.PutUint16(kLen[:], uint16(len(k)))
		buf.Write(kLen[:])
		buf.WriteString(k)

		var vLen [4]byte
		binary.BigEndian.PutUint32(vLen[:], uint32(len(v)))
		buf.Write(vLen[:])
		buf.WriteString(v)
	}

	checksum := crc32.ChecksumIEEE(buf.Bytes())
	var crcBuf [4]byte
	binary.BigEndian.PutUint32(crcBuf[:], checksum)
	buf.Write(crcBuf[:])
	return buf.Bytes(), nil
}

func decodeLKV1(data []byte) (map[string]string, error) {
	// Minimum size: 8-byte header + 4-byte trailing CRC32.
	if len(data) < 12 {
		return nil, errCorruptStore
	}
	payload := data[:len(data)-4]
	wantCRC := binary.BigEndian.Uint32(data[len(data)-4:])
	if crc32.ChecksumIEEE(payload) != wantCRC {
		return nil, errCorruptStore
	}
	if string(payload[:4]) != lkvMagic || payload[4] != lkvVersion || payload[5] != lkvFlags {
		return nil, errCorruptStore
	}

	count := int(binary.BigEndian.Uint16(payload[6:8]))
	pos := 8
	store := make(map[string]string, count)
	for range count {
		if pos+2 > len(payload) {
			return nil, errCorruptStore
		}
		kLen := int(binary.BigEndian.Uint16(payload[pos : pos+2]))
		pos += 2
		if pos+kLen+4 > len(payload) {
			return nil, errCorruptStore
		}
		key := string(payload[pos : pos+kLen])
		pos += kLen

		vLen := int(binary.BigEndian.Uint32(payload[pos : pos+4]))
		pos += 4
		if pos+vLen > len(payload) {
			return nil, errCorruptStore
		}
		val := string(payload[pos : pos+vLen])
		pos += vLen
		store[key] = val
	}
	if pos != len(payload) {
		return nil, errCorruptStore
	}
	return store, nil
}

func sortedKeys(m map[string]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
