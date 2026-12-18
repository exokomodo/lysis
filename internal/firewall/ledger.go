package firewall

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/exokomodo/lysis/internal/schemas"
)

// GenesisPrevSHA256 is the canonical 64-zero prev_sha256 for sequence 1 in provenance-audit.v1.jsonl.
var GenesisPrevSHA256 = strings.Repeat("0", 64)

// ErrChainVerificationFailed is returned when provenance-audit.v1.jsonl fails integrity verification.
var ErrChainVerificationFailed = errors.New("provenance audit chain verification failed")

// ComputeEntrySHA256 computes the SHA-256 hex digest over the canonical JSON encoding
// of entry excluding the entry_sha256 field.
func ComputeEntrySHA256(entry schemas.ProvenanceAuditEntry) (string, error) {
	entry.EntrySHA256 = ""
	raw, err := json.Marshal(entry)
	if err != nil {
		return "", fmt.Errorf("marshal provenance entry: %w", err)
	}
	obj, err := decodeJSONObject(raw)
	if err != nil {
		return "", fmt.Errorf("decode provenance entry object: %w", err)
	}
	delete(obj, "entry_sha256")
	canon, err := canonicalJSON(obj)
	if err != nil {
		return "", fmt.Errorf("canonicalize provenance entry: %w", err)
	}
	sum := sha256.Sum256(canon)
	return hex.EncodeToString(sum[:]), nil
}

// AppendLedgerEntry verifies the existing chain (if any), chains prev_sha256 -> entry_sha256,
// validates the entry against provenance-audit.v1.json, and appends a canonical JSON line.
func AppendLedgerEntry(ledgerPath string, entry schemas.ProvenanceAuditEntry) (schemas.ProvenanceAuditEntry, error) {
	prevHash := GenesisPrevSHA256
	nextSeq := 1

	if info, err := os.Stat(ledgerPath); err == nil {
		if info.Size() > 0 {
			existing, verifyErr := VerifyChain(ledgerPath)
			if verifyErr != nil {
				return schemas.ProvenanceAuditEntry{}, fmt.Errorf("refusing to append to invalid ledger: %w", verifyErr)
			}
			last := existing[len(existing)-1]
			prevHash = last.EntrySHA256
			nextSeq = last.Seq + 1
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return schemas.ProvenanceAuditEntry{}, fmt.Errorf("stat ledger %s: %w", ledgerPath, err)
	}

	if strings.TrimSpace(entry.Timestamp) == "" {
		entry.Timestamp = time.Now().UTC().Format(time.RFC3339)
	}
	entry.Seq = nextSeq
	entry.PrevSHA256 = prevHash
	entry.EntrySHA256 = ""

	hash, err := ComputeEntrySHA256(entry)
	if err != nil {
		return schemas.ProvenanceAuditEntry{}, err
	}
	entry.EntrySHA256 = hash

	raw, err := json.Marshal(entry)
	if err != nil {
		return schemas.ProvenanceAuditEntry{}, fmt.Errorf("marshal entry: %w", err)
	}
	obj, err := decodeJSONObject(raw)
	if err != nil {
		return schemas.ProvenanceAuditEntry{}, fmt.Errorf("decode entry object: %w", err)
	}
	canonLine, err := canonicalJSON(obj)
	if err != nil {
		return schemas.ProvenanceAuditEntry{}, fmt.Errorf("canonicalize entry line: %w", err)
	}

	issues, err := ValidateAgainstSchema(schemas.ProvenanceAuditSchema, canonLine)
	if err != nil {
		return schemas.ProvenanceAuditEntry{}, fmt.Errorf("validate provenance entry schema: %w", err)
	}
	if len(issues) > 0 {
		return schemas.ProvenanceAuditEntry{}, fmt.Errorf("provenance entry violates schema at %s: %s", issues[0].JSONPointer, issues[0].Message)
	}

	if err := os.MkdirAll(filepath.Dir(ledgerPath), 0o755); err != nil {
		return schemas.ProvenanceAuditEntry{}, fmt.Errorf("create ledger parent dir: %w", err)
	}
	f, err := os.OpenFile(ledgerPath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		return schemas.ProvenanceAuditEntry{}, fmt.Errorf("open ledger %s: %w", ledgerPath, err)
	}
	defer func() { _ = f.Close() }()

	if _, err := f.Write(append(canonLine, '\n')); err != nil {
		return schemas.ProvenanceAuditEntry{}, fmt.Errorf("append ledger entry: %w", err)
	}
	if err := f.Sync(); err != nil {
		return schemas.ProvenanceAuditEntry{}, fmt.Errorf("sync ledger %s: %w", ledgerPath, err)
	}
	return entry, nil
}

// VerifyChain validates the entire hash-chained provenance-audit.v1.jsonl ledger.
// Any 1-byte tamper, formatting mutation, reorder, insertion, or deletion causes an error.
func VerifyChain(ledgerPath string) ([]schemas.ProvenanceAuditEntry, error) {
	data, err := os.ReadFile(ledgerPath)
	if err != nil {
		return nil, fmt.Errorf("%w: read %s: %w", ErrChainVerificationFailed, ledgerPath, err)
	}
	if len(data) == 0 {
		return nil, fmt.Errorf("%w: ledger %s is empty", ErrChainVerificationFailed, ledgerPath)
	}
	if data[len(data)-1] != '\n' {
		return nil, fmt.Errorf("%w: ledger %s missing terminating newline", ErrChainVerificationFailed, ledgerPath)
	}

	rawLines := bytes.Split(data[:len(data)-1], []byte("\n"))
	entries := make([]schemas.ProvenanceAuditEntry, 0, len(rawLines))
	expectedPrev := GenesisPrevSHA256

	for idx, line := range rawLines {
		lineNum := idx + 1
		if len(line) == 0 {
			return nil, fmt.Errorf("%w: line %d is blank", ErrChainVerificationFailed, lineNum)
		}

		// Validate schema strictly on the raw JSON line.
		issues, schemaErr := ValidateAgainstSchema(schemas.ProvenanceAuditSchema, line)
		if schemaErr != nil {
			return nil, fmt.Errorf("%w: line %d schema load error: %w", ErrChainVerificationFailed, lineNum, schemaErr)
		}
		if len(issues) > 0 {
			return nil, fmt.Errorf("%w: line %d schema violation at %s: %s", ErrChainVerificationFailed, lineNum, issues[0].JSONPointer, issues[0].Message)
		}

		// Parse into generic object preserving json.Number to verify canonical form and hash.
		obj, err := decodeJSONObject(line)
		if err != nil {
			return nil, fmt.Errorf("%w: line %d invalid JSON object: %w", ErrChainVerificationFailed, lineNum, err)
		}

		// Enforce exact canonical line encoding so even 1-byte whitespace/key-order tampering fails.
		expectedCanonLine, err := canonicalJSON(obj)
		if err != nil {
			return nil, fmt.Errorf("%w: line %d canonicalize: %w", ErrChainVerificationFailed, lineNum, err)
		}
		if !bytes.Equal(line, expectedCanonLine) {
			return nil, fmt.Errorf("%w: line %d is not canonical JSON (possible byte-level tamper)", ErrChainVerificationFailed, lineNum)
		}

		var entry schemas.ProvenanceAuditEntry
		dec := json.NewDecoder(bytes.NewReader(line))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&entry); err != nil {
			return nil, fmt.Errorf("%w: line %d decode entry: %w", ErrChainVerificationFailed, lineNum, err)
		}

		if entry.Seq != lineNum {
			return nil, fmt.Errorf("%w: line %d has seq=%d, expected %d (reorder or deletion detected)", ErrChainVerificationFailed, lineNum, entry.Seq, lineNum)
		}
		if entry.PrevSHA256 != expectedPrev {
			return nil, fmt.Errorf("%w: line %d prev_sha256=%s, expected %s", ErrChainVerificationFailed, lineNum, entry.PrevSHA256, expectedPrev)
		}

		withoutHash := make(map[string]any, len(obj)-1)
		for k, v := range obj {
			if k == "entry_sha256" {
				continue
			}
			withoutHash[k] = v
		}
		canonPayload, err := canonicalJSON(withoutHash)
		if err != nil {
			return nil, fmt.Errorf("%w: line %d canonicalize payload: %w", ErrChainVerificationFailed, lineNum, err)
		}
		sum := sha256.Sum256(canonPayload)
		computed := hex.EncodeToString(sum[:])
		if entry.EntrySHA256 != computed {
			return nil, fmt.Errorf("%w: line %d entry_sha256 mismatch (got %s, computed %s)", ErrChainVerificationFailed, lineNum, entry.EntrySHA256, computed)
		}

		expectedPrev = entry.EntrySHA256
		entries = append(entries, entry)
	}

	return entries, nil
}

func decodeJSONObject(raw []byte) (map[string]any, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var obj map[string]any
	if err := dec.Decode(&obj); err != nil {
		return nil, err
	}
	if obj == nil {
		return nil, errors.New("JSON value is not an object")
	}
	return obj, nil
}

// canonicalJSON encodes any JSON-compatible value with sorted object keys, no HTML escaping,
// and compact separators (no extra whitespace).
func canonicalJSON(v any) ([]byte, error) {
	var buf bytes.Buffer
	if err := writeCanonicalValue(&buf, v); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func writeCanonicalValue(buf *bytes.Buffer, v any) error {
	switch val := v.(type) {
	case nil:
		buf.WriteString("null")
		return nil
	case bool:
		if val {
			buf.WriteString("true")
		} else {
			buf.WriteString("false")
		}
		return nil
	case json.Number:
		buf.WriteString(val.String())
		return nil
	case string:
		enc, err := marshalNoEscape(val)
		if err != nil {
			return err
		}
		buf.Write(enc)
		return nil
	case []any:
		buf.WriteByte('[')
		for i, elem := range val {
			if i > 0 {
				buf.WriteByte(',')
			}
			if err := writeCanonicalValue(buf, elem); err != nil {
				return err
			}
		}
		buf.WriteByte(']')
		return nil
	case map[string]any:
		keys := make([]string, 0, len(val))
		for k := range val {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		buf.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				buf.WriteByte(',')
			}
			encKey, err := marshalNoEscape(k)
			if err != nil {
				return err
			}
			buf.Write(encKey)
			buf.WriteByte(':')
			if err := writeCanonicalValue(buf, val[k]); err != nil {
				return err
			}
		}
		buf.WriteByte('}')
		return nil
	default:
		enc, err := marshalNoEscape(val)
		if err != nil {
			return err
		}
		buf.Write(enc)
		return nil
	}
}

func marshalNoEscape(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	// Strip the trailing newline json.Encoder.Encode always adds.
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}
