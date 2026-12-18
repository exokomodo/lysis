package oracle

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
)

var (
	reInternalUnixPath = regexp.MustCompile(`(?:/Users/|/home/|/root/|/opt/|/etc/|/var/|/private/|/tmp/)[^\s"':]+`)
	reInternalWinPath  = regexp.MustCompile(`[A-Za-z]:\\[^\s"':]+`)
	reInternalCodeRef  = regexp.MustCompile(`\b[A-Za-z0-9_./-]+\.(?:c|cc|cpp|cxx|h|hpp|go|py|rs|js|ts|java|cs|rb|s|asm):\d+(?::\d+)?\b|File\s+"[^"]+\.py",\s+line\s+\d+`)
	reInternalSymbol   = regexp.MustCompile(`\b(?:FUN_[0-9a-fA-F]{4,}|DAT_[0-9a-fA-F]{4,}|(?:fcn|sym|sub)\.[A-Za-z0-9_.$]+|runtime\.[A-Za-z0-9_]+|main\.[A-Za-z0-9_]+|github\.com/[A-Za-z0-9_./-]+)\b`)
	reStackTrace       = regexp.MustCompile(`(?i)(?:goroutine\s+\d+|panic:|fatal error:|traceback\s+\(most recent call last\)|stack backtrace:|segmentation fault|sigsegv|sigabrt|assertion\s+.+\s+failed|0x[0-9a-f]{6,})`)
	reSensitiveCanary  = regexp.MustCompile(`\b(?:LYSIS_CANARY_[A-Za-z0-9_-]+|CANARY_[A-Za-z0-9_-]{4,})\b`)
	reRoomAInternals   = regexp.MustCompile(`(?i)\b(?:room-a|room_a)[/\\]`)
)

// ScrubTargetStderr redacts any Room A target stderr containing internal file paths,
// symbol names, stack traces, or canary markers into an opaque error class so target
// internals can never leak to Room B.
func ScrubTargetStderr(exitCode int, rawStderr string, forbiddenPaths []string) (string, string) {
	errorClass := ""
	if exitCode != 0 {
		errorClass = fmt.Sprintf("TARGET_NONZERO_EXIT(code=%d)", exitCode)
	}

	trimmed := strings.TrimSpace(rawStderr)
	if trimmed == "" {
		return "", errorClass
	}

	if containsTargetInternals(trimmed, forbiddenPaths) {
		if exitCode != 0 {
			return errorClass, errorClass
		}
		return "TARGET_STDERR_REDACTED", ""
	}

	// Multi-line target stderr on nonzero exit is conservatively collapsed to the opaque error class.
	if exitCode != 0 && strings.Contains(trimmed, "\n") {
		return errorClass, errorClass
	}

	return trimmed, errorClass
}

// ScrubTargetOutput strips any accidental Room A workspace or target binary paths from output text.
func ScrubTargetOutput(raw string, forbiddenPaths []string) string {
	out := raw
	paths := make([]string, 0, len(forbiddenPaths))
	for _, p := range forbiddenPaths {
		if t := strings.TrimSpace(p); t != "" {
			paths = append(paths, t)
		}
	}
	sort.Slice(paths, func(i, j int) bool {
		return len(paths[i]) > len(paths[j])
	})
	for _, p := range paths {
		out = strings.ReplaceAll(out, p, "<REDACTED_TARGET_PATH>")
	}
	out = reRoomAInternals.ReplaceAllString(out, "<REDACTED_ROOM_A>/")
	return out
}

func containsTargetInternals(s string, forbiddenPaths []string) bool {
	for _, p := range forbiddenPaths {
		if t := strings.TrimSpace(p); t != "" && strings.Contains(s, t) {
			return true
		}
	}
	return reInternalUnixPath.MatchString(s) ||
		reInternalWinPath.MatchString(s) ||
		reInternalCodeRef.MatchString(s) ||
		reInternalSymbol.MatchString(s) ||
		reStackTrace.MatchString(s) ||
		reSensitiveCanary.MatchString(s) ||
		reRoomAInternals.MatchString(s)
}
