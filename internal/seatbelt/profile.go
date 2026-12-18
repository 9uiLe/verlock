// Package seatbelt builds macOS Seatbelt (SBPL) profiles.
// Generation is pure: it does not look at the process environment or the disk.
package seatbelt

import (
	"fmt"
	"path/filepath"
	"strings"
)

// Kind selects which profile to generate.
type Kind string

const (
	KindAI   Kind = "ai"
	KindTest Kind = "test"
)

// Paths are the absolute paths the profile names. They are data, not looked up.
type Paths struct {
	// Home is the real user home (/Users/<name> on macOS).
	Home string
	// VerlockHome is the verlock state directory, usually Home/.verlock.
	VerlockHome string
	// Socket is the daemon's Unix socket.
	Socket string
}

// Generate returns one SBPL profile.
func Generate(kind Kind, p Paths) (string, error) {
	home, err := cleanAbs(p.Home)
	if err != nil {
		return "", fmt.Errorf("home: %w", err)
	}
	state, err := cleanAbs(p.VerlockHome)
	if err != nil {
		return "", fmt.Errorf("verlock home: %w", err)
	}
	socket, err := cleanAbs(p.Socket)
	if err != nil {
		return "", fmt.Errorf("socket: %w", err)
	}
	switch kind {
	case KindAI:
		return aiProfile(home, state), nil
	case KindTest:
		return testProfile(state, socket), nil
	default:
		return "", fmt.Errorf("unknown seatbelt profile %q", kind)
	}
}

func aiProfile(home, state string) string {
	var b strings.Builder
	b.WriteString("(version 1)\n")
	b.WriteString("(allow default)\n")
	b.WriteString("; Verlock AI guardrail. Default allow keeps Xcode, simulators, Gradle, and the network working.\n")
	denyTree(&b, state)
	if alt := firmlink(state); alt != "" {
		denyTree(&b, alt)
	}
	agents := filepath.Join(home, "Library", "LaunchAgents")
	denyWrite(&b, agents)
	if alt := firmlink(agents); alt != "" {
		denyWrite(&b, alt)
	}
	b.WriteString("(deny lsopen)\n")
	b.WriteString("(deny appleevent-send)\n")
	b.WriteString("(deny job-creation)\n")
	return b.String()
}

func testProfile(state, socket string) string {
	keys := filepath.Join(state, "keys")
	var b strings.Builder
	b.WriteString("(version 1)\n")
	b.WriteString("(allow default)\n")
	b.WriteString("; Test execution may read the workspace. Keys and the control socket stay closed.\n")
	denyTree(&b, keys)
	if alt := firmlink(keys); alt != "" {
		denyTree(&b, alt)
	}
	denyLiteral(&b, socket)
	if alt := firmlink(socket); alt != "" {
		denyLiteral(&b, alt)
	}
	q := quote(socket)
	b.WriteString("(deny network-outbound (literal " + q + "))\n")
	b.WriteString("(deny network-bind (literal " + q + "))\n")
	if alt := firmlink(socket); alt != "" {
		aq := quote(alt)
		b.WriteString("(deny network-outbound (literal " + aq + "))\n")
		b.WriteString("(deny network-bind (literal " + aq + "))\n")
	}
	return b.String()
}

func denyTree(b *strings.Builder, path string) {
	q := quote(path)
	b.WriteString("(deny file-read* (subpath " + q + "))\n")
	b.WriteString("(deny file-write* (subpath " + q + "))\n")
	b.WriteString("(deny file-write-create (subpath " + q + "))\n")
	b.WriteString("(deny file-write-unlink (subpath " + q + "))\n")
	b.WriteString("(deny file-write-unlink (literal " + q + "))\n")
}

func denyWrite(b *strings.Builder, path string) {
	q := quote(path)
	b.WriteString("(deny file-write* (subpath " + q + "))\n")
	b.WriteString("(deny file-write-create (subpath " + q + "))\n")
	b.WriteString("(deny file-write-unlink (subpath " + q + "))\n")
	b.WriteString("(deny file-write-unlink (literal " + q + "))\n")
}

func denyLiteral(b *strings.Builder, path string) {
	q := quote(path)
	b.WriteString("(deny file-read* (literal " + q + "))\n")
	b.WriteString("(deny file-write* (literal " + q + "))\n")
	b.WriteString("(deny file-write-create (literal " + q + "))\n")
	b.WriteString("(deny file-write-unlink (literal " + q + "))\n")
}

// firmlink is the /System/Volumes/Data spelling of an under-/Users path.
func firmlink(path string) string {
	const prefix = "/Users/"
	if !strings.HasPrefix(path, prefix) {
		return ""
	}
	return "/System/Volumes/Data" + path
}

func cleanAbs(path string) (string, error) {
	if path == "" {
		return "", fmt.Errorf("path is empty")
	}
	for _, r := range path {
		if r < 0x20 || r == 0x7f {
			return "", fmt.Errorf("path contains a control character")
		}
	}
	if !filepath.IsAbs(path) {
		return "", fmt.Errorf("path must be absolute")
	}
	clean := filepath.Clean(path)
	if clean == "/" {
		return "", fmt.Errorf("path is not specific enough")
	}
	for _, seg := range strings.Split(clean, string(filepath.Separator)) {
		if seg == ".." {
			return "", fmt.Errorf("path is not specific enough")
		}
	}
	return clean, nil
}

func quote(path string) string {
	var b strings.Builder
	b.WriteByte('"')
	for _, r := range path {
		switch r {
		case '\\', '"':
			b.WriteByte('\\')
			b.WriteRune(r)
		default:
			b.WriteRune(r)
		}
	}
	b.WriteByte('"')
	return b.String()
}
