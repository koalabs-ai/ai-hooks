package redact

import (
	"encoding/base64"
	"strings"
	"unicode/utf8"
)

// Base64 that holds a secret. A run of base64 characters is decoded and, when the
// result is readable text in which the other detectors find something, the whole
// run is replaced. What is not text (images, hashes, keys, compressed data) is
// left alone after looking at its first bytes, so the cost is small.

const (
	minB64  = 24
	kindB64 = "base64-secret"
)

// weakKinds fire on ordinary source code, where `password = x` is common. They
// are not enough to throw a whole encoded file away.
var weakKinds = map[string]bool{"password-label": true, "env-secret-short": true, "libpq-password": true, "postgres-password": true}

// B64Budget is how many characters of base64 that is text one call looks into: a
// hook has to answer in seconds.
const B64Budget = 2 << 20

func b64Byte(c byte) bool {
	return asciiWord(c) || c == '+' || c == '/' || c == '-'
}

// decodeB64 decodes standard or URL-safe base64, padded or not.
func decodeB64(s string) (string, bool) {
	s = strings.TrimRight(s, "=")
	if len(s)%4 == 1 {
		return "", false
	}
	enc := base64.RawStdEncoding
	if strings.ContainsAny(s, "-_") {
		enc = base64.RawURLEncoding
	}
	head := s
	if len(head) > 64 {
		head = head[:64]
	}
	if b, err := enc.DecodeString(head); err != nil || !readable(b) {
		return "", false
	}
	b, err := enc.DecodeString(s)
	if err != nil || !readable(b) {
		return "", false
	}
	return string(b), true
}

// readable: UTF-8 text with hardly any control characters. A character cut in
// half at either end is fine: lines and prefixes are decoded on their own.
func readable(b []byte) bool {
	for i := 0; i < 3 && len(b) > 0 && !utf8.RuneStart(b[0]); i++ {
		b = b[1:]
	}
	for i := 1; i <= 3 && i <= len(b); i++ {
		if c := b[len(b)-i]; utf8.RuneStart(c) {
			if c >= 0x80 && !utf8.FullRune(b[len(b)-i:]) {
				b = b[:len(b)-i]
			}
			break
		}
	}
	if len(b) == 0 || !utf8.Valid(b) {
		return false
	}
	odd := 0
	for _, c := range b {
		if c == 0 {
			return false
		}
		if c < 0x20 && c != '\n' && c != '\r' && c != '\t' || c == 0x7f {
			odd++
		}
	}
	return odd*20 <= len(b)
}

// wrapped extends a run that fills its line over the following lines, as base64
// tools wrap their output: full lines of one width, the last one shorter and padded.
// A line is taken only if it decodes to text by itself, so a word that happens to
// follow is not swallowed; a tail under 8 characters needs its padding (left out, it
// shows at most 3 bytes). end is the offset after the run.
func wrapped(s string, start, end int) int {
	width := end - start
	if width < 60 || width%4 != 0 || s[end-1] == '=' || start > 0 && s[start-1] != '\n' {
		return end
	}
	for {
		i := end
		if i < len(s) && s[i] == '\r' {
			i++
		}
		if i >= len(s) || s[i] != '\n' {
			return end
		}
		i++
		j := i
		for j < len(s) && b64Byte(s[j]) {
			j++
		}
		for j < len(s) && s[j] == '=' {
			j++
		}
		if j-i < 8 && s[j-1] != '=' || (j-i)%4 != 0 || j-i > width || j < len(s) && s[j] != '\n' && s[j] != '\r' {
			return end
		}
		if _, ok := decodeB64(s[i:j]); !ok {
			return end
		}
		end = j
		if j-i < width || s[j-1] == '=' {
			return end
		}
	}
}

func redactB64(s string, known map[string]string, counts map[string]int, budget *int) string {
	var b strings.Builder
	last := 0
	for i := 0; i < len(s); {
		if !b64Byte(s[i]) {
			i++
			continue
		}
		j := i
		for j < len(s) && b64Byte(s[j]) {
			j++
		}
		if j-i < minB64 {
			i = j
			continue
		}
		for k := 0; k < 2 && j < len(s) && s[j] == '='; k++ {
			j++
		}
		end := wrapped(s, i, j)
		if end-i <= *budget {
			raw := strings.NewReplacer("\n", "", "\r", "").Replace(s[i:end])
			if text, ok := decodeB64(raw); ok {
				*budget -= len(raw)
				if _, found := redactCore(text, known); strong(found) {
					b.WriteString(s[last:i])
					b.WriteString("<REDACTED:" + kindB64 + ":" + fp(raw) + ">")
					last = end
					counts[kindB64]++
				}
			}
		}
		i = end
	}
	if last == 0 {
		return s
	}
	b.WriteString(s[last:])
	return b.String()
}

func strong(found map[string]int) bool {
	for k := range found {
		if !weakKinds[k] {
			return true
		}
	}
	return false
}
