package guard

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"regexp"
	"sort"
	"strings"
)

// MinSecretLen is the minimum byte length of a secret value tracked by the
// output scrubber. Shorter values would cause high false-positive rates.
const MinSecretLen = 6

// RedactMode controls how the scrubber reacts when a secret appears in output.
type RedactMode string

const (
	RedactModeRedact RedactMode = "redact"
	RedactModeFail   RedactMode = "fail"
)

// ErrSecretLeak is returned by a StreamScrubber configured with RedactModeFail
// as soon as a secret value is detected in the output stream.
var ErrSecretLeak = errors.New("secret leaked in command output")

// Secret is a named secret value injected into a child process.
type Secret struct {
	Name  string
	Value string
}

type pattern struct {
	bytes []byte
	key   string
}

type trieNode struct {
	children map[byte]*trieNode
	match    *pattern
}

// Scrubber is an immutable compiled set of secret byte patterns (raw, base64,
// hex, URL-encoded, and JSON-escaped) used to create per-stream sliding-window
// writers.
type Scrubber struct {
	root       *trieNode
	firstByte  [256]*trieNode // root lookup for matches and 1-byte EOF/chunk-end holdback
	twoByte    [8192]byte     // 65,536-bit L1-resident prefilter on first two bytes of every pattern
	hasPattern bool
}

// NewScrubber compiles patterns for every secret with len(Value) >= MinSecretLen.
func NewScrubber(secrets []Secret) *Scrubber {
	var pats []pattern
	seen := make(map[string]string) // pattern string -> winning key name

	// Sort secrets by descending value length, then key name, so longer secrets
	// win deterministically if two share an encoded form.
	sorted := append([]Secret(nil), secrets...)
	sort.Slice(sorted, func(i, j int) bool {
		if len(sorted[i].Value) != len(sorted[j].Value) {
			return len(sorted[i].Value) > len(sorted[j].Value)
		}
		return sorted[i].Name < sorted[j].Name
	})

	add := func(s, key string) {
		if len(s) < MinSecretLen {
			return
		}
		if _, exists := seen[s]; exists {
			return
		}
		seen[s] = key
		pats = append(pats, pattern{bytes: []byte(s), key: key})
	}

	for _, sec := range sorted {
		if len(sec.Value) < MinSecretLen {
			continue
		}
		for _, v := range encodeVariants(sec.Value) {
			add(v, sec.Name)
		}
		// Register embedded URL/DSN password components so stack traces or driver
		// errors printing just the password are scrubbed.
		for _, pw := range extractURLPasswords(sec.Value) {
			if len(pw) >= MinSecretLen {
				for _, v := range encodeVariants(pw) {
					add(v, sec.Name)
				}
			}
		}
		// Register substantial individual lines (>=16 bytes) of multiline secrets
		// (e.g. PEM private keys) so indented or single-line dumps are scrubbed.
		if strings.Contains(sec.Value, "\n") {
			for _, line := range strings.Split(sec.Value, "\n") {
				trimmed := strings.TrimSpace(line)
				if len(trimmed) < 16 || strings.HasPrefix(trimmed, "-----") {
					continue
				}
				add(trimmed, sec.Name)
			}
		}
	}

	sc := &Scrubber{root: &trieNode{}}
	for i := range pats {
		p := &pats[i]
		sc.insert(p)
	}
	sc.hasPattern = len(pats) > 0
	return sc
}

func (s *Scrubber) insert(p *pattern) {
	if len(p.bytes) < 2 {
		return
	}
	pair := uint16(p.bytes[0])<<8 | uint16(p.bytes[1])
	s.twoByte[pair>>3] |= 1 << (pair & 7)
	cur := s.firstByte[p.bytes[0]]
	if cur == nil {
		cur = &trieNode{}
		s.firstByte[p.bytes[0]] = cur
	}
	for _, b := range p.bytes[1:] {
		if cur.children == nil {
			cur.children = make(map[byte]*trieNode, 2)
		}
		next := cur.children[b]
		if next == nil {
			next = &trieNode{}
			cur.children[b] = next
		}
		cur = next
	}
	if cur.match == nil {
		cur.match = p
	}
}

var (
	// Matches scheme://user:password@host (greedy up to the last '@' in the
	// authority, preserving unescaped '@' or '/' inside passwords).
	urlPasswordRE = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9+.-]*://[^/\s:@]+:([^\s]+)@`)
	// Matches Go MySQL DSN `user:password@tcp(...)` and libpq/JDBC `password=...`.
	dsnPasswordRE = regexp.MustCompile(`(?:^|\s|[?&;])(?i:password)=([^\s&;'"\)]+)`)
	mysqlDSNRE    = regexp.MustCompile(`^[^:/\s@]+:([^\s@]+)@(?:tcp|unix)\(`)
	pctEscapeRE   = regexp.MustCompile(`%[0-9A-F]{2}`)
)

func extractURLPasswords(v string) []string {
	var out []string
	addPW := func(pw string) {
		if pw == "" {
			return
		}
		out = append(out, pw)
		if decoded, err := url.PathUnescape(pw); err == nil && decoded != "" && decoded != pw {
			out = append(out, decoded)
		}
	}
	if m := urlPasswordRE.FindStringSubmatch(v); len(m) == 2 {
		addPW(m[1])
	}
	if m := mysqlDSNRE.FindStringSubmatch(v); len(m) == 2 {
		addPW(m[1])
	}
	for _, m := range dsnPasswordRE.FindAllStringSubmatch(v, -1) {
		if len(m) == 2 {
			addPW(m[1])
		}
	}
	if u, err := url.Parse(v); err == nil && u.User != nil {
		if pw, ok := u.User.Password(); ok {
			addPW(pw)
		}
	}
	return out
}

func lowercasePctEscapes(s string) string {
	return pctEscapeRE.ReplaceAllStringFunc(s, strings.ToLower)
}

func encodeVariants(v string) []string {
	raw := []byte(v)
	rawNL := append(append([]byte(nil), raw...), '\n')

	out := []string{v}
	// PTYs with ONLCR translate \n to \r\n for multiline secrets.
	if strings.Contains(v, "\n") && !strings.Contains(v, "\r\n") {
		out = append(out, strings.ReplaceAll(v, "\n", "\r\n"))
	}

	// Base64 (standard, raw, URL, raw URL, plus trailing-newline echo forms).
	out = append(out,
		base64.StdEncoding.EncodeToString(raw),
		base64.RawStdEncoding.EncodeToString(raw),
		base64.URLEncoding.EncodeToString(raw),
		base64.RawURLEncoding.EncodeToString(raw),
		base64.StdEncoding.EncodeToString(rawNL),
		base64.RawStdEncoding.EncodeToString(rawNL),
	)

	// 3-offset aligned base64 interior cores (skip 0, 1, 2 bytes) so prefixed
	// base64 payloads like `Authorization: Basic base64("user:" + TOKEN)` or
	// `NAME=TOKEN` match regardless of prefix alignment. Require >= 6 raw bytes
	// (>= 8 base64 chars) to avoid false positives.
	for skip := 0; skip <= 2; skip++ {
		if len(raw)-skip < MinSecretLen {
			continue
		}
		n := ((len(raw) - skip) / 3) * 3
		if n < MinSecretLen {
			continue
		}
		slice := raw[skip : skip+n]
		out = append(out,
			base64.StdEncoding.EncodeToString(slice),
			base64.URLEncoding.EncodeToString(slice),
		)
	}

	// Hex (lower and upper). Note: hex(v) is already a prefix of hex(v+"\n").
	hx := hex.EncodeToString(raw)
	out = append(out, hx, strings.ToUpper(hx))

	// URL-encoded forms (form query, path, RFC 3986 / encodeURIComponent,
	// plus lowercase %xx hex escape variants).
	qEsc := url.QueryEscape(v)
	pEsc := url.PathEscape(v)
	rfcEsc := strings.ReplaceAll(qEsc, "+", "%20")
	for _, u := range []string{qEsc, pEsc, rfcEsc} {
		out = append(out, u)
		if low := lowercasePctEscapes(u); low != u {
			out = append(out, low)
		}
	}

	// JSON-escaped forms (HTML-escaped, non-HTML-escaped, and \/ slash-escaped).
	if jb, err := json.Marshal(v); err == nil && len(jb) >= 2 {
		s := string(jb[1 : len(jb)-1])
		out = append(out, s)
		if strings.Contains(s, "/") {
			out = append(out, strings.ReplaceAll(s, "/", `\/`))
		}
	}
	var noHTML bytes.Buffer
	enc := json.NewEncoder(&noHTML)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err == nil {
		s := strings.TrimSuffix(noHTML.String(), "\n")
		if len(s) >= 2 {
			inner := s[1 : len(s)-1]
			out = append(out, inner)
			if strings.Contains(inner, "/") {
				out = append(out, strings.ReplaceAll(inner, "/", `\/`))
			}
		}
	}

	return out
}

// StreamScrubber is a stateful sliding-window io.Writer for a single output
// stream (stdout, stderr, or PTY). It holds back only trailing bytes that are
// an active prefix of a secret pattern, flushing all other output immediately.
type StreamScrubber struct {
	scrubber *Scrubber
	dst      io.Writer
	mode     RedactMode
	onLeak   func(key string)
	pending  []byte
	aborted  bool
}

// NewStream wraps dst in a sliding-window scrubber.
func (s *Scrubber) NewStream(dst io.Writer, mode RedactMode, onLeak func(key string)) *StreamScrubber {
	if mode == "" {
		mode = RedactModeRedact
	}
	return &StreamScrubber{
		scrubber: s,
		dst:      dst,
		mode:     mode,
		onLeak:   onLeak,
	}
}

// Write scrubs p and writes all safe bytes immediately to the underlying writer.
func (w *StreamScrubber) Write(p []byte) (int, error) {
	if w.aborted {
		return 0, ErrSecretLeak
	}
	if len(p) == 0 {
		return 0, nil
	}
	if w.scrubber == nil || !w.scrubber.hasPattern {
		return w.dst.Write(p)
	}
	w.pending = append(w.pending, p...)
	if err := w.process(false); err != nil {
		return 0, err
	}
	return len(p), nil
}

// Flush processes any remaining held-back bytes at EOF.
func (w *StreamScrubber) Flush() error {
	if w.aborted {
		return nil
	}
	if w.scrubber == nil || !w.scrubber.hasPattern || len(w.pending) == 0 {
		return nil
	}
	return w.process(true)
}

func (w *StreamScrubber) process(eof bool) error {
	buf := w.pending
	n := len(buf)
	safeStart := 0
	i := 0
	sc := w.scrubber

	flushSafe := func(end int) error {
		if end > safeStart {
			if _, err := w.dst.Write(buf[safeStart:end]); err != nil {
				return err
			}
			safeStart = end
		}
		return nil
	}

	for i < n {
		// Fast 2-byte L1-resident prefilter skips ~98%+ of non-matching bytes
		// without touching the trie map. Every pattern has len >= MinSecretLen (6).
		if i+1 < n {
			pair := uint16(buf[i])<<8 | uint16(buf[i+1])
			if sc.twoByte[pair>>3]&(1<<(pair&7)) == 0 {
				i++
				continue
			}
		}

		node := sc.firstByte[buf[i]]
		if node == nil {
			i++
			continue
		}

		// Walk the trie starting at buf[i:].
		var best *pattern
		bestEnd := 0
		if node.match != nil {
			best = node.match
			bestEnd = i + 1
		}
		j := i + 1
		cur := node
		reachedEnd := false
		for {
			if j == n {
				reachedEnd = true
				break
			}
			next := cur.children[buf[j]]
			if next == nil {
				break
			}
			cur = next
			j++
			if cur.match != nil {
				best = cur.match
				bestEnd = j
			}
		}

		// If we hit the end of the current buffer while longer patterns could
		// still match, hold back from i until more bytes arrive (unless EOF, or
		// fail mode already has a complete match and must abort immediately).
		if reachedEnd && !eof && len(cur.children) > 0 && !(w.mode == RedactModeFail && best != nil) {
			if err := flushSafe(i); err != nil {
				return err
			}
			remLen := n - i
			if cap(w.pending) > 128*1024 && remLen < 4096 {
				rem := make([]byte, remLen)
				copy(rem, buf[i:])
				w.pending = rem
			} else {
				copy(w.pending, buf[i:])
				w.pending = w.pending[:remLen]
			}
			return nil
		}

		if best != nil {
			if err := flushSafe(i); err != nil {
				return err
			}
			if w.onLeak != nil {
				w.onLeak(best.key)
			}
			marker := fmt.Sprintf("[REDACTED:%s]", best.key)
			if _, err := io.WriteString(w.dst, marker); err != nil {
				return err
			}
			if w.mode == RedactModeFail {
				w.aborted = true
				w.pending = nil
				return ErrSecretLeak
			}
			i = bestEnd
			safeStart = i
			continue
		}

		i++
	}

	if err := flushSafe(n); err != nil {
		return err
	}
	w.pending = w.pending[:0]
	return nil
}
