// Package dotenv parses and formats the dialect of env files used by
// Node dotenv (v16+), dotenvx, python-dotenv and Docker Compose.
//
// Format is the inverse of Parse for every string: a value is single-quoted
// when it contains neither a single quote nor CR/LF, and otherwise
// double-quoted with escapes that a POSIX shell will not expand or execute.
// Other dotenv parsers may still disagree about that double-quoted fallback.
package dotenv

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"strings"
)

// Entry is one assignment. Line is the 1-based line where the key starts.
// Parse keeps duplicates in file order; the last one wins when a caller
// applies the file.
type Entry struct {
	Key   string
	Value string
	Line  int
}

// Skip is a line ignored because its key is not valid. Only produced when
// ParseOptions.SkipInvalid is set.
type Skip struct {
	Line int
	Key  string
	Msg  string
}

// ParseOptions controls optional behaviour. The zero value parses literally:
// nothing is expanded.
type ParseOptions struct {
	// Expand turns on ${VAR}, $VAR and ${VAR:-default} in unquoted and
	// double-quoted values. Single-quoted and backtick-quoted values are
	// never expanded, and neither is an escaped \$.
	Expand bool
	// Lookup resolves a name that is not an earlier key in the same file.
	// A false ok means the name is undefined.
	Lookup func(name string) (value string, ok bool)
	// SkipInvalid reports lines with an invalid key in the skipped slice
	// instead of failing the parse. Unterminated quotes and trailing garbage
	// are still errors.
	SkipInvalid bool
}

// Parse reads a dotenv document. Values are literal: variable references are
// not expanded. Duplicates are preserved in order.
func Parse(r io.Reader) ([]Entry, error) {
	entries, _, err := ParseWith(r, ParseOptions{})
	return entries, err
}

// ParseWith is Parse with expansion and invalid-key handling.
func ParseWith(r io.Reader, opt ParseOptions) ([]Entry, []Skip, error) {
	src, err := io.ReadAll(r)
	if err != nil {
		return nil, nil, err
	}
	if bytes.HasPrefix(src, []byte{0xEF, 0xBB, 0xBF}) {
		src = src[3:]
	}
	p := &parser{src: src, line: 1, opt: opt}
	if opt.Expand {
		p.defined = map[string]string{}
	}
	if err := p.parse(); err != nil {
		return nil, nil, err
	}
	return p.entries, p.skipped, nil
}

// Quote quotes one value the way Format does.
//
// A value with no single quote and no CR/LF is wrapped in single quotes, which
// is literal for dotenv parsers and for a shell. Anything else is double-quoted
// with \\, \", \n, \r, \$ and backtick escaped, so sourcing the result in
// /bin/sh cannot expand or execute the value. \n and \r are dotenv escapes:
// a shell does not turn them back into line breaks.
func Quote(s string) string {
	if !strings.ContainsAny(s, "'\n\r") {
		return "'" + s + "'"
	}
	r := strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`, "\r", `\r`, `$`, `\$`, "`", "\\`")
	return `"` + r.Replace(s) + `"`
}

// Format writes entries as KEY=value lines in the given order. Parse(Format(x))
// reproduces every key and value; line numbers are assigned by Parse.
func Format(entries []Entry) []byte {
	var b bytes.Buffer
	for _, e := range entries {
		b.WriteString(e.Key)
		b.WriteByte('=')
		b.WriteString(Quote(e.Value))
		b.WriteByte('\n')
	}
	return b.Bytes()
}

type parseError struct {
	line      int
	msg       string
	skippable bool
}

func (e *parseError) Error() string { return fmt.Sprintf("line %d: %s", e.line, e.msg) }

func synErr(line int, msg string, skippable bool) error {
	return &parseError{line: line, msg: msg, skippable: skippable}
}

type parser struct {
	src     []byte
	i       int
	line    int
	opt     ParseOptions
	defined map[string]string
	entries []Entry
	skipped []Skip
}

func (p *parser) eof() bool { return p.i >= len(p.src) }

func (p *parser) peek() (byte, bool) {
	if p.i >= len(p.src) {
		return 0, false
	}
	b := p.src[p.i]
	if b == '\r' {
		return '\n', true
	}
	return b, true
}

// bump returns the next byte, treating CR and CRLF as a single newline.
func (p *parser) bump() (byte, bool) {
	if p.i >= len(p.src) {
		return 0, false
	}
	b := p.src[p.i]
	p.i++
	if b == '\r' {
		if p.i < len(p.src) && p.src[p.i] == '\n' {
			p.i++
		}
		p.line++
		return '\n', true
	}
	if b == '\n' {
		p.line++
	}
	return b, true
}

func (p *parser) skipHSpace() int {
	n := 0
	for {
		b, ok := p.peek()
		if !ok || (b != ' ' && b != '\t') {
			return n
		}
		p.bump()
		n++
	}
}

func (p *parser) skipLine() {
	for {
		b, ok := p.bump()
		if !ok || b == '\n' {
			return
		}
	}
}

func (p *parser) parse() error {
	for !p.eof() {
		line := p.line
		p.skipHSpace()
		b, ok := p.peek()
		if !ok {
			return nil
		}
		if b == '\n' {
			p.bump()
			continue
		}
		if b == '#' {
			p.skipLine()
			continue
		}
		if err := p.parseEntry(line); err != nil {
			var pe *parseError
			if p.opt.SkipInvalid && errors.As(err, &pe) && pe.skippable {
				p.skipped = append(p.skipped, Skip{Line: pe.line, Msg: pe.msg})
				p.skipLine()
				continue
			}
			return err
		}
	}
	return nil
}

func (p *parser) parseEntry(line int) error {
	p.consumeExport()
	key, err := p.readKey(line)
	if err != nil {
		return err
	}
	p.skipHSpace()
	sep, ok := p.peek()
	if !ok || (sep != '=' && sep != ':') {
		return synErr(line, "invalid key", true)
	}
	if sep == ':' && p.i+1 < len(p.src) {
		// "KEY: value" needs whitespace after the colon. End of input and a
		// line break are an empty value; "KEY:value" is not this form.
		next := p.src[p.i+1]
		if next != ' ' && next != '\t' && next != '\n' && next != '\r' {
			return synErr(line, "invalid key", true)
		}
	}
	p.bump() // separator
	spaces := p.skipHSpace()
	b, ok := p.peek()
	var value string
	expandable := false
	var segs []segment
	switch {
	case ok && b == '#' && spaces > 0:
		p.skipLine()
	case !ok || b == '\n':
		if ok {
			p.bump()
		}
	case b == '\'' || b == '"':
		if b == '"' {
			segs, err = p.readDouble(line)
			expandable = true
		} else {
			value, err = p.readLiteral('\'', line)
		}
		if err != nil {
			return err
		}
		if err := p.finishLine(); err != nil {
			return err
		}
	case b == '`':
		value, err = p.readLiteral('`', line)
		if err != nil {
			return err
		}
		if err := p.finishLine(); err != nil {
			return err
		}
	default:
		value = p.readUnquoted()
		expandable = true
		if c, ok := p.peek(); ok && c == '\n' {
			p.bump()
		}
	}
	if err != nil {
		return err
	}
	if segs != nil {
		if p.opt.Expand {
			value, err = expandSegments(segs, line, p.defined, p.opt.Lookup)
		} else {
			value = concatSegments(segs)
		}
		if err != nil {
			return err
		}
	} else if expandable && p.opt.Expand {
		value, err = expandSegments(unquotedSegments(value), line, p.defined, p.opt.Lookup)
		if err != nil {
			return err
		}
	}
	p.entries = append(p.entries, Entry{Key: key, Value: value, Line: line})
	if p.defined != nil {
		p.defined[key] = value
	}
	return nil
}

func (p *parser) consumeExport() {
	const word = "export"
	if p.i+len(word) > len(p.src) || string(p.src[p.i:p.i+len(word)]) != word {
		return
	}
	after := p.i + len(word)
	if after >= len(p.src) {
		return
	}
	c := p.src[after]
	if c != ' ' && c != '\t' {
		return
	}
	p.i = after
	p.skipHSpace()
}

func (p *parser) readKey(line int) (string, error) {
	start := p.i
	for p.i < len(p.src) && isKeyChar(p.src[p.i]) {
		p.i++
	}
	if p.i == start || p.i-start > 256 {
		return "", synErr(line, "invalid key", true)
	}
	return string(p.src[start:p.i]), nil
}

func isKeyChar(c byte) bool {
	return c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '.' || c == '_' || c == '-'
}

func (p *parser) readLiteral(quote byte, line int) (string, error) {
	if _, ok := p.bump(); !ok { // opening quote
		return "", synErr(line, "unterminated quote", false)
	}
	var b strings.Builder
	for {
		c, ok := p.bump()
		if !ok {
			return "", synErr(line, "unterminated quote", false)
		}
		if c == quote {
			return b.String(), nil
		}
		b.WriteByte(c)
	}
}

func (p *parser) readDouble(line int) ([]segment, error) {
	if _, ok := p.bump(); !ok {
		return nil, synErr(line, "unterminated quote", false)
	}
	var segs []segment
	var cur strings.Builder
	flush := func() {
		if cur.Len() == 0 {
			return
		}
		segs = append(segs, segment{text: cur.String()})
		cur.Reset()
	}
	for {
		c, ok := p.bump()
		if !ok {
			return nil, synErr(line, "unterminated quote", false)
		}
		if c == '"' {
			flush()
			if segs == nil {
				segs = []segment{}
			}
			return segs, nil
		}
		if c != '\\' {
			cur.WriteByte(c)
			continue
		}
		n, ok := p.bump()
		if !ok {
			return nil, synErr(line, "unterminated quote", false)
		}
		switch n {
		case 'n':
			cur.WriteByte('\n')
		case 'r':
			cur.WriteByte('\r')
		case 't':
			cur.WriteByte('\t')
		case '"':
			cur.WriteByte('"')
		case '\\':
			cur.WriteByte('\\')
		case '`':
			cur.WriteByte('`')
		case '$':
			// A dollar produced by \$ must not be expanded later.
			flush()
			segs = append(segs, segment{text: "$", literal: true})
		default:
			cur.WriteByte('\\')
			cur.WriteByte(n)
		}
	}
}

func (p *parser) readUnquoted() string {
	var b strings.Builder
	for {
		c, ok := p.peek()
		if !ok || c == '\n' {
			break
		}
		p.bump()
		b.WriteByte(c)
	}
	return trimUnquoted(b.String())
}

// trimUnquoted drops an inline comment introduced by space-or-tab then #,
// then trims surrounding horizontal whitespace.
func trimUnquoted(s string) string {
	cut := len(s)
	for i := 0; i < len(s); i++ {
		if s[i] == '#' && i > 0 && (s[i-1] == ' ' || s[i-1] == '\t') {
			cut = i - 1
			break
		}
	}
	return strings.Trim(s[:cut], " \t")
}

func (p *parser) finishLine() error {
	p.skipHSpace()
	b, ok := p.peek()
	if !ok {
		return nil
	}
	if b == '\n' {
		p.bump()
		return nil
	}
	if b == '#' {
		p.skipLine()
		return nil
	}
	return synErr(p.line, "garbage after closing quote", false)
}

// ---- expansion ----

// segment is a slice of an already-unescaped value. literal dollars (from \$)
// are not scanned for references.
type segment struct {
	text    string
	literal bool
}

func concatSegments(segs []segment) string {
	var b strings.Builder
	for _, s := range segs {
		b.WriteString(s.text)
	}
	return b.String()
}

// unquotedSegments marks \$ as a literal dollar and removes the backslash.
// Other backslashes stay in the expandable text.
func unquotedSegments(s string) []segment {
	var segs []segment
	var cur strings.Builder
	flush := func() {
		if cur.Len() == 0 {
			return
		}
		segs = append(segs, segment{text: cur.String()})
		cur.Reset()
	}
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+1 < len(s) && s[i+1] == '$' {
			flush()
			segs = append(segs, segment{text: "$", literal: true})
			i++
			continue
		}
		cur.WriteByte(s[i])
	}
	flush()
	return segs
}

func expandSegments(segs []segment, line int, defined map[string]string, lookup func(string) (string, bool)) (string, error) {
	var b strings.Builder
	for _, s := range segs {
		if s.literal {
			b.WriteString(s.text)
			continue
		}
		out, err := expandString(s.text, line, defined, lookup)
		if err != nil {
			return "", err
		}
		b.WriteString(out)
	}
	return b.String(), nil
}

func expandString(s string, line int, defined map[string]string, lookup func(string) (string, bool)) (string, error) {
	var b strings.Builder
	for i := 0; i < len(s); {
		if s[i] != '$' || i+1 >= len(s) {
			b.WriteByte(s[i])
			i++
			continue
		}
		if s[i+1] == '{' {
			end := strings.IndexByte(s[i+2:], '}')
			if end < 0 {
				return "", synErr(line, "unterminated expansion", false)
			}
			end = i + 2 + end
			body := s[i+2 : end]
			name, def, hasDef := strings.Cut(body, ":-")
			if !validVar(name) {
				return "", synErr(line, fmt.Sprintf("invalid expansion %q", body), false)
			}
			val, ok := resolve(name, defined, lookup)
			if !ok {
				if !hasDef {
					return "", synErr(line, fmt.Sprintf("undefined variable %q", name), false)
				}
				val = def
			}
			b.WriteString(val)
			i = end + 1
			continue
		}
		if varStart(s[i+1]) {
			j := i + 2
			for j < len(s) && varCont(s[j]) {
				j++
			}
			name := s[i+1 : j]
			val, ok := resolve(name, defined, lookup)
			if !ok {
				return "", synErr(line, fmt.Sprintf("undefined variable %q", name), false)
			}
			b.WriteString(val)
			i = j
			continue
		}
		b.WriteByte('$')
		i++
	}
	return b.String(), nil
}

func resolve(name string, defined map[string]string, lookup func(string) (string, bool)) (string, bool) {
	if defined != nil {
		if v, ok := defined[name]; ok {
			return v, true
		}
	}
	if lookup != nil {
		return lookup(name)
	}
	return "", false
}

func validVar(name string) bool {
	if name == "" || !varStart(name[0]) {
		return false
	}
	for i := 1; i < len(name); i++ {
		if !varCont(name[i]) {
			return false
		}
	}
	return true
}

func varStart(c byte) bool {
	return c == '_' || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z')
}

func varCont(c byte) bool {
	return varStart(c) || (c >= '0' && c <= '9')
}
