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
	"strings"
	"testing"
)

func scrubAll(sc *Scrubber, input string, chunkSize int, mode RedactMode) (out string, leaks []string, err error) {
	var buf bytes.Buffer
	stream := sc.NewStream(&buf, mode, func(key string) {
		leaks = append(leaks, key)
	})
	data := []byte(input)
	if chunkSize <= 0 {
		chunkSize = len(data)
		if chunkSize == 0 {
			chunkSize = 1
		}
	}
	for i := 0; i < len(data); i += chunkSize {
		end := min(i+chunkSize, len(data))
		if _, err = stream.Write(data[i:end]); err != nil {
			return buf.String(), leaks, err
		}
	}
	err = stream.Flush()
	return buf.String(), leaks, err
}

func TestScrubberVariantsAndMinLength(t *testing.T) {
	val := "s3cr3t/val+with&chars<1>\nline2"
	sc := NewScrubber([]Secret{
		{Name: "SHORT", Value: "12345"}, // < 6 bytes: ignored
		{Name: "EXACT6", Value: "123456"},
		{Name: "API_KEY", Value: val},
		{Name: "DB_URL", Value: "postgres://app:p@ss+w0rd@db.internal/mydb?ssl=true"},
		{Name: "MYSQL_DSN", Value: "svc:MySqlPass99!@tcp(127.0.0.1:3306)/app"},
		{Name: "LIBPQ", Value: "host=db user=app password=LibPqSecret77 dbname=app"},
		{Name: "PEM_KEY", Value: "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7\n-----END PRIVATE KEY-----"},
	})

	b64Std := base64.StdEncoding.EncodeToString([]byte(val))
	b64Raw := base64.RawStdEncoding.EncodeToString([]byte(val))
	b64URL := base64.URLEncoding.EncodeToString([]byte(val))
	b64NL := base64.StdEncoding.EncodeToString([]byte(val + "\n"))
	hexLow := hex.EncodeToString([]byte(val))
	hexUp := strings.ToUpper(hexLow)
	urlQ := url.QueryEscape(val)
	urlP := url.PathEscape(val)
	urlRFC3986 := strings.ReplaceAll(urlQ, "+", "%20")
	urlLowHex := lowercasePctEscapes(urlRFC3986)
	jb, _ := json.Marshal(val)
	jsonEsc := string(jb[1 : len(jb)-1])
	jsonSlash := strings.ReplaceAll(jsonEsc, "/", `\/`)
	crlf := strings.ReplaceAll(val, "\n", "\r\n")

	cases := []struct {
		name string
		in   string
		want string
	}{
		{"short_ignored", "pin=12345 ok", "pin=12345 ok"},
		{"exact_six", "pin=123456 ok", "pin=[REDACTED:EXACT6] ok"},
		{"raw", "before " + val + " after", "before [REDACTED:API_KEY] after"},
		{"pty_crlf", "before " + crlf + " after", "before [REDACTED:API_KEY] after"},
		{"base64_std", "b64=" + b64Std + "!", "b64=[REDACTED:API_KEY]!"},
		{"base64_raw", "b64=" + b64Raw + "!", "b64=[REDACTED:API_KEY]!"},
		{"base64_url", "b64=" + b64URL + "!", "b64=[REDACTED:API_KEY]!"},
		{"base64_echo_nl", "b64=" + b64NL + "!", "b64=[REDACTED:API_KEY]!"},
		{"hex_lower", "hex=" + hexLow + "!", "hex=[REDACTED:API_KEY]!"},
		{"hex_upper", "hex=" + hexUp + "!", "hex=[REDACTED:API_KEY]!"},
		{"url_query", "q=" + urlQ + "&x=1", "q=[REDACTED:API_KEY]&x=1"},
		{"url_path", "p/" + urlP + "/end", "p/[REDACTED:API_KEY]/end"},
		{"url_rfc3986", "c=" + urlRFC3986 + "&ok=1", "c=[REDACTED:API_KEY]&ok=1"},
		{"url_lowercase_pct", "c=" + urlLowHex + "&ok=1", "c=[REDACTED:API_KEY]&ok=1"},
		{"json_escaped", `{"k":"` + jsonEsc + `"}`, `{"k":"[REDACTED:API_KEY]"}`},
		{"json_slash_escaped", `{"k":"` + jsonSlash + `"}`, `{"k":"[REDACTED:API_KEY]"}`},
		{"embedded_url_password", "auth failed for password p@ss+w0rd on db", "auth failed for password [REDACTED:DB_URL] on db"},
		{"mysql_dsn_password", "err: MySqlPass99! rejected", "err: [REDACTED:MYSQL_DSN] rejected"},
		{"libpq_password", "err: LibPqSecret77 rejected", "err: [REDACTED:LIBPQ] rejected"},
		{"pem_indented_line", "  MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7\n", "  [REDACTED:PEM_KEY]\n"},
	}

	for _, tc := range cases {
		for _, chunk := range []int{0, 1, 2, 3, 7, 13} {
			got, _, err := scrubAll(sc, tc.in, chunk, RedactModeRedact)
			if err != nil {
				t.Fatalf("%s (chunk=%d): err=%v", tc.name, chunk, err)
			}
			if got != tc.want {
				t.Errorf("%s (chunk=%d): got %q, want %q", tc.name, chunk, got, tc.want)
			}
		}
	}
}

func TestScrubberPrefixOverlapAndZeroLatencyPrompt(t *testing.T) {
	sc := NewScrubber([]Secret{
		{Name: "SHORT_K", Value: "secret1"},
		{Name: "LONG_K", Value: "secret123"},
	})

	// Non-matching interactive prompt must flush immediately without Flush().
	var buf bytes.Buffer
	stream := sc.NewStream(&buf, RedactModeRedact, nil)
	if _, err := stream.Write([]byte("mydb=> ")); err != nil {
		t.Fatal(err)
	}
	if buf.String() != "mydb=> " {
		t.Fatalf("interactive prompt buffered unexpectedly: %q", buf.String())
	}

	// Overlapping prefix: "secret123" must win over "secret1" across 1-byte chunks.
	got, leaks, err := scrubAll(sc, "a=secret123 b=secret1 c=secr", 1, RedactModeRedact)
	if err != nil {
		t.Fatal(err)
	}
	want := "a=[REDACTED:LONG_K] b=[REDACTED:SHORT_K] c=secr"
	if got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
	if len(leaks) != 2 || leaks[0] != "LONG_K" || leaks[1] != "SHORT_K" {
		t.Fatalf("leaks = %v", leaks)
	}
}

func TestScrubberFailModeAbortsWithoutLeaking(t *testing.T) {
	secret := "sk-live-topsecret999"
	sc := NewScrubber([]Secret{{Name: "STRIPE_KEY", Value: secret}})

	got, leaks, err := scrubAll(sc, "ok line\nleaked: "+secret+" trailing", 4, RedactModeFail)
	if !errors.Is(err, ErrSecretLeak) {
		t.Fatalf("err = %v, want ErrSecretLeak", err)
	}
	if strings.Contains(got, secret) {
		t.Fatalf("raw secret leaked in fail mode: %q", got)
	}
	if len(leaks) != 1 || leaks[0] != "STRIPE_KEY" {
		t.Fatalf("leaks = %v", leaks)
	}

	// Regression: fail mode must abort immediately on a complete match even
	// when that match is a prefix of a longer pattern (e.g. raw vs padded base64),
	// without waiting for EOF or more bytes.
	b64Raw := base64.RawStdEncoding.EncodeToString([]byte(secret))
	var immediate bytes.Buffer
	stream := sc.NewStream(&immediate, RedactModeFail, nil)
	if _, err := stream.Write([]byte(b64Raw)); !errors.Is(err, ErrSecretLeak) {
		t.Fatalf("fail mode delayed abort on base64 prefix: err=%v out=%q", err, immediate.String())
	}
}

func TestScrubberPrefixedBase64AllAlignments(t *testing.T) {
	tok := "ghp_RedTeamCanaryToken77441122"
	sc := NewScrubber([]Secret{{Name: "CANARY_TOKEN", Value: tok}})

	for _, prefix := range []string{"user:", "x", "abc", "TOKEN="} {
		encoded := base64.StdEncoding.EncodeToString([]byte(prefix + tok))
		got, leaks, err := scrubAll(sc, "Authorization: Basic "+encoded+"\n", 5, RedactModeRedact)
		if err != nil {
			t.Fatalf("prefix %q: err=%v", prefix, err)
		}
		if !strings.Contains(got, "[REDACTED:CANARY_TOKEN]") || len(leaks) == 0 {
			t.Fatalf("prefix %q (len=%d mod3=%d) was not scrubbed: %q", prefix, len(prefix), len(prefix)%3, got)
		}
		if strings.Contains(got, encoded) {
			t.Fatalf("prefix %q leaked full base64 %q in %q", prefix, encoded, got)
		}
	}
}

func makeBenchSecrets(n int) []Secret {
	const alpha = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
	out := make([]Secret, n)
	for i := 0; i < n; i++ {
		c1 := alpha[i%len(alpha)]
		c2 := alpha[(i*7+3)%len(alpha)]
		out[i] = Secret{
			Name:  fmt.Sprintf("SECRET_KEY_%03d", i),
			Value: fmt.Sprintf("%c%c-live-%03d-a9b8c7d6e5f40123456789abcdef", c1, c2, i),
		}
	}
	return out
}

func BenchmarkNewScrubber(b *testing.B) {
	for _, n := range []int{10, 50, 200} {
		secs := makeBenchSecrets(n)
		b.Run(fmt.Sprintf("secrets=%d", n), func(b *testing.B) {
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				_ = NewScrubber(secs)
			}
		})
	}
}

func BenchmarkStreamScrubberThroughput(b *testing.B) {
	line := []byte(`{"ts":"2026-12-23T09:48:01Z","level":"info","service":"api-gateway","req_id":"7f8e9a0b-1c2d-4e5f-8a9b-0c1d2e3f4a5b","status":200,"latency_ms":14.2,"msg":"handled request cleanly"}` + "\n")
	chunk := bytes.Repeat(line, 180) // ~32 KB per Write, matching io.Copy

	for _, n := range []int{10, 50, 200} {
		sc := NewScrubber(makeBenchSecrets(n))
		b.Run(fmt.Sprintf("clean/secrets=%d", n), func(b *testing.B) {
			b.SetBytes(int64(len(chunk)))
			b.ReportAllocs()
			stream := sc.NewStream(io.Discard, RedactModeRedact, nil)
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				if _, err := stream.Write(chunk); err != nil {
					b.Fatal(err)
				}
			}
			_ = stream.Flush()
		})
	}
}

func BenchmarkASTGuardEvaluate(b *testing.B) {
	g := ASTGuard{}
	secrets := make(map[string]bool, 50)
	for i := 0; i < 50; i++ {
		secrets[fmt.Sprintf("SECRET_KEY_%03d", i)] = true
	}
	cases := []struct {
		name string
		argv []string
	}{
		{"direct_binary", []string{"terraform", "plan", "-no-color"}},
		{"shell_psql", []string{"sh", "-c", `psql "$SECRET_KEY_001" -c "select 1"`}},
		{"shell_curl_jq", []string{"sh", "-c", `curl -s -H "Authorization: Bearer $SECRET_KEY_001" https://api.example.com | jq .status`}},
	}
	for _, tc := range cases {
		b.Run(tc.name, func(b *testing.B) {
			req := Request{Argv: tc.argv, SecretNames: secrets}
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				_ = g.Evaluate(req)
			}
		})
	}
}
