package vaultsync

import (
	"context"
	"encoding/xml"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/brianineza/mac-secrets/internal/vault"
)

// fakeS3 is a path-style S3 endpoint with just the calls sync makes. It
// insists on SigV4-signed requests from the expected key.
type fakeS3 struct {
	t       *testing.T
	mu      sync.Mutex
	objects map[string][]byte
	calls   []string
}

func (f *fakeS3) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !strings.HasPrefix(r.Header.Get("Authorization"), "AWS4-HMAC-SHA256 Credential=AKID/") {
		w.WriteHeader(http.StatusForbidden)
		io.WriteString(w, `<Error><Code>AccessDenied</Code></Error>`)
		return
	}
	bucket, key, _ := strings.Cut(strings.TrimPrefix(r.URL.Path, "/"), "/")
	if bucket != "vault" {
		w.WriteHeader(http.StatusNotFound)
		io.WriteString(w, `<Error><Code>NoSuchBucket</Code></Error>`)
		return
	}
	f.calls = append(f.calls, r.Method+" "+key)
	switch {
	case r.Method == http.MethodPut:
		b, _ := io.ReadAll(r.Body)
		f.objects[key] = b
		w.Header().Set("ETag", etagOf(b))
	case r.Method == http.MethodGet && key == "":
		q := r.URL.Query()
		if q.Get("list-type") != "2" {
			f.t.Errorf("list without list-type=2: %s", r.URL)
		}
		type content struct{ Key string }
		type prefix struct{ Prefix string }
		res := struct {
			XMLName        xml.Name  `xml:"ListBucketResult"`
			Contents       []content `xml:"Contents"`
			CommonPrefixes []prefix  `xml:"CommonPrefixes"`
			IsTruncated    bool
		}{}
		p, delim := q.Get("prefix"), q.Get("delimiter")
		var keys []string
		for k := range f.objects {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		for _, k := range keys {
			rest, ok := strings.CutPrefix(k, p)
			if !ok {
				continue
			}
			if delim != "" {
				if dir, _, ok := strings.Cut(rest, delim); ok {
					cp := prefix{p + dir + delim}
					if !slices.Contains(res.CommonPrefixes, cp) {
						res.CommonPrefixes = append(res.CommonPrefixes, cp)
					}
					continue
				}
			}
			res.Contents = append(res.Contents, content{k})
		}
		w.Header().Set("Content-Type", "application/xml")
		xml.NewEncoder(w).Encode(res)
	case r.Method == http.MethodGet:
		b, ok := f.objects[key]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			io.WriteString(w, `<Error><Code>NoSuchKey</Code></Error>`)
			return
		}
		if inm := r.Header.Get("If-None-Match"); inm != "" && inm == etagOf(b) {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Header().Set("ETag", etagOf(b))
		w.Write(b)
	case r.Method == http.MethodDelete:
		delete(f.objects, key)
		w.WriteHeader(http.StatusNoContent)
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

func TestS3BucketAgainstFakeServer(t *testing.T) {
	ctx := context.Background()
	fake := &fakeS3{t: t, objects: map[string][]byte{}}
	srv := httptest.NewServer(fake)
	defer srv.Close()
	conn := Connection{Endpoint: srv.URL, Bucket: "vault", AccessKeyID: "AKID", SecretAccessKey: "secret"}
	b, err := NewS3(conn)
	if err != nil {
		t.Fatal(err)
	}
	if err := b.Put(ctx, "p/d/dev1/head", []byte("one")); err != nil {
		t.Fatal(err)
	}
	b.Put(ctx, "p/d/dev2/r/000000000001", []byte("two"))
	data, etag, err := b.Get(ctx, "p/d/dev1/head", "")
	if err != nil || string(data) != "one" || etag == "" {
		t.Fatalf("get = %q %q %v", data, etag, err)
	}
	if _, _, err := b.Get(ctx, "p/d/dev1/head", etag); !errors.Is(err, ErrNotModified) {
		t.Fatalf("conditional get = %v", err)
	}
	if _, _, err := b.Get(ctx, "p/missing", ""); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing = %v", err)
	}
	dirs, err := b.Dirs(ctx, "p/d/")
	if err != nil || strings.Join(dirs, ",") != "dev1,dev2" {
		t.Fatalf("dirs = %v %v", dirs, err)
	}
	keys, err := b.Keys(ctx, "p/")
	if err != nil || len(keys) != 2 {
		t.Fatalf("keys = %v %v", keys, err)
	}
	if err := b.Delete(ctx, "p/d/dev1/head"); err != nil {
		t.Fatal(err)
	}

	wrong := conn
	wrong.AccessKeyID = "OTHER"
	bad, _ := NewS3(wrong)
	if err := bad.Put(ctx, "x", []byte("y")); err == nil || !strings.Contains(err.Error(), "access denied") {
		t.Fatalf("wrong key = %v", err)
	}
	if _, err := NewS3(Connection{Endpoint: "http://example.com", Bucket: "b", AccessKeyID: "a", SecretAccessKey: "s"}); err == nil {
		t.Fatal("accepted plain http to a remote host")
	}
}

func TestSyncThroughS3(t *testing.T) {
	ctx := context.Background()
	fake := &fakeS3{t: t, objects: map[string][]byte{}}
	srv := httptest.NewServer(fake)
	defer srv.Close()
	a, b := newMac(t, nil), newMac(t, nil)
	a.e.NewBucket, b.e.NewBucket = NewS3, NewS3
	a.v.Store.CreateProject("app", []string{"dev"})
	if err := a.v.Add(a.env(t, "app", "dev"), "TOKEN", []byte("token-123456"), vaultOpts); err != nil {
		t.Fatal(err)
	}
	conn, err := a.e.Setup(ctx, SetupOptions{Endpoint: srv.URL, Bucket: "vault", AccessKeyID: "AKID", SecretAccessKey: "secret", DeviceName: "A"})
	if err != nil {
		t.Fatal(err)
	}
	mk, _ := a.v.ExportMasterKey()
	if _, err := b.e.Join(ctx, conn, &mk, "B"); err != nil {
		t.Fatal(err)
	}
	if got := b.reveal(t, "app", "dev", "TOKEN"); got != "token-123456" {
		t.Fatalf("b reads %q", got)
	}
	// An idle round costs a listing and one 304 per other Mac.
	b.sync(t)
	fake.calls = nil
	b.sync(t)
	want := "GET ,GET " + mustKeys(conn).head(must(a.v.Store.DeviceID()))
	if strings.Join(fake.calls, ",") != want {
		t.Fatalf("idle sync made %d calls: %v", len(fake.calls), fake.calls)
	}
}

var vaultOpts = vault.Options{}

func mustKeys(c Connection) keys {
	k, err := deriveKeys(c)
	if err != nil {
		panic(err)
	}
	return k
}
