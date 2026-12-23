package s3

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestNormalizeEndpoint(t *testing.T) {
	// Cloudflare R2 documents its endpoint with a trailing slash; SeaweedFS
	// deployments usually have none.
	for _, tc := range []struct{ in, want string }{
		{"https://b06cdcb84e95841c9b01e454829dd37.r2.cloudflarestorage.com/", "https://b06cdcb84e95841c9b01e454829dd37.r2.cloudflarestorage.com"},
		{"https://b06cdcb84e95841c9b01e454829dd37.r2.cloudflarestorage.com", "https://b06cdcb84e95841c9b01e454829dd37.r2.cloudflarestorage.com"},
		{"http://192.168.6.31:8333", "http://192.168.6.31:8333"},
	} {
		if got := normalizeEndpoint(tc.in); got != tc.want {
			t.Errorf("normalizeEndpoint(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestListPaginates(t *testing.T) {
	var tokens []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/bucket" || r.URL.Query().Get("list-type") != "2" || r.URL.Query().Get("prefix") != "crash/" {
			t.Errorf("unexpected request %s %s", r.Method, r.URL)
		}
		tok := r.URL.Query().Get("continuation-token")
		tokens = append(tokens, tok)
		w.Header().Set("Content-Type", "application/xml")
		switch tok {
		case "":
			fmt.Fprint(w, `<?xml version="1.0" encoding="UTF-8"?>
<ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Name>bucket</Name><Prefix>crash/</Prefix><KeyCount>2</KeyCount><MaxKeys>1000</MaxKeys><IsTruncated>true</IsTruncated><NextContinuationToken>t1</NextContinuationToken>
<Contents><Key>crash/a</Key><LastModified>2026-12-13T01:00:00.000Z</LastModified><ETag>&quot;e1&quot;</ETag><Size>10</Size></Contents>
<Contents><Key>crash/b</Key><LastModified>2026-12-13T02:00:00.000Z</LastModified><ETag>&quot;e2&quot;</ETag><Size>20</Size></Contents>
</ListBucketResult>`)
		case "t1":
			fmt.Fprint(w, `<?xml version="1.0" encoding="UTF-8"?>
<ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Name>bucket</Name><Prefix>crash/</Prefix><KeyCount>1</KeyCount><MaxKeys>1000</MaxKeys><IsTruncated>false</IsTruncated>
<Contents><Key>crash/c</Key><LastModified>2026-12-13T03:00:00.000Z</LastModified><ETag>&quot;e3&quot;</ETag><Size>30</Size></Contents>
</ListBucketResult>`)
		default:
			t.Errorf("unexpected continuation token %q", tok)
		}
	}))
	defer srv.Close()

	c, err := New(context.Background(), srv.URL+"/", "auto", "ak", "sk", "bucket")
	if err != nil {
		t.Fatal(err)
	}
	var got []Object
	var sizes []int
	err = c.List(context.Background(), "crash/", func(objs []Object) error {
		got, sizes = append(got, objs...), append(sizes, len(objs))
		return nil
	})
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(sizes) != 2 || sizes[0] != 2 || sizes[1] != 1 {
		t.Fatalf("page sizes = %v, want [2 1]", sizes)
	}
	if len(got) != 3 || got[0].Key != "crash/a" || got[1].Key != "crash/b" || got[2].Key != "crash/c" {
		t.Fatalf("keys = %+v", got)
	}
	if got[0].ETag != "e1" || got[2].Size != 30 || !got[1].LastModified.Equal(time.Date(2026, 12, 13, 2, 0, 0, 0, time.UTC)) {
		t.Fatalf("fields = %+v", got)
	}
	if len(tokens) != 2 || tokens[1] != "t1" {
		t.Fatalf("tokens = %q, want two pages", tokens)
	}

	stop := errors.New("stop")
	if err := c.List(context.Background(), "crash/", func([]Object) error { return stop }); !errors.Is(err, stop) {
		t.Fatalf("List err = %v, want the callback's error", err)
	}
	if len(tokens) != 3 {
		t.Fatalf("requests = %d, want one more after the callback failed", len(tokens))
	}
}
