package s3

import "testing"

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
