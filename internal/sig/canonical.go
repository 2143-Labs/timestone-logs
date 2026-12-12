// Package sig implements the v1 upload signature: an HMAC-SHA256 over a
// canonical string built from the request metadata, verified against a key
// ring so a key can be rotated without a client cutover.
package sig

import "strconv"

// Canonical returns the exact string a client signs. The client and the server
// must produce this byte for byte:
//
//	v1
//	<kid>
//	<unix>
//	<nonce>
//	<sha256hex>
//	<size>
//	<name>
//
// Joined with "\n", with no trailing newline. size is the decimal byte count
// of the uploaded file and name is the decoded (not percent-encoded) name.
func Canonical(kid string, unix int64, nonce, sha256, name string, size int64) string {
	return "v1\n" + kid + "\n" + strconv.FormatInt(unix, 10) + "\n" + nonce + "\n" + sha256 + "\n" +
		strconv.FormatInt(size, 10) + "\n" + name
}
