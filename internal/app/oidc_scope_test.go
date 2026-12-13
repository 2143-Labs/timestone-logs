package app

import (
	"strings"
	"testing"
)

// The review page decides membership from the groups claim in userinfo, and the
// identity provider only sends that claim when the scope asks for it. Dropping
// "groups" here locks out every account, including members of the allowed
// group, with a message that blames their membership.
func TestLoginScopeRequestsGroups(t *testing.T) {
	if !strings.Contains(loginScope, "groups") {
		t.Fatalf("loginScope = %q, must ask for the groups scope", loginScope)
	}
	if !strings.Contains(loginScope, "openid") {
		t.Fatalf("loginScope = %q, must ask for openid", loginScope)
	}
}
