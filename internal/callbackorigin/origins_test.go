package callbackorigin

import (
	"net/url"
	"strings"
	"testing"
)

func TestParseAndMatchExactOrigins(t *testing.T) {
	unset, err := Parse("")
	if err != nil || unset != nil || unset.MatchesAddress("agent.example:54443") {
		t.Fatalf("unset configuration must not grant access: %v", err)
	}
	origins, err := Parse("https://Chat.Example, https://agent.example:54443")
	if err != nil {
		t.Fatal(err)
	}
	for raw, want := range map[string]bool{
		"https://chat.example/path": true, "https://chat.example:443/path": true,
		"https://agent.example:54443/path": true,
		"https://agent.example/path":       false, "https://agent.example:54444/path": false,
		"https://other.example:54443/path": false,
	} {
		u, _ := url.Parse(raw)
		if origins.Matches(u) != want {
			t.Errorf("unexpected origin decision for %s", raw)
		}
	}
	for _, raw := range []string{
		" ", "https://*.example", "http://chat.example", "https://chat.example/",
		"https://chat.example:0", "https://chat.example:65536", "https://chat.example:abc", "https://chat.example:0443",
		"https://chat.example:", "https://chat.example?value=1", "https://chat.example?",
		"https://chat.example#", "https://user@chat.example", "https://127.0.0.1",
		"https://chat.example,https://CHAT.example:443", "https://chat.example,",
		"https://" + strings.Repeat("a.", 126) + "example",
	} {
		if _, err := Parse(raw); err == nil {
			t.Errorf("accepted invalid configuration %q", raw)
		}
	}
}
