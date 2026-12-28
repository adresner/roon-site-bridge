//go:build darwin

package main

import (
	"os/exec"
	"strings"
	"testing"
)

func TestParsePFToken(t *testing.T) {
	out := "No ALTQ support in kernel\nALTQ related functions disabled\npf enabled\nToken : 9876543210123456789\n"
	if got := parsePFToken(out); got != "9876543210123456789" {
		t.Fatalf("got %q, want 9876543210123456789", got)
	}
}

func TestBuildPFRulesValidSyntax(t *testing.T) {
	cases := []struct {
		name    string
		webPort string
		tunPort string
		maps    map[string]string
	}{
		{
			name:    "single",
			webPort: "8080",
			tunPort: "9005",
			maps:    map[string]string{"10.1.0.240": "10.3.0.56"},
		},
		{
			name:    "multiple_web_off",
			webPort: "off",
			tunPort: "9005",
			maps:    map[string]string{"10.1.0.240": "10.3.0.56", "10.1.0.241": "10.3.0.92"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rules := buildPFRules("en0", "10.1.0.20", "10.1.0.15", tc.webPort, tc.tunPort, tc.maps)
			if rules == "" {
				t.Fatal("expected non-empty PF rules")
			}
			cmd := exec.Command("/sbin/pfctl", "-a", pfAnchor, "-nvf", "-")
			cmd.Stdin = strings.NewReader(rules)
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("pfctl rejected rules:\n%s\nerr: %v\nout: %s", rules, err, out)
			}
		})
	}
	if empty := buildPFRules("en0", "10.1.0.20", "10.1.0.15", "8080", "9005", nil); empty != "" {
		t.Fatalf("expected empty rules for empty map, got %q", empty)
	}
}
