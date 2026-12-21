package csvsec

import "testing"

func TestSanitizeCSVCell(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"", ""},
		{"alice", "alice"},
		{"user@example.com", "user@example.com"},
		{"42", "42"},
		{"-123", "-123"},
		{"-12.34", "-12.34"},
		{"0.5", "0.5"},
		{"=cmd|' /C calc'!A0", "'=cmd|' /C calc'!A0"},
		{"+SUM(A1:A2)", "'+SUM(A1:A2)"},
		{"-2+3", "'-2+3"},
		{"@SUM(1+1)", "'@SUM(1+1)"},
		{"\t=1+1", "'\t=1+1"},
		{"\r=1+1", "'\r=1+1"},
		{" =1+1", "' =1+1"},
		{"   +1+1", "'   +1+1"},
		{"\x00=1+1", "'\x00=1+1"},
	}

	for _, tc := range cases {
		got := SanitizeCSVCell(tc.in)
		if got != tc.want {
			t.Fatalf("SanitizeCSVCell(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}
