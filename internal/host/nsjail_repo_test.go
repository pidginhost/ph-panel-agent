package host

import "testing"

func TestNsjailDebianSuite(t *testing.T) {
	cases := map[string]string{
		"ubuntu-24.04": "noble",
		"Ubuntu-24.04": "noble",
		"ubuntu-26.04": "resolute",
		"debian-13":    "trixie",
		"debian-13.0":  "trixie",
		"debian-12":    "",
		"ubuntu-22.04": "",
		"":             "",
	}
	for in, want := range cases {
		if got := nsjailDebianSuite(in); got != want {
			t.Errorf("nsjailDebianSuite(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestNsjailRHELMajor(t *testing.T) {
	cases := map[string]string{
		"alma-10":      "10",
		"almalinux-10": "10",
		"rhel-10":      "10",
		"rocky-10":     "10",
		"alma-9":       "",
		"rhel-9":       "",
		"":             "",
	}
	for in, want := range cases {
		if got := nsjailRHELMajor(in); got != want {
			t.Errorf("nsjailRHELMajor(%q) = %q, want %q", in, got, want)
		}
	}
}
