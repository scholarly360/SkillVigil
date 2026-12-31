package advisory

import "testing"

func TestSeverity(t *testing.T) {
	for _, tc := range []struct{ typ, value, want string }{
		{"CVSS_V3", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "critical"},
		{"CVSS_V3", "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "critical"},
		{"CVSS_V4", "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H", "critical"},
		{"CVSS_V2", "AV:N/AC:L/Au:N/C:C/I:C/A:C", "high"},
		{"CVSS_V3", "3.9", "low"}, {"CVSS_V3", "4", "medium"}, {"CVSS_V3", "7", "high"},
		{"CVSS_V3", "CVSS:3.1/invalid", "unknown"}, {"CVSS_V3", "11", "unknown"},
	} {
		if got := severity(specific{}, []score{{tc.typ, tc.value}}); got != tc.want {
			t.Error(tc, got)
		}
	}
	if severity(specific{"MODERATE"}, nil) != "medium" {
		t.Fatal("moderate")
	}
}

func TestMixedCoverage(t *testing.T) {
	r, err := decode([]byte(osv("SYN-1", "PyPI", "lib", `"versions":["1.0.0"],"ranges":[{"type":"GIT","events":[{"introduced":"0"}]}]`, "")))
	if err != nil {
		t.Fatal(err)
	}
	if _, hit, gap := r.match("PyPI", parseVersion("PyPI", "1.0")); !hit || !gap {
		t.Error(hit, gap)
	}
	r, err = decode([]byte(osv("SYN-2", "npm", "lib", `"ranges":[{"type":"SEMVER","events":[{"introduced":"1.0.0"}]}]`, "")))
	if err != nil {
		t.Fatal(err)
	}
	if _, hit, gap := r.match("npm", parseVersion("npm", "1.0.0+build")); !hit || gap {
		t.Error(hit, gap)
	}
}
