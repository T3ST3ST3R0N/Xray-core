package core

import "testing"

func TestStatementVersion(t *testing.T) {
	saved := build
	defer func() { build = saved }()

	for _, c := range []struct{ build, want string }{
		{"dev.7-85ccdd0", Version() + "07"},
		{"dev.12-85ccdd0", Version() + "12"},
		{"Custom", Version()},
		{"85ccdd0", Version()},
		{"85ccdd0-dirty", Version()},
	} {
		build = c.build
		if got := statementVersion(); got != c.want {
			t.Errorf("build %q: got %q, want %q", c.build, got, c.want)
		}
	}
}
