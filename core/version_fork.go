package core

import (
	"fmt"
	"regexp"
	"strconv"
)

var devBuild = regexp.MustCompile(`^dev\.(\d+)-`)

// statementVersion is the version shown by `xray version`. For our dev.N builds it
// appends N as two digits (26.11.9 + dev.7 -> 26.11.907), so tools that only parse
// "Xray x.y.z" can tell dev builds apart. Version() stays untouched: it is sent on the
// wire (XHTTP x_version, REALITY session id).
func statementVersion() string {
	v := Version()
	if m := devBuild.FindStringSubmatch(build); m != nil {
		if n, err := strconv.Atoi(m[1]); err == nil {
			v += fmt.Sprintf("%02d", n)
		}
	}
	return v
}
