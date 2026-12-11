package proxy

import (
	"sync/atomic"

	"github.com/xtls/xray-core/common/platform"
)

var useSplice atomic.Bool

func init() {
	platform.RegisterEnvReload(func() error {
		value := platform.NewEnvFlag(platform.UseFreedomSplice).GetValue(func() string { return "NOT_DEFINED_AT_ALL" })
		useSplice.Store(value == "NOT_DEFINED_AT_ALL" || value == "auto" || value == "enable")
		return nil
	})
}

func SpliceEnabled() bool {
	return useSplice.Load()
}
