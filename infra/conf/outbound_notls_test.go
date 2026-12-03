package conf_test

import (
	"encoding/json"
	"testing"

	. "github.com/xtls/xray-core/infra/conf"
)

// Our fork lets VLESS and Trojan outbounds go without TLS to public addresses; upstream rejects these configs.
func TestOutboundWithoutTLSToPublicAddress(t *testing.T) {
	for _, input := range []string{
		`{"protocol":"vless","settings":{"address":"1.1.1.1","port":443,"id":"d19768cb-2891-4c3c-b45d-863f8fd64b6d","encryption":"none"}}`,
		`{"protocol":"trojan","settings":{"address":"example.com","port":443,"password":"password"}}`,
	} {
		var config OutboundDetourConfig
		if err := json.Unmarshal([]byte(input), &config); err != nil {
			t.Fatal(err)
		}
		if _, err := config.Build(); err != nil {
			t.Error(err)
		}
	}
}
