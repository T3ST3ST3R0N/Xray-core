package tls

import (
	"strings"
	"testing"
)

// A "+one" DoH server without a domain prefix queries the serverName, like plain https://.
func TestECHOneServerWithoutDomainPrefix(t *testing.T) {
	for _, server := range []string{"https+one://127.0.0.1:1/dns-query", "h2c+one://127.0.0.1:1/dns-query"} {
		config := &Config{ServerName: "example.com", EchConfigList: server}
		err := ApplyECH(config, config.GetTLSConfig())
		if err == nil || !strings.Contains(err.Error(), "domain: example.com at server: "+server) {
			t.Errorf("%s: got %v", server, err)
		}
	}
}
