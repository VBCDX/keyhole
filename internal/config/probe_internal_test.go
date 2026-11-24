package config

import "testing"

// An address with no port is probed as it is.
func TestProbeAddrWithNoPort(t *testing.T) {
	if got := ProbeAddr("no-port"); got != "no-port" {
		t.Fatalf("ProbeAddr = %q", got)
	}
}
