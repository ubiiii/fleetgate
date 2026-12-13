package server_test

import (
	"crypto/tls"
	"testing"

	"github.com/ubiiii/fleetgate/internal/testenv"
)

func tlsConfig(t *testing.T, env *testenv.Env) *tls.Config {
	t.Helper()
	return &tls.Config{RootCAs: env.CA.Pool(), MinVersion: tls.VersionTLS13}
}
