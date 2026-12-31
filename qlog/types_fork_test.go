package qlog

import (
	"testing"

	"github.com/AeonDave/mp-quic-go/internal/qerr"
	"github.com/stretchr/testify/require"
)

func TestMultipathTransportErrorNames(t *testing.T) {
	require.Equal(t, "application_abandon_path", transportError(qerr.ApplicationAbandonPath).String())
	require.Equal(t, "path_resource_limit_reached", transportError(qerr.PathResourceLimitReached).String())
	require.Equal(t, "path_unstable_or_poor", transportError(qerr.PathUnstableOrPoor).String())
	require.Equal(t, "no_cid_available_for_path", transportError(qerr.NoCIDAvailableForPath).String())
}

func TestVersionNegotiationErrorName(t *testing.T) {
	require.Equal(t, "version_negotiation_error", transportError(qerr.VersionNegotiationErrorCode).String())
}
