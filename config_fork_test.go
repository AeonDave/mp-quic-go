package quic

import (
	"math"
	"testing"

	"github.com/AeonDave/mp-quic-go/internal/protocol"
	"github.com/stretchr/testify/require"
)

type testMultipathController struct{}

func (testMultipathController) SelectPath(PathSelectionContext) (PathInfo, bool) {
	return PathInfo{}, false
}

type testExtensionFrameHandler struct{}

func (testExtensionFrameHandler) HandleFrame(ExtensionFrameContext) (int, error) { return 0, nil }

// MaxPaths is limited when the config is populated,
// since configs returned by GetConfigForClient are not validated.
func TestConfigMaxPaths(t *testing.T) {
	for _, tc := range []struct{ maxPaths, expected int }{
		{0, 3}, // the default value
		{-1, 1},
		{1, 1},
		{protocol.MaxMultipathPaths, protocol.MaxMultipathPaths},
		{protocol.MaxMultipathPaths + 1, protocol.MaxMultipathPaths},
		{math.MaxInt, protocol.MaxMultipathPaths},
	} {
		require.Equal(t, tc.expected, populateConfig(&Config{MaxPaths: tc.maxPaths}).MaxPaths, "MaxPaths: %d", tc.maxPaths)
	}
}
