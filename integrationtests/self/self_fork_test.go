package self_test

import (
	quic "github.com/AeonDave/mp-quic-go"
)

// configureMultipath configures a multipath controller, as requested by the -multipath flag.
func configureMultipath(conf *quic.Config) {
	configureMultipathOn(conf, multipathEndpoints)
}

// configureMultipathOn configures a multipath controller on both endpoints (both), the client or the server.
// A config is used by clients and servers. Servers use the config returned by GetConfigForClient for a new
// connection (the default config if it returns nil), so the multipath controller is added (or removed) there
// for the server side. Tests that use GetConfigForClient therefore set it before calling getQuicConfig.
func configureMultipathOn(conf *quic.Config, endpoints string) {
	if endpoints == "" || conf.MultipathController != nil || conf.MultipathControllerFactory != nil {
		return
	}
	factory := func() quic.MultipathController { return quic.NewDefaultMultipathController(nil) }
	if endpoints != "server" {
		conf.MultipathControllerFactory = factory
	}
	getConfigForClient := conf.GetConfigForClient
	if endpoints == "both" && getConfigForClient == nil {
		return
	}
	conf.GetConfigForClient = func(info *quic.ClientInfo) (*quic.Config, error) {
		c := conf
		if getConfigForClient != nil {
			var err error
			c, err = getConfigForClient(info)
			if err != nil {
				return nil, err
			}
			if c == nil {
				c = &quic.Config{}
			}
		}
		c = c.Clone()
		c.GetConfigForClient = nil
		// a controller configured by the test is kept
		if c.MultipathController != nil {
			return c, nil
		}
		if endpoints == "client" {
			c.MultipathControllerFactory = nil
		} else {
			c.MultipathControllerFactory = factory
		}
		return c, nil
	}
}

// multipathConfigured says if IETF Multipath QUIC is configured on both endpoints.
func multipathConfigured() bool {
	return multipathEndpoints == "both"
}

// clientMultipathConfigured says if IETF Multipath QUIC is configured on the client.
func clientMultipathConfigured() bool {
	return multipathEndpoints == "both" || multipathEndpoints == "client"
}
