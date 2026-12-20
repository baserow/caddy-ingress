package global

import (
	"encoding/json"
	"fmt"

	caddy2 "github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig"
	"github.com/caddyserver/caddy/v2/modules/caddytls"
	"github.com/caddyserver/ingress/pkg/converter"
	"github.com/caddyserver/ingress/pkg/store"
	"github.com/mholt/acmez/v3/acme"
)

type ConfigMapPlugin struct{}

func init() {
	converter.RegisterPlugin(ConfigMapPlugin{})
}

func (p ConfigMapPlugin) IngressPlugin() converter.PluginInfo {
	return converter.PluginInfo{
		Name: "configmap",
		New:  func() converter.Plugin { return new(ConfigMapPlugin) },
	}
}

func (p ConfigMapPlugin) GlobalHandler(config *converter.Config, store *store.Store) error {
	cfgMap := store.ConfigMap

	tlsApp := config.GetTLSApp()
	httpServer := config.GetHTTPServer()

	if cfgMap.Debug {
		config.Logging.Logs = map[string]*caddy2.CustomLog{"default": {BaseLog: caddy2.BaseLog{Level: "DEBUG"}}}
	}

	if cfgMap.AcmeCA != "" || cfgMap.Email != "" {
		acmeIssuer := caddytls.ACMEIssuer{}

		if cfgMap.AcmeCA != "" {
			acmeIssuer.CA = cfgMap.AcmeCA
		}

		if cfgMap.AcmeEABKeyID != "" && cfgMap.AcmeEABMacKey != "" {
			acmeIssuer.ExternalAccount = &acme.EAB{
				KeyID:  cfgMap.AcmeEABKeyID,
				MACKey: cfgMap.AcmeEABMacKey,
			}
		}

		if cfgMap.Email != "" {
			acmeIssuer.Email = cfgMap.Email
		}

		var onDemandConfig *caddytls.OnDemandConfig
		if cfgMap.OnDemandTLS {
			if cfgMap.OnDemandAsk == "" {
				return fmt.Errorf("onDemandTLS requires onDemandAsk to be set: Caddy v2.7+ requires a permission endpoint to enable on-demand TLS for public ACME issuers")
			}
			onDemandConfig = &caddytls.OnDemandConfig{
				PermissionRaw: caddyconfig.JSONModuleObject(
					caddytls.PermissionByHTTP{Endpoint: cfgMap.OnDemandAsk},
					"module", "http", nil,
				),
			}
		}

		tlsApp.Automation = &caddytls.AutomationConfig{
			OnDemand:          onDemandConfig,
			OCSPCheckInterval: cfgMap.OCSPCheckInterval,
			Policies: []*caddytls.AutomationPolicy{
				{
					IssuersRaw: []json.RawMessage{
						caddyconfig.JSONModuleObject(acmeIssuer, "module", "acme", nil),
					},
					OnDemand: cfgMap.OnDemandTLS,
				},
			},
		}
	}

	// Caddy keeps an idle keep-alive (HTTP/1.1) or stream-less (HTTP/2)
	// connection open for 5 minutes by default. Behind a load balancer
	// with a hard connection cap, clients that open one connection per
	// request and never close it then pin the cap with a modest
	// connection rate (cap / 300s). A shorter idle timeout bounds that.
	if cfgMap.IdleTimeout > 0 {
		httpServer.IdleTimeout = cfgMap.IdleTimeout
	}
	if cfgMap.ReadHeaderTimeout > 0 {
		httpServer.ReadHeaderTimeout = cfgMap.ReadHeaderTimeout
	}

	if cfgMap.ProxyProtocol {
		// Without an allow list Caddy strips the PROXY header but discards
		// its contents (fallback policy "ignore"), so the logged client IP
		// stays the load balancer's. Only sources in proxyProtocolAllow are
		// trusted to assert a client IP — scope it to the LB's subnet.
		ppWrapper := map[string]any{"wrapper": "proxy_protocol"}
		if len(cfgMap.ProxyProtocolAllow) > 0 {
			ppWrapper["allow"] = cfgMap.ProxyProtocolAllow
		}
		ppRaw, err := json.Marshal(ppWrapper)
		if err != nil {
			return fmt.Errorf("marshaling proxy_protocol listener wrapper: %w", err)
		}
		httpServer.ListenerWrappersRaw = []json.RawMessage{
			ppRaw,
			json.RawMessage(`{"wrapper":"tls"}`),
		}
	}
	return nil
}

// Interface guards
var (
	_ = converter.GlobalMiddleware(ConfigMapPlugin{})
)
