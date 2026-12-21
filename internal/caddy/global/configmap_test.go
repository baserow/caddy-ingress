package global

import (
	"encoding/json"
	"testing"
	"time"

	caddy2 "github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/ingress/pkg/converter"
	"github.com/caddyserver/ingress/pkg/store"

	"github.com/stretchr/testify/require"
)

func TestConfigMapProxyProtocolListenerWrappers(t *testing.T) {
	testCases := []struct {
		desc             string
		configMap        store.ConfigMapOptions
		expectedWrappers []string
	}{
		{
			desc:             "proxy protocol disabled leaves wrappers unset",
			configMap:        store.ConfigMapOptions{},
			expectedWrappers: nil,
		},
		{
			desc:      "proxy protocol without allow list",
			configMap: store.ConfigMapOptions{ProxyProtocol: true},
			expectedWrappers: []string{
				`{"wrapper":"proxy_protocol"}`,
				`{"wrapper":"tls"}`,
			},
		},
		{
			desc: "proxy protocol with allow list",
			configMap: store.ConfigMapOptions{
				ProxyProtocol:      true,
				ProxyProtocolAllow: []string{"10.0.64.128/25", "10.0.65.0/25"},
			},
			expectedWrappers: []string{
				`{"allow":["10.0.64.128/25","10.0.65.0/25"],"wrapper":"proxy_protocol"}`,
				`{"wrapper":"tls"}`,
			},
		},
	}
	for _, tC := range testCases {
		t.Run(tC.desc, func(t *testing.T) {
			cfg := converter.NewConfig()
			s := store.NewStore(store.Options{}, "", &store.PodInfo{})
			s.ConfigMap = &tC.configMap

			err := ConfigMapPlugin{}.GlobalHandler(cfg, s)
			require.NoError(t, err)

			wrappers := cfg.GetHTTPServer().ListenerWrappersRaw
			require.Len(t, wrappers, len(tC.expectedWrappers))
			for i, expected := range tC.expectedWrappers {
				require.JSONEq(t, expected, string(json.RawMessage(wrappers[i])))
			}
		})
	}
}

func TestConfigMapServerTimeouts(t *testing.T) {
	testCases := []struct {
		desc               string
		configMap          store.ConfigMapOptions
		expectedIdle       caddy2.Duration
		expectedReadHeader caddy2.Duration
		expectedJSON       string
	}{
		{
			desc:         "unset keeps Caddy defaults (fields omitted)",
			configMap:    store.ConfigMapOptions{},
			expectedJSON: `{"listen":[":80",":443"],"automatic_https":{},"tls_connection_policies":[{}]}`,
		},
		{
			desc: "both timeouts set",
			configMap: store.ConfigMapOptions{
				IdleTimeout:       caddy2.Duration(30 * time.Second),
				ReadHeaderTimeout: caddy2.Duration(10 * time.Second),
			},
			expectedIdle:       caddy2.Duration(30 * time.Second),
			expectedReadHeader: caddy2.Duration(10 * time.Second),
			expectedJSON:       `{"listen":[":80",":443"],"read_header_timeout":10000000000,"idle_timeout":30000000000,"automatic_https":{},"tls_connection_policies":[{}]}`,
		},
	}
	for _, tC := range testCases {
		t.Run(tC.desc, func(t *testing.T) {
			cfg := converter.NewConfig()
			s := store.NewStore(store.Options{}, "", &store.PodInfo{})
			s.ConfigMap = &tC.configMap

			err := ConfigMapPlugin{}.GlobalHandler(cfg, s)
			require.NoError(t, err)

			srv := cfg.GetHTTPServer()
			require.Equal(t, tC.expectedIdle, srv.IdleTimeout)
			require.Equal(t, tC.expectedReadHeader, srv.ReadHeaderTimeout)

			raw, err := json.Marshal(srv)
			require.NoError(t, err)
			require.JSONEq(t, tC.expectedJSON, string(raw))
		})
	}
}
