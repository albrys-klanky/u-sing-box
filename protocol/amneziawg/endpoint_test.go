package amneziawg_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"testing"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/include"
	"github.com/sagernet/sing-box/option"
	sjson "github.com/sagernet/sing/common/json"

	"github.com/stretchr/testify/require"
)

func genDummyKey(b byte) string {
	raw := make([]byte, 32)
	for i := range raw {
		raw[i] = b
	}
	raw[0] &= 248
	raw[31] = (raw[31] & 127) | 64
	return base64.StdEncoding.EncodeToString(raw)
}

func checkConfigViaBoxNew(t *testing.T, configMap map[string]any) error {
	t.Helper()
	raw, err := json.Marshal(configMap)
	require.NoError(t, err)

	ctx := include.Context(context.Background())
	var opts option.Options
	if err := sjson.UnmarshalContext(ctx, raw, &opts); err != nil {
		return err
	}
	inst, err := box.New(box.Options{
		Context: ctx,
		Options: opts,
	})
	if err == nil {
		inst.Close()
	}
	return err
}

func TestProtocolAmneziaWGConfigsValidAndInvalid(t *testing.T) {
	t.Parallel()

	t.Run("ClientFullAWG31", func(t *testing.T) {
		cfg := map[string]any{
			"log": map[string]any{"level": "error"},
			"endpoints": []any{
				map[string]any{
					"type":        "amneziawg",
					"tag":         "awg-out",
					"address":     []string{"10.0.0.2/32"},
					"private_key": genDummyKey(1),
					"jc":          4,
					"jmin":        40,
					"jmax":        120,
					"s1":          16,
					"s2":          16,
					"s3":          16,
					"s4":          16,
					"h1":          "10000-20000",
					"h2":          "20001-30000",
					"h3":          "30001-40000",
					"h4":          "40001-50000",
					"i1":          "<b 0xcafebabe><t><r 8>",
					"i2":          "<rc 12><rd 6>",
					"header_protection_key": base64.StdEncoding.EncodeToString([]byte("0123456789abcdef0123456789abcdef")),
					"content_padding_addition": "16-64",
					"rekey_after_time":         "90-110",
					"rekey_timeout":            3,
					"reject_after_time":        150,
					"keepalive_timeout":        8,
					"max_handshake_attempts":   12,
					"random_trailers":          true,
					"disable_cookies":          true,
					"peers": []any{
						map[string]any{
							"address":                     "198.51.100.1",
							"port":                        51820,
							"public_key":                  genDummyKey(2),
							"allowed_ips":                 []string{"0.0.0.0/0"},
							"persistent_keepalive_interval": "20-30",
						},
					},
				},
			},
		}
		require.NoError(t, checkConfigViaBoxNew(t, cfg))
	})

	t.Run("MultiPeerServerNoAddressPort", func(t *testing.T) {
		cfg := map[string]any{
			"log": map[string]any{"level": "error"},
			"endpoints": []any{
				map[string]any{
					"type":        "amneziawg",
					"tag":         "awg-srv",
					"listen_port": 51820,
					"address":     []string{"10.10.0.1/24"},
					"private_key": genDummyKey(3),
					"s1":          15,
					"s2":          15,
					"s3":          15,
					"s4":          15,
					"h1":          "1000-2000",
					"h2":          "2001-3000",
					"h3":          "3001-4000",
					"h4":          "4001-5000",
					"peers": []any{
						map[string]any{
							"public_key":  genDummyKey(4),
							"allowed_ips": []string{"10.10.0.2/32"},
						},
						map[string]any{
							"public_key":  genDummyKey(5),
							"allowed_ips": []string{"10.10.0.3/32"},
						},
					},
				},
			},
		}
		require.NoError(t, checkConfigViaBoxNew(t, cfg))
	})

	t.Run("NestedDetourBothOrderings", func(t *testing.T) {
		outer := map[string]any{
			"type":        "amneziawg",
			"tag":         "awg-outer",
			"mtu":         1380,
			"address":     []string{"10.20.0.2/32"},
			"private_key": genDummyKey(6),
			"peers": []any{
				map[string]any{
					"address":     "198.51.100.2",
					"port":        51820,
					"public_key":  genDummyKey(7),
					"allowed_ips": []string{"0.0.0.0/0"},
				},
			},
		}
		inner := map[string]any{
			"type":        "amneziawg",
			"tag":         "awg-inner",
			"mtu":         1280,
			"address":     []string{"10.30.0.2/32"},
			"private_key": genDummyKey(8),
			"detour":      "awg-outer",
			"peers": []any{
				map[string]any{
					"address":     "10.20.0.1",
					"port":        51821,
					"public_key":  genDummyKey(9),
					"allowed_ips": []string{"0.0.0.0/0"},
				},
			},
		}
		require.NoError(t, checkConfigViaBoxNew(t, map[string]any{
			"log":       map[string]any{"level": "error"},
			"endpoints": []any{inner, outer},
		}))
		require.NoError(t, checkConfigViaBoxNew(t, map[string]any{
			"log":       map[string]any{"level": "error"},
			"endpoints": []any{outer, inner},
		}))
	})

	t.Run("DetourWithListenPortRejected", func(t *testing.T) {
		err := checkConfigViaBoxNew(t, map[string]any{
			"log": map[string]any{"level": "error"},
			"endpoints": []any{
				map[string]any{
					"type":        "direct",
					"tag":         "d",
				},
				map[string]any{
					"type":        "amneziawg",
					"tag":         "bad-detour",
					"listen_port": 51820,
					"detour":      "d",
					"address":     []string{"10.0.0.2/32"},
					"private_key": genDummyKey(10),
				},
			},
		})
		require.Error(t, err)
	})

	t.Run("InvalidAWGOrReservedRejected", func(t *testing.T) {
		err := checkConfigViaBoxNew(t, map[string]any{
			"log": map[string]any{"level": "error"},
			"endpoints": []any{
				map[string]any{
					"type":            "amneziawg",
					"tag":             "bad-reserved",
					"address":         []string{"10.0.0.2/32"},
					"private_key":     genDummyKey(11),
					"random_trailers": true,
					"peers": []any{
						map[string]any{
							"address":     "198.51.100.1",
							"port":        51820,
							"public_key":  genDummyKey(12),
							"allowed_ips": []string{"0.0.0.0/0"},
							"reserved":    []int{1, 2, 3},
						},
					},
				},
			},
		})
		require.Error(t, err)
	})
}
