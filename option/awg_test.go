package option

import (
	"context"
	"reflect"
	"testing"

	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/schema"
	"github.com/sagernet/sing/common/json"
	"github.com/sagernet/sing/service"

	"github.com/stretchr/testify/require"
)

type stubAWGEndpointOptionsRegistry struct{}

func (stubAWGEndpointOptionsRegistry) OptionTypes() []string {
	return []string{C.TypeWireGuard, C.TypeAWG}
}

func (stubAWGEndpointOptionsRegistry) CreateOptions(endpointType string) (any, bool) {
	switch endpointType {
	case C.TypeWireGuard:
		return new(WireGuardEndpointOptions), true
	case C.TypeAWG:
		return new(AWGEndpointOptions), true
	default:
		return nil, false
	}
}

func TestAWGRangeJSONAndSchema(t *testing.T) {
	t.Parallel()

	var r16 AWGUint16Range
	require.NoError(t, json.Unmarshal([]byte(`25`), &r16))
	min16, max16 := r16.Bounds()
	require.Equal(t, uint16(25), min16)
	require.Equal(t, uint16(25), max16)
	require.Equal(t, "25", r16.String())

	require.NoError(t, json.Unmarshal([]byte(`"20-30"`), &r16))
	min16, max16 = r16.Bounds()
	require.Equal(t, uint16(20), min16)
	require.Equal(t, uint16(30), max16)
	require.Equal(t, "20-30", r16.String())
	encoded, err := json.Marshal(r16)
	require.NoError(t, err)
	require.Equal(t, `"20-30"`, string(encoded))

	require.NoError(t, json.Unmarshal([]byte(`"(off)"`), &r16))
	require.True(t, r16.IsZero())
	require.Equal(t, "0", r16.String())

	for _, bad := range []string{`"30-20"`, `"-5"`, `"5-"`, `""`, `"70000"`, `true`} {
		require.Errorf(t, json.Unmarshal([]byte(bad), &r16), "expected error for %s", bad)
	}

	var r32 AWGUint32Range
	require.NoError(t, json.Unmarshal([]byte(`"100000-200000"`), &r32))
	min32, max32 := r32.Bounds()
	require.Equal(t, uint32(100000), min32)
	require.Equal(t, uint32(200000), max32)
	for _, bad := range []string{`"200-100"`, `"-1"`, `"4294967296"`, `""`} {
		require.Errorf(t, json.Unmarshal([]byte(bad), &r32), "expected error for uint32 range %s", bad)
	}

	schemaBytes, err := schema.Generate(context.Background(), reflect.TypeFor[AWGEndpointOptions]())
	require.NoError(t, err)
	schemaStr := string(schemaBytes)
	require.Contains(t, schemaStr, `"AWGUint16Range"`)
	require.Contains(t, schemaStr, `"AWGUint32Range"`)
	require.Contains(t, schemaStr, `"header_protection_key"`)
}

func TestAWGOptionParsingProfiles(t *testing.T) {
	t.Parallel()

	ctx := service.ContextWith[EndpointOptionsRegistry](context.Background(), stubAWGEndpointOptionsRegistry{})

	raw := `{
		"endpoints": [
			{
				"type": "awg",
				"tag": "awg-client-31",
				"address": ["10.0.0.2/32", "fd00::2/128"],
				"private_key": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
				"jc": 4,
				"jmin": 40,
				"jmax": 120,
				"s1": 16,
				"s2": 16,
				"s3": 16,
				"s4": 16,
				"h1": "10000-20000",
				"h2": "20001-30000",
				"h3": "30001-40000",
				"h4": "40001-50000",
				"i1": "<b 0x47455420><r 16>",
				"i2": "<t><rc 8>",
				"i3": "<rd 6>",
				"i4": "<r 10>",
				"i5": "<b 0x0102>",
				"header_protection_key": "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=",
				"content_padding_addition": "16-64",
				"rekey_after_time": "90-110",
				"rekey_timeout": 3,
				"reject_after_time": "150",
				"keepalive_timeout": 8,
				"max_handshake_attempts": 12,
				"random_trailers": true,
				"disable_cookies": true,
				"detour": "awg-outer",
				"peers": [
					{
						"address": "198.51.100.1",
						"port": 51820,
						"public_key": "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=",
						"allowed_ips": ["0.0.0.0/0", "::/0"],
						"persistent_keepalive_interval": "22-28"
					}
				]
			},
			{
				"type": "awg",
				"tag": "awg-server",
				"listen_port": 51821,
				"address": ["10.10.0.1/24"],
				"private_key": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
				"s1": 15,
				"s2": 20,
				"h1": 1001,
				"h2": 1002,
				"h3": 1003,
				"h4": 1004,
				"peers": [
					{
						"public_key": "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=",
						"allowed_ips": ["10.10.0.2/32"]
					},
					{
						"public_key": "CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC=",
						"allowed_ips": ["10.10.0.3/32"]
					}
				]
			},
			{
				"type": "awg",
				"tag": "awg-warp",
				"address": ["172.16.0.2/32"],
				"private_key": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
				"jc": 3,
				"jmin": 10,
				"jmax": 30,
				"i1": "<b 0xcafebabe>",
				"peers": [
					{
						"address": "162.159.192.1",
						"port": 2408,
						"public_key": "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=",
						"allowed_ips": ["0.0.0.0/0"],
						"reserved": [1, 2, 3]
					}
				]
			}
		]
	}`

	var opts Options
	require.NoError(t, json.UnmarshalContext(ctx, []byte(raw), &opts))
	require.Len(t, opts.Endpoints, 3)

	c31 := opts.Endpoints[0].Options.(*AWGEndpointOptions)
	require.Equal(t, "awg-outer", c31.Detour)
	require.Equal(t, "10000-20000", c31.H1.String())
	require.Equal(t, "16-64", c31.ContentPaddingAddition.String())
	require.Equal(t, "22-28", c31.Peers[0].PersistentKeepaliveInterval.String())
	require.True(t, c31.RandomTrailers)
	require.True(t, c31.DisableCookies)

	srv := opts.Endpoints[1].Options.(*AWGEndpointOptions)
	require.Len(t, srv.Peers, 2)
	require.Equal(t, "", srv.Peers[0].Address)
	require.Equal(t, uint16(0), srv.Peers[0].Port)

	warp := opts.Endpoints[2].Options.(*AWGEndpointOptions)
	require.Equal(t, []uint8{1, 2, 3}, warp.Peers[0].Reserved)

	reserialized, err := json.MarshalContext(ctx, opts)
	require.NoError(t, err)
	var opts2 Options
	require.NoError(t, json.UnmarshalContext(ctx, reserialized, &opts2))
	require.Equal(t, opts.Endpoints, opts2.Endpoints)
}

func TestAWGRangePointerZeroVsOmitted(t *testing.T) {
	t.Parallel()

	ctx := service.ContextWith[EndpointOptionsRegistry](context.Background(), stubAWGEndpointOptionsRegistry{})

	raw := `{
		"endpoints": [
			{
				"type": "awg",
				"tag": "awg-zero-vs-omitted",
				"address": ["10.0.0.2/32"],
				"private_key": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
				"rekey_after_time": 0,
				"keepalive_timeout": "(off)",
				"peers": [
					{
						"public_key": "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=",
						"persistent_keepalive_interval": 0
					},
					{
						"public_key": "CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC="
					}
				]
			}
		]
	}`

	var opts Options
	require.NoError(t, json.UnmarshalContext(ctx, []byte(raw), &opts))
	require.Len(t, opts.Endpoints, 1)

	awg := opts.Endpoints[0].Options.(*AWGEndpointOptions)
	// Nil pointer fields are omitted; explicitly configured 0 / "(off)" remain non-nil and serialize as 0.
	require.Nil(t, awg.RekeyTimeout)
	require.Nil(t, awg.ContentPaddingAddition)
	require.NotNil(t, awg.RekeyAfterTime)
	require.True(t, awg.RekeyAfterTime.IsZero())
	require.Equal(t, "0", awg.RekeyAfterTime.String())
	require.NotNil(t, awg.KeepaliveTimeout)
	require.True(t, awg.KeepaliveTimeout.IsZero())
	require.Equal(t, "0", awg.KeepaliveTimeout.String())
	require.NotNil(t, awg.Peers[0].PersistentKeepaliveInterval)
	require.True(t, awg.Peers[0].PersistentKeepaliveInterval.IsZero())
	require.Nil(t, awg.Peers[1].PersistentKeepaliveInterval)

	encodedBytes, err := json.MarshalContext(ctx, opts)
	require.NoError(t, err)
	encoded := string(encodedBytes)
	require.Contains(t, encoded, `"rekey_after_time":0`)
	require.Contains(t, encoded, `"keepalive_timeout":0`)
	require.Contains(t, encoded, `"persistent_keepalive_interval":0`)
	require.NotContains(t, encoded, `"rekey_timeout"`)
	require.NotContains(t, encoded, `"content_padding_addition"`)

	var opts2 Options
	require.NoError(t, json.UnmarshalContext(ctx, encodedBytes, &opts2))
	require.Equal(t, opts.Endpoints, opts2.Endpoints)
}

func FuzzAWGOptionJSON(f *testing.F) {
	seeds := [][]byte{
		[]byte(`{"type":"awg","tag":"x","private_key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=","h1":"100-200","content_padding_addition":"16-32"}`),
		[]byte(`{"rekey_after_time":"(off)","peers":[{"public_key":"BBBB","persistent_keepalive_interval":25}]}`),
		[]byte(`{"h1":"200-100"}`),
		[]byte(`{}`),
		[]byte(`null`),
	}
	for _, s := range seeds {
		f.Add(s)
	}
	ctx := service.ContextWith[EndpointOptionsRegistry](context.Background(), stubAWGEndpointOptionsRegistry{})
	f.Fuzz(func(t *testing.T, raw []byte) {
		var r16 AWGUint16Range
		if err := json.Unmarshal(raw, &r16); err == nil {
			min16, max16 := r16.Bounds()
			if min16 > max16 {
				t.Fatalf("invalid uint16 range invariant: %d > %d", min16, max16)
			}
		}
		var r32 AWGUint32Range
		if err := json.Unmarshal(raw, &r32); err == nil {
			min32, max32 := r32.Bounds()
			if min32 > max32 {
				t.Fatalf("invalid uint32 range invariant: %d > %d", min32, max32)
			}
		}
		var opts AWGEndpointOptions
		_ = json.UnmarshalContext(ctx, raw, &opts)
	})
}

