package awg

import (
	"context"
	"encoding/base64"
	"net/netip"
	"strings"
	"testing"

	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/service/powerreport"
	M "github.com/sagernet/sing/common/metadata"

	"github.com/stretchr/testify/require"
)

func b64Key(fill byte) string {
	b := make([]byte, 32)
	for i := range b {
		b[i] = fill
	}
	return base64.StdEncoding.EncodeToString(b)
}

func baseOptions(t *testing.T) EndpointOptions {
	t.Helper()
	return EndpointOptions{
		Context:    context.Background(),
		Logger:     log.NewNOPFactory().Logger(),
		System:     false,
		Address:    []netip.Prefix{netip.MustParsePrefix("10.0.0.2/32")},
		PrivateKey: b64Key(1),
		Peers: []PeerOptions{
			{
				Endpoint:   M.ParseSocksaddrHostPort("198.51.100.1", 51820),
				PublicKey:  b64Key(2),
				AllowedIPs: []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")},
			},
		},
	}
}

func TestDefaultMTUAndSparseIpcLines(t *testing.T) {
	t.Parallel()
	_ = powerreport.TrafficEndpoint

	h1, _ := option.NewAWGUint32Range(100, 200)
	h2, _ := option.NewAWGUint32Range(201, 300)

	// Minimal AWG 1.0 config: must not emit unused AWG 3.1 lines and keeps MTU 1408 when S4==0.
	opts := baseOptions(t)
	opts.Jc = 3
	opts.Jmin = 20
	opts.Jmax = 60
	opts.S1 = 15
	opts.H1 = &h1
	opts.H2 = &h2

	ep, err := NewEndpoint(opts)
	require.NoError(t, err)
	defer ep.Close()
	require.Equal(t, uint32(1408), ep.PortMTU())
	require.Contains(t, ep.ipcConf, "s1=15")
	require.Contains(t, ep.ipcConf, "h1=100-200")
	require.NotContains(t, ep.ipcConf, "h3=")
	require.NotContains(t, ep.ipcConf, "header_protection_key")
	require.NotContains(t, ep.ipcConf, "random_trailers")
	require.NotContains(t, ep.ipcConf, "disable_cookies")

	// With S4=32, default MTU shrinks to 1408-32 = 1376.
	optsS4 := baseOptions(t)
	optsS4.S4 = 32
	epS4, err := NewEndpoint(optsS4)
	require.NoError(t, err)
	defer epS4.Close()
	require.Equal(t, uint32(1376), epS4.PortMTU())

	// With large S4=200, default MTU floors at 1280.
	optsLargeS4 := baseOptions(t)
	optsLargeS4.S4 = 200
	epLarge, err := NewEndpoint(optsLargeS4)
	require.NoError(t, err)
	defer epLarge.Close()
	require.Equal(t, uint32(1280), epLarge.PortMTU())

	// WARP reserved emits reserved=<hex> per peer only when non-zero.
	optsWarp := baseOptions(t)
	optsWarp.Peers[0].Reserved = []uint8{0x0a, 0x1b, 0x2c}
	epWarp, err := NewEndpoint(optsWarp)
	require.NoError(t, err)
	defer epWarp.Close()
	peerLines := epWarp.peers[0].GenerateIpcLines()
	require.Contains(t, peerLines, "reserved=0a1b2c")
}

func TestValidationRejectsInvalidAWGAndReservedCombinations(t *testing.T) {
	t.Parallel()

	badCases := []struct {
		name  string
		mut   func(*EndpointOptions)
		errIn string
	}{
		{"jmin_gt_jmax", func(o *EndpointOptions) { o.Jmin = 100; o.Jmax = 50 }, "jmin"},
		{"jc_nonzero_jmax_zero", func(o *EndpointOptions) { o.Jc = 3 }, "jmax"},
		{"overlapping_h1_h2", func(o *EndpointOptions) {
			a, _ := option.NewAWGUint32Range(10, 20)
			b, _ := option.NewAWGUint32Range(20, 30)
			o.H1, o.H2 = &a, &b
		}, "overlap"},
		{"h1_zero", func(o *EndpointOptions) {
			z, _ := option.NewAWGUint32Range(0, 0)
			o.H1 = &z
		}, "0"},
		{"hpk_zero_key", func(o *EndpointOptions) {
			o.S1, o.S2, o.S3, o.S4 = 12, 12, 12, 12
			o.HeaderProtectionKey = b64Key(0)
		}, "all zeros"},
		{"hpk_short_s1", func(o *EndpointOptions) {
			o.S1, o.S2, o.S3, o.S4 = 11, 12, 12, 12
			o.HeaderProtectionKey = b64Key(9)
		}, ">= 12"},
		{"cps_invalid_stray", func(o *EndpointOptions) { o.I1 = "abc<r 4>" }, "invalid i1"},
		{"cps_range_too_large", func(o *EndpointOptions) { o.I2 = "<r 1001>" }, "invalid i2"},
		{"reserved_with_s1", func(o *EndpointOptions) {
			o.S1 = 10
			o.Peers[0].Reserved = []uint8{1, 2, 3}
		}, "reserved"},
		{"reserved_with_h1", func(o *EndpointOptions) {
			h, _ := option.NewAWGUint32Range(10, 10)
			o.H1 = &h
			o.Peers[0].Reserved = []uint8{1, 2, 3}
		}, "reserved"},
		{"reserved_with_random_trailers", func(o *EndpointOptions) {
			o.RandomTrailers = true
			o.Peers[0].Reserved = []uint8{1, 2, 3}
		}, "reserved"},
		{"reserved_bad_len", func(o *EndpointOptions) {
			o.Peers[0].Reserved = []uint8{1, 2}
		}, "required 3 bytes"},
	}

	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			opts := baseOptions(t)
			tc.mut(&opts)
			_, err := NewEndpoint(opts)
			require.Error(t, err)
			require.Contains(t, strings.ToLower(err.Error()), tc.errIn)
		})
	}
}

func FuzzValidateCPSSyntax(f *testing.F) {
	seeds := []string{
		"",
		"<b 0xdeadbeef>",
		"<b 0xDEADBEEF><c><t><r 16><rc 8><rd 4>",
		"abc<r 4>",
		"<r 1001>",
		"<b 0xabc>",
		"<>",
		"<r 16>\nprivate_key=00",
		"<b 0x00>\r\njc=99",
		"<unterminated",
		"<b <r 4>>",
	}
	for _, s := range seeds {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, raw string) {
		if err := validateCPSSyntax(raw); err == nil {
			if strings.ContainsAny(raw, "\r\n") {
				t.Fatalf("validateCPSSyntax unexpectedly accepted newline in %q", raw)
			}
		}
	})
}

