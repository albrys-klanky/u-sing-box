package amneziawg

import (
	"context"
	"net/netip"
	"time"

	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common/control"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

type EndpointOptions struct {
	Context      context.Context
	Logger       logger.ContextLogger
	System       bool
	Handler      tun.Handler
	UDPTimeout   time.Duration
	ICMPTimeout  time.Duration
	UDPMapping   tun.NATMapping
	UDPFiltering tun.NATFiltering
	UDPNATMax    uint32

	InterfaceFinder   control.InterfaceFinder
	EgressPoolOptions tun.UDPEgressPoolOptions
	Dialer            N.Dialer
	CreateDialer      func(interfaceName string) N.Dialer
	Tag               string
	Name              string
	MTU               uint32
	Address           []netip.Prefix
	PrivateKey        string
	ListenPort        uint16
	ResolvePeer       func(domain string) ([]netip.Addr, error)
	Peers             []PeerOptions
	Workers           int

	Jc                     uint16
	Jmin                   uint16
	Jmax                   uint16
	S1                     uint16
	S2                     uint16
	S3                     uint16
	S4                     uint16
	H1                     *option.AWGUint32Range
	H2                     *option.AWGUint32Range
	H3                     *option.AWGUint32Range
	H4                     *option.AWGUint32Range
	I1                     string
	I2                     string
	I3                     string
	I4                     string
	I5                     string
	HeaderProtectionKey    string
	ContentPaddingAddition *option.AWGUint16Range
	RekeyAfterTime         *option.AWGUint16Range
	RekeyTimeout           *option.AWGUint16Range
	RejectAfterTime        *option.AWGUint16Range
	KeepaliveTimeout       *option.AWGUint16Range
	MaxHandshakeAttempts   *option.AWGUint16Range
	RandomTrailers         bool
	DisableCookies         bool
}

type PeerOptions struct {
	Endpoint                    M.Socksaddr
	PublicKey                   string
	PreSharedKey                string
	AllowedIPs                  []netip.Prefix
	PersistentKeepaliveInterval *option.AWGUint16Range
	Reserved                    []uint8
}
