package option

import (
	"bytes"
	"fmt"
	"math"
	"net/netip"
	"strconv"
	"strings"

	"github.com/sagernet/sing-box/schema"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/json"
	"github.com/sagernet/sing/common/json/badoption"
)

type AWGEndpointOptions struct {
	System       bool                             `json:"system,omitempty"`
	Name         string                           `json:"name,omitempty"`
	MTU          uint32                           `json:"mtu,omitempty"`
	Address      badoption.Listable[netip.Prefix] `json:"address"`
	PrivateKey   string                           `json:"private_key"`
	ListenPort   uint16                           `json:"listen_port,omitempty"`
	Peers        []AWGPeer                        `json:"peers,omitempty"`
	UDPTimeout   badoption.Duration               `json:"udp_timeout,omitempty"`
	UDPMapping   UDPNATBehavior                   `json:"udp_mapping,omitempty"`
	UDPFiltering UDPNATBehavior                   `json:"udp_filtering,omitempty"`
	UDPNATMax    uint32                           `json:"udp_nat_max,omitempty"`
	Workers      int                              `json:"workers,omitempty"`
	DialerOptions

	// AmneziaWG 1.0 / 1.5 / 2.0 / 3.0 / 3.1 top-level fields
	Jc                     uint16          `json:"jc,omitempty"`
	Jmin                   uint16          `json:"jmin,omitempty"`
	Jmax                   uint16          `json:"jmax,omitempty"`
	S1                     uint16          `json:"s1,omitempty"`
	S2                     uint16          `json:"s2,omitempty"`
	S3                     uint16          `json:"s3,omitempty"`
	S4                     uint16          `json:"s4,omitempty"`
	H1                     *AWGUint32Range `json:"h1,omitempty"`
	H2                     *AWGUint32Range `json:"h2,omitempty"`
	H3                     *AWGUint32Range `json:"h3,omitempty"`
	H4                     *AWGUint32Range `json:"h4,omitempty"`
	I1                     string          `json:"i1,omitempty"`
	I2                     string          `json:"i2,omitempty"`
	I3                     string          `json:"i3,omitempty"`
	I4                     string          `json:"i4,omitempty"`
	I5                     string          `json:"i5,omitempty"`
	HeaderProtectionKey    string          `json:"header_protection_key,omitempty"`
	ContentPaddingAddition *AWGUint16Range `json:"content_padding_addition,omitempty"`
	RekeyAfterTime         *AWGUint16Range `json:"rekey_after_time,omitempty"`
	RekeyTimeout           *AWGUint16Range `json:"rekey_timeout,omitempty"`
	RejectAfterTime        *AWGUint16Range `json:"reject_after_time,omitempty"`
	KeepaliveTimeout       *AWGUint16Range `json:"keepalive_timeout,omitempty"`
	MaxHandshakeAttempts   *AWGUint16Range `json:"max_handshake_attempts,omitempty"`
	RandomTrailers         bool            `json:"random_trailers,omitempty"`
	DisableCookies         bool            `json:"disable_cookies,omitempty"`
}

type AWGPeer struct {
	Address                     string                           `json:"address,omitempty"`
	Port                        uint16                           `json:"port,omitempty"`
	PublicKey                   string                           `json:"public_key,omitempty"`
	PreSharedKey                string                           `json:"pre_shared_key,omitempty"`
	AllowedIPs                  badoption.Listable[netip.Prefix] `json:"allowed_ips,omitempty"`
	PersistentKeepaliveInterval *AWGUint16Range                  `json:"persistent_keepalive_interval,omitempty"`
	Reserved                    []uint8                          `json:"reserved,omitempty"`
}

// AWGUint16Range represents either an integer N, a string "N", a range "MIN-MAX", or "(off)".
type AWGUint16Range struct {
	min uint16
	max uint16
	off bool
}

func NewAWGUint16Range(minVal, maxVal uint16) (AWGUint16Range, error) {
	if minVal > maxVal {
		return AWGUint16Range{}, E.New("invalid uint16 range: min ", minVal, " > max ", maxVal)
	}
	return AWGUint16Range{min: minVal, max: maxVal, off: minVal == 0 && maxVal == 0}, nil
}

func ParseAWGUint16Range(s string) (AWGUint16Range, error) {
	minVal, maxVal, off, err := parseAWGRangeString(s, 16)
	if err != nil {
		return AWGUint16Range{}, err
	}
	if minVal > math.MaxUint16 || maxVal > math.MaxUint16 {
		return AWGUint16Range{}, E.New("range value exceeds uint16 maximum: ", s)
	}
	return AWGUint16Range{min: uint16(minVal), max: uint16(maxVal), off: off}, nil
}

func (r AWGUint16Range) Bounds() (uint16, uint16) {
	return r.min, r.max
}

func (r AWGUint16Range) IsZero() bool {
	return r.min == 0 && r.max == 0
}

func (r AWGUint16Range) String() string {
	if r.off && r.min == 0 && r.max == 0 {
		return "0"
	}
	if r.min == r.max {
		return strconv.FormatUint(uint64(r.min), 10)
	}
	return fmt.Sprintf("%d-%d", r.min, r.max)
}

func (r AWGUint16Range) MarshalJSON() ([]byte, error) {
	if r.min == r.max {
		return json.Marshal(r.min)
	}
	return json.Marshal(fmt.Sprintf("%d-%d", r.min, r.max))
}

func (r *AWGUint16Range) UnmarshalJSON(content []byte) error {
	if bytes.Equal(bytes.TrimSpace(content), []byte("null")) {
		*r = AWGUint16Range{}
		return nil
	}
	var num uint16
	if err := json.Unmarshal(content, &num); err == nil {
		*r = AWGUint16Range{min: num, max: num, off: num == 0}
		return nil
	}
	var str string
	if err := json.Unmarshal(content, &str); err != nil {
		return E.New("expected integer or range string for uint16 range: ", string(content))
	}
	parsed, err := ParseAWGUint16Range(str)
	if err != nil {
		return err
	}
	*r = parsed
	return nil
}

func (r AWGUint16Range) DescribeSchema(builder schema.Builder) (*schema.Node, error) {
	return builder.Define("AWGUint16Range", func() (*schema.Node, error) {
		return schema.AnyOf(schema.UnsignedNode(16), schema.StringNode()), nil
	})
}

// AWGUint32Range represents either a uint32 scalar N or a string "N" / "MIN-MAX".
type AWGUint32Range struct {
	min uint32
	max uint32
	off bool
}

func NewAWGUint32Range(minVal, maxVal uint32) (AWGUint32Range, error) {
	if minVal > maxVal {
		return AWGUint32Range{}, E.New("invalid uint32 range: min ", minVal, " > max ", maxVal)
	}
	return AWGUint32Range{min: minVal, max: maxVal, off: minVal == 0 && maxVal == 0}, nil
}

func ParseAWGUint32Range(s string) (AWGUint32Range, error) {
	minVal, maxVal, off, err := parseAWGRangeString(s, 32)
	if err != nil {
		return AWGUint32Range{}, err
	}
	if minVal > math.MaxUint32 || maxVal > math.MaxUint32 {
		return AWGUint32Range{}, E.New("range value exceeds uint32 maximum: ", s)
	}
	return AWGUint32Range{min: uint32(minVal), max: uint32(maxVal), off: off}, nil
}

func (r AWGUint32Range) Bounds() (uint32, uint32) {
	return r.min, r.max
}

func (r AWGUint32Range) IsZero() bool {
	return r.min == 0 && r.max == 0
}

func (r AWGUint32Range) Overlap(other AWGUint32Range) bool {
	return r.min <= other.max && other.min <= r.max
}

func (r AWGUint32Range) Equals(other AWGUint32Range) bool {
	return r.min == other.min && r.max == other.max
}

func (r AWGUint32Range) String() string {
	if r.off && r.min == 0 && r.max == 0 {
		return "0"
	}
	if r.min == r.max {
		return strconv.FormatUint(uint64(r.min), 10)
	}
	return fmt.Sprintf("%d-%d", r.min, r.max)
}

func (r AWGUint32Range) MarshalJSON() ([]byte, error) {
	if r.min == r.max {
		return json.Marshal(r.min)
	}
	return json.Marshal(fmt.Sprintf("%d-%d", r.min, r.max))
}

func (r *AWGUint32Range) UnmarshalJSON(content []byte) error {
	if bytes.Equal(bytes.TrimSpace(content), []byte("null")) {
		*r = AWGUint32Range{}
		return nil
	}
	var num uint32
	if err := json.Unmarshal(content, &num); err == nil {
		*r = AWGUint32Range{min: num, max: num, off: num == 0}
		return nil
	}
	var str string
	if err := json.Unmarshal(content, &str); err != nil {
		return E.New("expected integer or range string for uint32 range: ", string(content))
	}
	parsed, err := ParseAWGUint32Range(str)
	if err != nil {
		return err
	}
	*r = parsed
	return nil
}

func (r AWGUint32Range) DescribeSchema(builder schema.Builder) (*schema.Node, error) {
	return builder.Define("AWGUint32Range", func() (*schema.Node, error) {
		return schema.AnyOf(schema.UnsignedNode(32), schema.StringNode()), nil
	})
}

func parseAWGRangeString(s string, bitSize int) (uint64, uint64, bool, error) {
	trimmed := strings.TrimSpace(s)
	if trimmed == "" {
		return 0, 0, false, E.New("empty range string")
	}
	if trimmed == "(off)" {
		return 0, 0, true, nil
	}
	left, right, hasDash := strings.Cut(trimmed, "-")
	if !hasDash {
		v, err := strconv.ParseUint(trimmed, 10, bitSize)
		if err != nil {
			return 0, 0, false, E.New("invalid range value: ", s)
		}
		return v, v, v == 0, nil
	}
	if left == "" || right == "" {
		return 0, 0, false, E.New("invalid range: ", s)
	}
	minVal, err := strconv.ParseUint(left, 10, bitSize)
	if err != nil {
		return 0, 0, false, E.New("invalid range start: ", s)
	}
	maxVal, err := strconv.ParseUint(right, 10, bitSize)
	if err != nil {
		return 0, 0, false, E.New("invalid range end: ", s)
	}
	if minVal > maxVal {
		return 0, 0, false, E.New("invalid range: min (", minVal, ") > max (", maxVal, ")")
	}
	return minVal, maxVal, minVal == 0 && maxVal == 0, nil
}
