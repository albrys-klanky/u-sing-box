package awg

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"

	"github.com/albrys-klanky/u-wireguard-go/conn"
	"github.com/albrys-klanky/u-wireguard-go/device"
	"github.com/sagernet/sing-box/common/dialer"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/service/powerreport"
	"github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common"
	E "github.com/sagernet/sing/common/exceptions"
	F "github.com/sagernet/sing/common/format"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/sing/common/x/list"
	"github.com/sagernet/sing/service"
	"github.com/sagernet/sing/service/pause"

	"go4.org/netipx"
)

type Endpoint struct {
	options        EndpointOptions
	peers          []peerConfig
	ipcConf        string
	allowedAddress []netip.Prefix
	tunDevice      Device
	returnDevice   *returnDeviceWrapper
	device         *device.Device
	allowedIPs     *device.AllowedIPs
	egressPool     *tun.UDPEgressPool
	pause          pause.Manager
	pauseCallback  *list.Element[pause.Callback]
	stateAccess    sync.Mutex
}

func NewEndpoint(options EndpointOptions) (*Endpoint, error) {
	if options.PrivateKey == "" {
		return nil, E.New("missing private key")
	}
	privateKeyBytes, err := base64.StdEncoding.DecodeString(options.PrivateKey)
	if err != nil {
		return nil, E.Cause(err, "decode private key")
	}
	if len(privateKeyBytes) != 32 {
		return nil, E.New("invalid private key length: expected 32 bytes, got ", len(privateKeyBytes))
	}

	var ipcConf strings.Builder
	ipcConf.WriteString("private_key=")
	ipcConf.WriteString(hex.EncodeToString(privateKeyBytes))
	if options.ListenPort != 0 {
		ipcConf.WriteString("\nlisten_port=")
		ipcConf.WriteString(F.ToString(options.ListenPort))
	}

	awgIpcLines, hasWireMutation, err := buildAndValidateAWGIpcLines(options)
	if err != nil {
		return nil, err
	}
	ipcConf.WriteString(awgIpcLines)

	var peers []peerConfig
	for peerIndex, rawPeer := range options.Peers {
		peer := peerConfig{
			allowedIPs: rawPeer.AllowedIPs,
			keepalive:  rawPeer.PersistentKeepaliveInterval,
		}
		if rawPeer.Endpoint.Addr.IsValid() {
			peer.endpoint = rawPeer.Endpoint.AddrPort()
		} else if rawPeer.Endpoint.IsDomain() {
			peer.destination = rawPeer.Endpoint
		}
		if rawPeer.PublicKey == "" {
			return nil, E.New("missing public key for peer ", peerIndex)
		}
		publicKeyBytes, err := base64.StdEncoding.DecodeString(rawPeer.PublicKey)
		if err != nil {
			return nil, E.Cause(err, "decode public key for peer ", peerIndex)
		}
		if len(publicKeyBytes) != 32 {
			return nil, E.New("invalid public key length for peer ", peerIndex, ": expected 32 bytes, got ", len(publicKeyBytes))
		}
		peer.publicKeyHex = hex.EncodeToString(publicKeyBytes)
		if rawPeer.PreSharedKey != "" {
			preSharedKeyBytes, err := base64.StdEncoding.DecodeString(rawPeer.PreSharedKey)
			if err != nil {
				return nil, E.Cause(err, "decode pre shared key for peer ", peerIndex)
			}
			if len(preSharedKeyBytes) != 32 {
				return nil, E.New("invalid pre shared key length for peer ", peerIndex, ": expected 32 bytes, got ", len(preSharedKeyBytes))
			}
			peer.preSharedKeyHex = hex.EncodeToString(preSharedKeyBytes)
		}
		if len(rawPeer.AllowedIPs) == 0 {
			return nil, E.New("missing allowed ips for peer ", peerIndex)
		}
		if len(rawPeer.Reserved) > 0 {
			if len(rawPeer.Reserved) != 3 {
				return nil, E.New("invalid reserved value for peer ", peerIndex, ", required 3 bytes, got ", len(rawPeer.Reserved))
			}
			copy(peer.reserved[:], rawPeer.Reserved[:])
			if peer.reserved != ([3]uint8{}) && hasWireMutation {
				return nil, E.New("peers[", peerIndex, "].reserved cannot be combined with AWG s1-s4 prefixes, custom h1-h4 headers, header_protection_key, or random_trailers")
			}
		}
		peers = append(peers, peer)
	}

	var allowedPrefixBuilder netipx.IPSetBuilder
	for _, peer := range options.Peers {
		for _, prefix := range peer.AllowedIPs {
			allowedPrefixBuilder.AddPrefix(prefix)
		}
	}
	allowedIPSet, err := allowedPrefixBuilder.IPSet()
	if err != nil {
		return nil, err
	}
	allowedAddresses := allowedIPSet.Prefixes()
	if options.MTU == 0 {
		if options.S4 == 0 {
			options.MTU = 1408
		} else if uint32(options.S4) >= 1408-1280 {
			options.MTU = 1280
		} else {
			options.MTU = 1408 - uint32(options.S4)
		}
	}
	deviceOptions := DeviceOptions{
		Context:         options.Context,
		Logger:          options.Logger,
		System:          options.System,
		Handler:         options.Handler,
		UDPTimeout:      options.UDPTimeout,
		ICMPTimeout:     options.ICMPTimeout,
		UDPMapping:      options.UDPMapping,
		UDPFiltering:    options.UDPFiltering,
		UDPNATMax:       options.UDPNATMax,
		InterfaceFinder: options.InterfaceFinder,
		CreateDialer:    options.CreateDialer,
		Name:            options.Name,
		MTU:             options.MTU,
		Address:         options.Address,
		AllowedAddress:  allowedAddresses,
	}
	tunDevice, err := NewDevice(deviceOptions)
	if err != nil {
		return nil, E.Cause(err, "create AmneziaWG device")
	}
	return &Endpoint{
		options:        options,
		peers:          peers,
		ipcConf:        ipcConf.String(),
		allowedAddress: allowedAddresses,
		tunDevice:      tunDevice,
		returnDevice:   &returnDeviceWrapper{Device: tunDevice},
	}, nil
}

func buildAndValidateAWGIpcLines(options EndpointOptions) (string, bool, error) {
	if int(options.Jmax) > device.MaxMessageSize-device.MessageEncapsulatingTransportSize {
		return "", false, E.New("jmax (", options.Jmax, ") exceeds max UDP payload size")
	}
	if options.Jmin > options.Jmax {
		return "", false, E.New("jmin (", options.Jmin, ") > jmax (", options.Jmax, ")")
	}
	if options.Jc > 0 && options.Jmax == 0 {
		return "", false, E.New("jmax must be > 0 when jc > 0")
	}
	if device.MessageEncapsulatingTransportSize+int(options.S1)+device.MessageInitiationSize > device.MaxMessageSize {
		return "", false, E.New("s1 (", options.S1, ") exceeds max initiation message size")
	}
	if device.MessageEncapsulatingTransportSize+int(options.S2)+device.MessageResponseSize > device.MaxMessageSize {
		return "", false, E.New("s2 (", options.S2, ") exceeds max response message size")
	}
	if device.MessageEncapsulatingTransportSize+int(options.S3)+device.MessageCookieReplySize > device.MaxMessageSize {
		return "", false, E.New("s3 (", options.S3, ") exceeds max cookie reply message size")
	}
	if device.MessageEncapsulatingTransportSize+int(options.S4)+device.MessageTransportSize > device.MaxMessageSize {
		return "", false, E.New("s4 (", options.S4, ") exceeds max transport message size")
	}

	def1, _ := option.NewAWGUint32Range(1, 1)
	def2, _ := option.NewAWGUint32Range(2, 2)
	def3, _ := option.NewAWGUint32Range(3, 3)
	def4, _ := option.NewAWGUint32Range(4, 4)

	resolveHdr := func(name string, ptr *option.AWGUint32Range, def option.AWGUint32Range) (option.AWGUint32Range, bool, error) {
		if ptr == nil {
			return def, false, nil
		}
		minVal, _ := ptr.Bounds()
		if minVal == 0 {
			return option.AWGUint32Range{}, false, E.New(name, " header range must not contain 0")
		}
		return *ptr, !ptr.Equals(def), nil
	}

	h1, h1Custom, err := resolveHdr("h1", options.H1, def1)
	if err != nil {
		return "", false, err
	}
	h2, h2Custom, err := resolveHdr("h2", options.H2, def2)
	if err != nil {
		return "", false, err
	}
	h3, h3Custom, err := resolveHdr("h3", options.H3, def3)
	if err != nil {
		return "", false, err
	}
	h4, h4Custom, err := resolveHdr("h4", options.H4, def4)
	if err != nil {
		return "", false, err
	}

	hdrs := [4]option.AWGUint32Range{h1, h2, h3, h4}
	hdrNames := [4]string{"h1", "h2", "h3", "h4"}
	for i := 0; i < len(hdrs); i++ {
		for j := i + 1; j < len(hdrs); j++ {
			if hdrs[i].Overlap(hdrs[j]) {
				return "", false, E.New("header ranges ", hdrNames[i], " (", hdrs[i].String(), ") and ", hdrNames[j], " (", hdrs[j].String(), ") must not overlap")
			}
		}
	}

	var hpkHex string
	if options.HeaderProtectionKey != "" {
		rawHPK := strings.TrimSpace(options.HeaderProtectionKey)
		keyBytes, err := base64.StdEncoding.DecodeString(rawHPK)
		if err != nil {
			return "", false, E.Cause(err, "decode header_protection_key")
		}
		if len(keyBytes) != 32 {
			return "", false, E.New("header_protection_key must decode to 32 bytes, got ", len(keyBytes))
		}
		allZero := true
		for _, b := range keyBytes {
			if b != 0 {
				allZero = false
				break
			}
		}
		if allZero {
			return "", false, E.New("header_protection_key must not be all zeros")
		}
		if options.S1 < device.HeaderCipherNonceSize ||
			options.S2 < device.HeaderCipherNonceSize ||
			options.S3 < device.HeaderCipherNonceSize ||
			options.S4 < device.HeaderCipherNonceSize {
			return "", false, E.New("header_protection_key requires s1, s2, s3, and s4 to all be >= ", device.HeaderCipherNonceSize)
		}
		hpkHex = hex.EncodeToString(keyBytes)
	}

	cpsInputs := [5]struct {
		key string
		val string
	}{
		{"i1", options.I1},
		{"i2", options.I2},
		{"i3", options.I3},
		{"i4", options.I4},
		{"i5", options.I5},
	}
	var cpsTrimmed [5]string
	for idx, entry := range cpsInputs {
		if entry.val == "" {
			continue
		}
		trimmed := strings.TrimSpace(entry.val)
		if trimmed == "" {
			return "", false, E.New(entry.key, " must not be whitespace-only")
		}
		if err := validateCPSSyntax(trimmed); err != nil {
			return "", false, E.Cause(err, "invalid ", entry.key)
		}
		cpsTrimmed[idx] = trimmed
	}

	var b strings.Builder
	if options.Jc != 0 {
		b.WriteString("\njc=")
		b.WriteString(F.ToString(options.Jc))
	}
	if options.Jmin != 0 {
		b.WriteString("\njmin=")
		b.WriteString(F.ToString(options.Jmin))
	}
	if options.Jmax != 0 {
		b.WriteString("\njmax=")
		b.WriteString(F.ToString(options.Jmax))
	}
	if options.S1 != 0 {
		b.WriteString("\ns1=")
		b.WriteString(F.ToString(options.S1))
	}
	if options.S2 != 0 {
		b.WriteString("\ns2=")
		b.WriteString(F.ToString(options.S2))
	}
	if options.S3 != 0 {
		b.WriteString("\ns3=")
		b.WriteString(F.ToString(options.S3))
	}
	if options.S4 != 0 {
		b.WriteString("\ns4=")
		b.WriteString(F.ToString(options.S4))
	}
	if h1Custom {
		b.WriteString("\nh1=")
		b.WriteString(h1.String())
	}
	if h2Custom {
		b.WriteString("\nh2=")
		b.WriteString(h2.String())
	}
	if h3Custom {
		b.WriteString("\nh3=")
		b.WriteString(h3.String())
	}
	if h4Custom {
		b.WriteString("\nh4=")
		b.WriteString(h4.String())
	}
	for idx, trimmed := range cpsTrimmed {
		if trimmed != "" {
			b.WriteByte('\n')
			b.WriteString(cpsInputs[idx].key)
			b.WriteByte('=')
			b.WriteString(trimmed)
		}
	}
	if hpkHex != "" {
		b.WriteString("\nheader_protection_key=")
		b.WriteString(hpkHex)
	}
	if options.ContentPaddingAddition != nil {
		b.WriteString("\ncontent_padding_addition=")
		b.WriteString(options.ContentPaddingAddition.String())
	}
	if options.RandomTrailers {
		b.WriteString("\nrandom_trailers=true")
	}
	if options.DisableCookies {
		b.WriteString("\ndisable_cookies=true")
	}
	if options.RekeyAfterTime != nil {
		b.WriteString("\nrekey_after_time=")
		b.WriteString(options.RekeyAfterTime.String())
	}
	if options.RekeyTimeout != nil {
		b.WriteString("\nrekey_timeout=")
		b.WriteString(options.RekeyTimeout.String())
	}
	if options.RejectAfterTime != nil {
		b.WriteString("\nreject_after_time=")
		b.WriteString(options.RejectAfterTime.String())
	}
	if options.KeepaliveTimeout != nil {
		b.WriteString("\nkeepalive_timeout=")
		b.WriteString(options.KeepaliveTimeout.String())
	}
	if options.MaxHandshakeAttempts != nil {
		b.WriteString("\nmax_handshake_attempts=")
		b.WriteString(options.MaxHandshakeAttempts.String())
	}

	hasWireMutation := options.S1 > 0 || options.S2 > 0 || options.S3 > 0 || options.S4 > 0 ||
		h1Custom || h2Custom || h3Custom || h4Custom ||
		hpkHex != "" || options.RandomTrailers

	return b.String(), hasWireMutation, nil
}

func validateCPSSyntax(trimmed string) error {
	totalLen := 0
	tags := 0
	i := 0
	for i < len(trimmed) {
		if trimmed[i] != '<' {
			return E.New("unexpected character ", fmt.Sprintf("%q", trimmed[i]), " outside CPS tag at offset ", i)
		}
		end := strings.IndexByte(trimmed[i+1:], '>')
		if end < 0 {
			return E.New("unterminated CPS tag starting at offset ", i)
		}
		inner := trimmed[i+1 : i+1+end]
		if strings.ContainsRune(inner, '<') {
			return E.New("nested '<' in CPS tag <", inner, ">")
		}
		if inner == "" {
			return E.New("empty CPS tag <>")
		}
		tag, arg, hasArg := strings.Cut(inner, " ")
		arg = strings.TrimSpace(arg)
		var segLen int
		switch tag {
		case "b":
			if !hasArg || arg == "" {
				return E.New("CPS <b> tag requires 0x-prefixed hex argument")
			}
			var hexBody string
			if strings.HasPrefix(arg, "0x") || strings.HasPrefix(arg, "0X") {
				hexBody = arg[2:]
			} else {
				return E.New("CPS <b> tag must start with 0x, got ", arg)
			}
			if len(hexBody) == 0 || len(hexBody)%2 != 0 {
				return E.New("CPS <b> tag hex argument must have non-empty even length, got ", arg)
			}
			if _, err := hex.DecodeString(hexBody); err != nil {
				return E.Cause(err, "invalid hex in CPS <b>")
			}
			segLen = len(hexBody) / 2
		case "t":
			if hasArg && arg != "" {
				return E.New("CPS <t> tag takes no argument, got ", arg)
			}
			segLen = 4
		case "r", "rc", "rd":
			if !hasArg || arg == "" {
				return E.New("CPS <", tag, "> tag requires length argument")
			}
			n, err := strconv.Atoi(arg)
			if err != nil || n < 1 || n > 1000 {
				return E.New("CPS <", tag, "> length must be in 1..1000, got ", arg)
			}
			segLen = n
		default:
			return E.New("unknown CPS tag <", tag, ">")
		}
		totalLen += segLen
		if totalLen > device.MaxMessageSize-device.MessageEncapsulatingTransportSize {
			return E.New("CPS packet length ", totalLen, " exceeds maximum ", device.MaxMessageSize-device.MessageEncapsulatingTransportSize)
		}
		tags++
		i += end + 2
	}
	if tags == 0 {
		return E.New("CPS chain contains no tags")
	}
	return nil
}

func (e *Endpoint) HasDomainPeer() bool {
	return common.Any(e.peers, func(peer peerConfig) bool {
		return peer.destination.IsDomain()
	})
}

func (e *Endpoint) Start(postStart bool) error {
	hasDomainPeer := e.HasDomainPeer()
	if postStart != hasDomainPeer {
		return nil
	}
	var bind conn.Bind
	udpListener, isUDPListener := common.Cast[dialer.UDPListener](e.options.Dialer)
	if isUDPListener {
		listenerControl, egressEnabled := udpListener.UDPListenerControl()
		standardBind := conn.NewStdNetBind(listenerControl).(*conn.StdNetBind)
		if e.options.ListenPort == 0 && len(e.peers) == 1 && e.peers[0].endpoint.IsValid() {
			standardBind.SetSinglePeerMode()
		}
		if egressEnabled {
			egressPoolOptions := e.options.EgressPoolOptions
			egressPoolOptions.Control = listenerControl
			e.egressPool = tun.NewUDPEgressPool(egressPoolOptions)
			standardBind.SetEgressProvider(e.egressPool)
		}
		powerManager := service.FromContext[*powerreport.Manager](e.options.Context)
		if powerManager != nil {
			recorder := powerManager.Recorder()
			if recorder != nil {
				attribution := &powerreport.Attribution{Endpoint: e.options.Tag}
				counter := recorder.TrafficCounter(powerreport.TrafficEndpoint, e.options.Tag)
				standardBind.SetIOActivityFuncs(func(size int) {
					counter.CountIn(int64(size))
					recorder.Touch(powerreport.DirectionInbound, size, attribution)
				}, func(size int) {
					counter.CountOut(int64(size))
					recorder.Touch(powerreport.DirectionOutbound, size, attribution)
				})
			}
		}
		bind = standardBind
	} else {
		destination := M.Socksaddr{Addr: netip.IPv4Unspecified()}
		if len(e.peers) == 1 && e.peers[0].endpoint.IsValid() {
			destination = M.SocksaddrFromNetIP(e.peers[0].endpoint)
		}
		bind = NewClientBind(e.options.Context, e.options.Logger, e.options.Dialer, destination)
	}
	err := e.tunDevice.Start()
	if err != nil {
		return err
	}
	logger := &device.Logger{
		Verbosef: func(format string, args ...any) {
			e.options.Logger.Debug(fmt.Sprintf(strings.ToLower(format), args...))
		},
		Errorf: func(format string, args ...any) {
			e.options.Logger.Error(fmt.Sprintf(strings.ToLower(format), args...))
		},
	}
	wgDevice := device.NewDevice(e.options.Context, e.returnDevice, bind, logger, e.options.Workers)
	e.tunDevice.SetDevice(wgDevice)
	domainPeers := make(map[device.NoisePublicKey]*peerConfig)
	for peerIndex, peer := range e.peers {
		if !peer.destination.IsDomain() {
			continue
		}
		var publicKey device.NoisePublicKey
		err = publicKey.FromHex(peer.publicKeyHex)
		if err != nil {
			wgDevice.Close()
			return E.Cause(err, "decode public key for peer ", peerIndex)
		}
		domainPeers[publicKey] = &e.peers[peerIndex]
	}
	if len(domainPeers) > 0 {
		wgDevice.SetEndpointResolverFunc(func(publicKey device.NoisePublicKey) ([]conn.Endpoint, error) {
			peer, found := domainPeers[publicKey]
			if !found {
				return nil, nil
			}
			addresses, lookupErr := e.options.ResolvePeer(peer.destination.Fqdn)
			if lookupErr != nil {
				return nil, lookupErr
			}
			endpoints := make([]conn.Endpoint, 0, len(addresses))
			for _, address := range addresses {
				destination := netip.AddrPortFrom(address, peer.destination.Port)
				endpoint, parseErr := bind.ParseEndpoint(destination.String())
				if parseErr != nil {
					return nil, parseErr
				}
				endpoints = append(endpoints, endpoint)
			}
			return endpoints, nil
		})
	}
	var ipcConf strings.Builder
	ipcConf.WriteString(e.ipcConf)
	for _, peer := range e.peers {
		ipcConf.WriteString(peer.GenerateIpcLines())
	}
	err = wgDevice.IpcSet(ipcConf.String())
	if err != nil {
		wgDevice.Close()
		return E.Cause(err, "setup awg")
	}
	e.device = wgDevice
	e.pause = service.FromContext[pause.Manager](e.options.Context)
	if e.pause != nil {
		e.pauseCallback = e.pause.RegisterCallback(e.onPauseUpdated)
	}
	e.allowedIPs = wgDevice.AllowedIPs()
	return nil
}

func (e *Endpoint) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	if !destination.Addr.IsValid() {
		return nil, E.Cause(os.ErrInvalid, "invalid non-IP destination")
	}
	return e.tunDevice.DialContext(ctx, network, destination)
}

func (e *Endpoint) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	if !destination.Addr.IsValid() {
		return nil, E.Cause(os.ErrInvalid, "invalid non-IP destination")
	}
	return e.tunDevice.ListenPacket(ctx, destination)
}

func (e *Endpoint) Close() error {
	if e.pauseCallback != nil {
		e.pause.UnregisterCallback(e.pauseCallback)
		e.pauseCallback = nil
	}
	if e.egressPool != nil {
		e.egressPool.Close()
		e.egressPool = nil
	}
	e.stateAccess.Lock()
	defer e.stateAccess.Unlock()
	if e.device != nil {
		e.device.Down()
		e.device.Close()
		e.device = nil
		return nil
	}
	return e.tunDevice.Close()
}

func (e *Endpoint) Lookup(address netip.Addr) *device.Peer {
	if e.allowedIPs == nil {
		return nil
	}
	return e.allowedIPs.LookupFromPacket(netip.Addr{}, address, nil)
}

func (e *Endpoint) BindUpdate() error {
	if e.device == nil {
		return nil
	}
	return e.device.BindUpdate()
}

func (e *Endpoint) onPauseUpdated(event int) {
	switch event {
	case pause.EventNetworkPause, pause.EventNetworkWake:
		go e.updateNetworkPause()
	}
}

func (e *Endpoint) updateNetworkPause() {
	e.stateAccess.Lock()
	defer e.stateAccess.Unlock()
	if e.device == nil {
		return
	}
	if e.pause.IsNetworkPaused() {
		e.device.Down()
	} else {
		e.device.Up()
	}
}

type peerConfig struct {
	destination     M.Socksaddr
	endpoint        netip.AddrPort
	publicKeyHex    string
	preSharedKeyHex string
	allowedIPs      []netip.Prefix
	keepalive       *option.AWGUint16Range
	reserved        [3]uint8
}

func (c peerConfig) GenerateIpcLines() string {
	var ipcLines strings.Builder
	ipcLines.WriteString("\npublic_key=" + c.publicKeyHex)
	if c.endpoint.IsValid() {
		ipcLines.WriteString("\nendpoint=" + c.endpoint.String())
	}
	if c.preSharedKeyHex != "" {
		ipcLines.WriteString("\npreshared_key=" + c.preSharedKeyHex)
	}
	for _, allowedIP := range c.allowedIPs {
		ipcLines.WriteString("\nallowed_ip=" + allowedIP.String())
	}
	if c.keepalive != nil && !c.keepalive.IsZero() {
		ipcLines.WriteString("\npersistent_keepalive_interval=" + c.keepalive.String())
	}
	if c.reserved != ([3]uint8{}) {
		ipcLines.WriteString("\nreserved=" + hex.EncodeToString(c.reserved[:]))
	}
	return ipcLines.String()
}
