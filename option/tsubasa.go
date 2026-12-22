package option

import (
	"net/netip"

	"github.com/sagernet/sing/common/json/badoption"
)

type TsubasaObfsOptions struct {
	Enabled bool   `json:"enabled,omitempty"`
	Prefix  string `json:"prefix,omitempty" enum:"none,tls,quic,dtls"`
}

type TsubasaFECOptions struct {
	Enabled        bool               `json:"enabled,omitempty"`
	MaxGen         int                `json:"max_gen,omitempty"`
	MinRedundancy  int                `json:"min_redundancy,omitempty"`
	MaxRedundancy  int                `json:"max_redundancy,omitempty"`
	FlushInterval  badoption.Duration `json:"flush_interval,omitempty"`
	AdaptInterval  badoption.Duration `json:"adapt_interval,omitempty"`
	ResidualTarget float64            `json:"residual_target,omitempty"`
	HARQ           *bool              `json:"harq,omitempty"`
}

type TsubasaReorderOptions struct {
	Enabled *bool              `json:"enabled,omitempty"`
	Depth   int                `json:"depth,omitempty"`
	Hold    badoption.Duration `json:"hold,omitempty"`
}

type TsubasaStreamsOptions struct {
	TCP          *bool `json:"tcp,omitempty"`
	UDP          bool  `json:"udp,omitempty"`
	NoTailRepair bool  `json:"no_tail_repair,omitempty"`
}

type TsubasaCCOptions struct {
	Enabled bool    `json:"enabled,omitempty"`
	Delta   float64 `json:"delta,omitempty"`
}

type TsubasaEndpointOptions struct {
	System       bool                   `json:"system,omitempty"`
	Name         string                 `json:"name,omitempty"`
	MTU          uint32                 `json:"mtu,omitempty"`
	WireMTU      int                    `json:"wire_mtu,omitempty"`
	UDPMapping   UDPNATBehavior         `json:"udp_mapping,omitempty"`
	UDPFiltering UDPNATBehavior         `json:"udp_filtering,omitempty"`
	UDPNATMax    uint32                 `json:"udp_nat_max,omitempty"`
	Obfs         *TsubasaObfsOptions    `json:"obfs,omitempty"`
	FEC          *TsubasaFECOptions     `json:"fec,omitempty"`
	Reorder      *TsubasaReorderOptions `json:"reorder,omitempty"`
	Streams      *TsubasaStreamsOptions `json:"streams,omitempty"`
	CC           *TsubasaCCOptions      `json:"cc,omitempty"`
	Window       string                 `json:"window,omitempty"`
	ConnWindow   string                 `json:"conn_window,omitempty"`
	Policy       string                 `json:"policy,omitempty" enum:"auto,padup,split"`
	DisablePQ    bool                   `json:"disable_pq,omitempty"`
	MaxRate      string                 `json:"max_rate,omitempty"`
	Look         string                 `json:"look,omitempty" enum:"none,quic,tls"`
}

type TsubasaClientEndpointOptions struct {
	DialerOptions
	ServerOptions
	Servers []ServerOptions `json:"servers,omitempty"`
	Link    string          `json:"link,omitempty"`
	TsubasaEndpointOptions
	Password  string `json:"password,omitempty"`
	PSK       string `json:"psk,omitempty"`
	Transport string `json:"transport,omitempty" enum:"udp,tcp,auto,faketcp,faketcp-auto"`
	OutboundTLSOptionsContainer
	Address         badoption.Listable[netip.Prefix] `json:"address,omitempty"`
	Paths           int                              `json:"paths,omitempty"`
	Calibrate       *bool                            `json:"calibrate,omitempty"`
	DiscoverMTU     *bool                            `json:"discover_mtu,omitempty"`
	Keepalive       badoption.Duration               `json:"keepalive,omitempty"`
	UDPTimeout      badoption.Duration               `json:"udp_timeout,omitempty"`
	OnDemand        bool                             `json:"on_demand,omitempty"`
	ReportInterval  badoption.Duration               `json:"report_interval,omitempty"`
	Autotune        badoption.Duration               `json:"autotune,omitempty"`
	LookName        string                           `json:"look_name,omitempty"`
	Hop             badoption.Duration               `json:"hop,omitempty"`
	ServerPortRange string                           `json:"server_port_range,omitempty"`
	Via             string                           `json:"via,omitempty"`
	ViaPSK          string                           `json:"via_psk,omitempty"`
}

type TsubasaServerUser struct {
	Name        string                           `json:"name,omitempty"`
	Password    string                           `json:"password,omitempty"`
	PSK         string                           `json:"psk,omitempty"`
	Address     badoption.Listable[netip.Prefix] `json:"address,omitempty"`
	StreamsOnly bool                             `json:"streams_only,omitempty"`
	Refuse      string                           `json:"refuse,omitempty"`
}

type TsubasaServerEndpointOptions struct {
	ListenOptions
	TsubasaEndpointOptions
	Password  string                     `json:"password,omitempty"`
	PSK       string                     `json:"psk,omitempty"`
	Users     []TsubasaServerUser        `json:"users,omitempty"`
	Transport badoption.Listable[string] `json:"transport,omitempty" enum:"udp,tcp,faketcp"`
	InboundTLSOptionsContainer
	ClientToClient  bool                             `json:"client_to_client,omitempty"`
	Address         badoption.Listable[netip.Prefix] `json:"address"`
	IdleTimeout     badoption.Duration               `json:"idle_timeout,omitempty"`
	Workers         int                              `json:"workers,omitempty"`
	LookTarget      string                           `json:"look_target,omitempty"`
	CarryListen     string                           `json:"carry_listen,omitempty"`
	CarryPassword   string                           `json:"carry_password,omitempty"`
	CarryPSK        string                           `json:"carry_psk,omitempty"`
	ListenPortRange string                           `json:"listen_port_range,omitempty"`
}
