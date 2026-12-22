package panel

import (
	"fmt"
	"net/http"
	"net/netip"
	"strings"

	"github.com/bashdhead/dns-ui/internal/store"
)

type myIPAddress struct {
	IP     string    `json:"ip"`
	Added  bool      `json:"added"`
	Client clientOut `json:"client"`
}

type myIPResult struct {
	Addresses []myIPAddress `json:"addresses"`
}

func publicClientIP(a netip.Addr) bool {
	return a.IsValid() && a.Zone() == "" && a.IsGlobalUnicast() && !a.IsPrivate()
}

// myIPs accepts the browser's independent IPv4/IPv6 lookups. A public, direct
// connection supplies a missing family when a lookup is unavailable. Forwarding
// headers are never used as evidence of the user's address.
func myIPs(r *http.Request, ips []string) ([]netip.Addr, error) {
	if len(ips) > 2 {
		return nil, fmt.Errorf("send at most one IPv4 and one IPv6 address")
	}
	byFamily := map[bool]netip.Addr{}
	for _, s := range ips {
		a, err := netip.ParseAddr(strings.TrimSpace(s))
		a = a.Unmap()
		if err != nil || !publicClientIP(a) {
			return nil, fmt.Errorf("%s is not a public IP address", s)
		}
		if prev, ok := byFamily[a.Is4()]; ok && prev != a {
			return nil, fmt.Errorf("send at most one IPv4 and one IPv6 address")
		}
		byFamily[a.Is4()] = a
	}
	peer := clientIP(r)
	proxied := r.Header.Get("Forwarded") != "" || r.Header.Get("X-Forwarded-For") != "" || r.Header.Get("X-Real-IP") != "" || r.Header.Get("CF-Connecting-IP") != ""
	if _, ok := byFamily[peer.Is4()]; !ok && !proxied && publicClientIP(peer) {
		byFamily[peer.Is4()] = peer
	}
	var out []netip.Addr
	for _, v4 := range []bool{true, false} {
		if a, ok := byFamily[v4]; ok {
			out = append(out, a)
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("could not detect a public IP address; check your connection and try Fetch my IP again")
	}
	return out, nil
}

// clientForIP prefers exact addresses over ranges, like the resolver's policy.
// Disabled and expired clients still own their addresses.
func clientForIP(clients []*store.Client, a netip.Addr) *store.Client {
	var ranged *store.Client
	longest := -1
	for _, c := range clients {
		for _, s := range c.IPs {
			if ip, err := netip.ParseAddr(s); err == nil && ip.Unmap() == a {
				return c
			}
			if prefix, err := netip.ParsePrefix(s); err == nil {
				if prefix.Addr().Is4In6() && prefix.Bits() >= 96 {
					prefix = netip.PrefixFrom(prefix.Addr().Unmap(), prefix.Bits()-96)
				}
				if prefix.Contains(a) && prefix.Bits() > longest {
					ranged = c
					longest = prefix.Bits()
				}
			}
		}
	}
	return ranged
}

// registerMyIPs adds only unowned addresses in a single client. Existing clients'
// settings, usage and limits are kept. The caller rebuilds policy when added != nil.
func (w *webServer) registerMyIPs(ips []netip.Addr, name string) (myIPResult, *store.Client, error) {
	w.clientsMu.Lock()
	defer w.clientsMu.Unlock()
	result := myIPResult{Addresses: []myIPAddress{}}
	clients, err := w.p.DB.Clients()
	if err != nil {
		return result, nil, err
	}
	owners := make([]*store.Client, len(ips))
	c := &store.Client{Enabled: true, AllGroups: true, Groups: []int64{}, LimitGB: 50, SpeedMbps: 2, Reset: "month"}
	for i, a := range ips {
		owners[i] = clientForIP(clients, a)
		if owners[i] == nil {
			c.IPs = append(c.IPs, a.String())
		}
	}
	var added *store.Client
	if len(c.IPs) > 0 {
		c.Name = name + " (" + c.IPs[0] + ")"
		if err := w.p.DB.SaveClient(c); err != nil {
			return result, nil, err
		}
		added = c
	}
	for i, a := range ips {
		owner := owners[i]
		isNew := owner == nil
		if isNew {
			owner = added
		}
		result.Addresses = append(result.Addresses, myIPAddress{IP: a.String(), Added: isNew, Client: w.clientView(owner)})
	}
	return result, added, nil
}

func (w *webServer) fetchMyIP(rw http.ResponseWriter, r *http.Request) {
	var in struct {
		IPs []string `json:"ips"`
	}
	if err := readJSON(r, &in); err != nil {
		writeErr(rw, 400, err.Error())
		return
	}
	ips, err := myIPs(r, in.IPs)
	if err != nil {
		writeErr(rw, 400, err.Error())
		return
	}
	a, err := w.p.DB.Admin(adminID(r))
	if err != nil {
		writeErr(rw, 401, "sign in first")
		return
	}
	result, added, err := w.registerMyIPs(ips, a.Username)
	if err != nil {
		writeErr(rw, 500, err.Error())
		return
	}
	if added != nil {
		w.p.Rebuild()
		w.audit(r, "change", "Client added", added.Name+": "+strings.Join(added.IPs, ", "), "saved")
	}
	writeJSON(rw, result)
}
