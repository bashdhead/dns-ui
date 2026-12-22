package panel

import (
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/bashdhead/dns-ui/internal/config"
	"github.com/bashdhead/dns-ui/internal/dnssrv"
	"github.com/bashdhead/dns-ui/internal/geo"
	"github.com/bashdhead/dns-ui/internal/store"
)

func newMyIPTestServer(t *testing.T) *webServer {
	t.Helper()
	db, err := store.Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	return &webServer{p: &Panel{DB: db}}
}

func newMyIPLiveTestServer(t *testing.T) *webServer {
	t.Helper()
	w := newMyIPTestServer(t)
	p := w.p
	p.Log = slog.New(slog.NewTextHandler(io.Discard, nil))
	geoDir := t.TempDir()
	// A valid GeoSiteList containing one empty TEST category; no downloads needed.
	if err := os.WriteFile(filepath.Join(geoDir, "geosite.dat"), []byte{10, 6, 10, 4, 'T', 'E', 'S', 'T'}, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(geoDir, "version.txt"), []byte("zz-test"), 0600); err != nil {
		t.Fatal(err)
	}
	var err error
	if p.Geo, err = geo.Open(geoDir, false); err != nil {
		t.Fatal(err)
	}
	gen := config.DefaultGeneral()
	gen.Whitelist = true
	if err := p.DB.PutJSON("general", gen); err != nil {
		t.Fatal(err)
	}
	p.DNS = dnssrv.New(p.Log, nil, p.Country, nil, nil)
	p.nodes = newNodeManager(p)
	p.usage = newUsageTracker(p)
	return w
}

func TestMyIPs(t *testing.T) {
	for _, tc := range []struct {
		name, peer string
		ips, want  []string
		proxy      bool
	}{
		{"dual stack", "203.0.113.10:1234", []string{"198.51.100.7", "2001:db8::7"}, []string{"198.51.100.7", "2001:db8::7"}, false},
		{"IPv4 fallback", "198.51.100.7:1234", nil, []string{"198.51.100.7"}, false},
		{"IPv6 fallback", "[2001:db8::7]:1234", []string{"198.51.100.7"}, []string{"198.51.100.7", "2001:db8::7"}, false},
		{"IPv4 mapped", "127.0.0.1:1234", []string{"::ffff:198.51.100.7"}, []string{"198.51.100.7"}, false},
		{"normalize IPv6", "127.0.0.1:1234", []string{" 2001:0db8:0:0::7 "}, []string{"2001:db8::7"}, false},
		{"same address twice", "127.0.0.1:1234", []string{"198.51.100.7", "::ffff:198.51.100.7"}, []string{"198.51.100.7"}, false},
		{"proxied lookup", "203.0.113.10:1234", []string{"2001:db8::7"}, []string{"2001:db8::7"}, true},
		{"proxy is not the user", "203.0.113.10:1234", nil, nil, true},
		{"private peer", "10.0.0.1:1234", nil, nil, false},
		{"no available family", "127.0.0.1:1234", nil, nil, false},
		{"invalid address", "198.51.100.7:1234", []string{"not-an-ip"}, nil, false},
		{"range", "198.51.100.7:1234", []string{"198.51.100.0/24"}, nil, false},
		{"private IPv4", "198.51.100.7:1234", []string{"192.168.1.1"}, nil, false},
		{"private IPv6", "198.51.100.7:1234", []string{"fd00::1"}, nil, false},
		{"unspecified", "198.51.100.7:1234", []string{"::"}, nil, false},
		{"loopback", "198.51.100.7:1234", []string{"::1"}, nil, false},
		{"link local", "198.51.100.7:1234", []string{"fe80::1"}, nil, false},
		{"zoned", "198.51.100.7:1234", []string{"2001:db8::7%eth0"}, nil, false},
		{"multicast", "198.51.100.7:1234", []string{"ff02::1"}, nil, false},
		{"too many", "127.0.0.1:1234", []string{"198.51.100.7", "198.51.100.8", "2001:db8::7"}, nil, false},
		{"two IPv4s", "127.0.0.1:1234", []string{"198.51.100.7", "198.51.100.8"}, nil, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodPost, "/", nil)
			r.RemoteAddr = tc.peer
			if tc.proxy {
				r.Header.Set("X-Forwarded-For", "198.51.100.99")
			}
			ips, err := myIPs(r, tc.ips)
			if tc.want == nil {
				if err == nil {
					t.Fatalf("accepted %v from %s", tc.ips, tc.peer)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			var got []string
			for _, ip := range ips {
				got = append(got, ip.String())
			}
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("got %v, want %v", got, tc.want)
			}
		})
	}
}

func TestClientForIP(t *testing.T) {
	clients := []*store.Client{
		{ID: 1, IPs: []string{"198.51.0.0/16", "2001:db8::/32"}},
		{ID: 2, IPs: []string{"198.51.100.0/24", "2001:db8:1::/48"}},
		{ID: 3, IPs: []string{"::ffff:198.51.100.7", "2001:0db8:1:0:0:0:0:7"}},
		{ID: 4, IPs: []string{"::ffff:203.0.113.0/120"}},
		{ID: 5, IPs: []string{"192.0.2.7/32", "2001:db8:2::7/128"}},
	}
	for ip, want := range map[string]int64{
		"198.51.100.7": 3, "198.51.100.8": 2, "198.51.1.1": 1,
		"2001:db8:1::7": 3, "2001:db8:1::8": 2, "2001:db8:9::1": 1,
		"203.0.113.9": 4, "192.0.2.7": 5, "2001:db8:2::7": 5, "192.0.2.8": 0,
	} {
		c := clientForIP(clients, netip.MustParseAddr(ip))
		if c == nil && want == 0 {
			continue
		}
		if c == nil || c.ID != want {
			t.Errorf("%s: got %v, want client %d", ip, c, want)
		}
	}
}

func TestRegisterMyIPsPreservesExistingClient(t *testing.T) {
	w := newMyIPTestServer(t)
	existing := &store.Client{Name: "Office", Enabled: false, IPs: []string{"198.51.100.0/24"}, Groups: []int64{9}, LimitGB: 7, SpeedMbps: 0.5, Reset: "week", Expires: "2020-01-01", UsedBytes: 123456}
	if err := w.p.DB.SaveClient(existing); err != nil {
		t.Fatal(err)
	}
	before, _ := w.p.DB.Client(existing.ID)
	ips := []netip.Addr{netip.MustParseAddr("198.51.100.7"), netip.MustParseAddr("2001:db8::7")}
	result, added, err := w.registerMyIPs(ips, "admin")
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Addresses) != 2 || result.Addresses[0].Added || !result.Addresses[0].Client.Blocked || result.Addresses[0].Client.ID != existing.ID {
		t.Fatalf("existing range not reported correctly: %+v", result)
	}
	if added == nil || !result.Addresses[1].Added || !reflect.DeepEqual(added.IPs, []string{"2001:db8::7"}) {
		t.Fatalf("missing address not registered: %+v", result)
	}
	after, _ := w.p.DB.Client(existing.ID)
	if !reflect.DeepEqual(before, after) {
		t.Fatalf("existing settings or usage changed: before %+v, after %+v", before, after)
	}
	result, added, err = w.registerMyIPs(ips, "admin")
	if err != nil || added != nil || result.Addresses[0].Added || result.Addresses[1].Added {
		t.Fatalf("repeat registration changed clients: %+v, %v", result, err)
	}
}

func TestRegisterMyIPsConcurrent(t *testing.T) {
	w := newMyIPTestServer(t)
	ips := []netip.Addr{netip.MustParseAddr("198.51.100.7"), netip.MustParseAddr("2001:db8::7")}
	var additions atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 24; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			result, added, err := w.registerMyIPs(ips, "admin")
			if err != nil {
				t.Error(err)
				return
			}
			if len(result.Addresses) != 2 {
				t.Errorf("incomplete result: %+v", result)
			}
			if added != nil {
				additions.Add(1)
			}
		}()
	}
	wg.Wait()
	clients, err := w.p.DB.Clients()
	if err != nil || len(clients) != 1 || additions.Load() != 1 {
		t.Fatalf("concurrent calls created duplicates: clients=%v additions=%d err=%v", clients, additions.Load(), err)
	}
	c := clients[0]
	if !reflect.DeepEqual(c.IPs, []string{"198.51.100.7", "2001:db8::7"}) || !c.Enabled || !c.AllGroups || c.LimitGB != 50 || c.SpeedMbps != 2 || c.Reset != "month" || c.Expires != "" {
		t.Fatalf("unexpected new client: %+v", c)
	}
}

func TestFetchMyIPAuthenticationAndDuplicateResponse(t *testing.T) {
	w := newMyIPTestServer(t)
	if err := w.p.DB.SetAdmin("admin", "test-password"); err != nil {
		t.Fatal(err)
	}
	a, _ := w.p.DB.FirstAdmin()
	token, err := w.p.DB.NewSession(a.ID, "198.51.100.7", 3600)
	if err != nil {
		t.Fatal(err)
	}
	c := &store.Client{Name: "Existing", Enabled: false, IPs: []string{"198.51.100.7/32"}, Reset: "never"}
	if err := w.p.DB.SaveClient(c); err != nil {
		t.Fatal(err)
	}
	api := w.api()
	for _, tc := range []struct {
		name, body    string
		session, csrf bool
		status        int
	}{
		{"unauthenticated", "{}", false, true, http.StatusUnauthorized},
		{"missing CSRF header", "{}", true, false, http.StatusForbidden},
		{"malformed body", "{", true, true, http.StatusBadRequest},
		{"invalid IP", `{"ips":["bad"]}`, true, true, http.StatusBadRequest},
		{"existing address", `{"ips":["198.51.100.7"]}`, true, true, http.StatusOK},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodPost, "/api/v1/clients/my-ip", strings.NewReader(tc.body))
			r.RemoteAddr = "127.0.0.1:1234"
			if tc.session {
				r.AddCookie(&http.Cookie{Name: sessionCookie, Value: token})
			}
			if tc.csrf {
				r.Header.Set("X-DNS-UI", "1")
			}
			rw := httptest.NewRecorder()
			api.ServeHTTP(rw, r)
			if rw.Code != tc.status {
				t.Fatalf("got %d: %s, want %d", rw.Code, rw.Body.String(), tc.status)
			}
			if tc.status == http.StatusOK {
				var result myIPResult
				if err := json.Unmarshal(rw.Body.Bytes(), &result); err != nil {
					t.Fatal(err)
				}
				if len(result.Addresses) != 1 || result.Addresses[0].Added || result.Addresses[0].Client.ID != c.ID || !result.Addresses[0].Client.Blocked {
					t.Fatalf("unexpected duplicate response: %+v", result)
				}
			}
		})
	}
	clients, err := w.p.DB.Clients()
	if err != nil || len(clients) != 1 {
		t.Fatalf("requests unexpectedly changed clients: %v, %v", clients, err)
	}
}

func TestFetchMyIPRegistersLivePolicy(t *testing.T) {
	w := newMyIPLiveTestServer(t)
	if err := w.p.DB.SetAdmin("admin", "test-password"); err != nil {
		t.Fatal(err)
	}
	api := w.api()
	login := httptest.NewRequest(http.MethodPost, "/api/v1/login", strings.NewReader("{\"username\":\"admin\",\"password\":\"test-password\"}"))
	loggedIn := httptest.NewRecorder()
	api.ServeHTTP(loggedIn, login)
	if loggedIn.Code != http.StatusOK || len(loggedIn.Result().Cookies()) != 1 {
		t.Fatalf("sign-in failed: %d %s", loggedIn.Code, loggedIn.Body.String())
	}
	var version int64
	for i := 0; i < 2; i++ {
		r := httptest.NewRequest(http.MethodPost, "/api/v1/clients/my-ip", strings.NewReader("{\"ips\":[\"198.51.100.7\",\"2001:db8::7\"]}"))
		r.RemoteAddr = "127.0.0.1:1234"
		r.Header.Set("X-DNS-UI", "1")
		r.AddCookie(loggedIn.Result().Cookies()[0])
		rw := httptest.NewRecorder()
		api.ServeHTTP(rw, r)
		if rw.Code != http.StatusOK {
			t.Fatalf("registration failed: %d %s", rw.Code, rw.Body.String())
		}
		var result myIPResult
		if err := json.Unmarshal(rw.Body.Bytes(), &result); err != nil {
			t.Fatal(err)
		}
		if len(result.Addresses) != 2 || result.Addresses[0].Added != (i == 0) || result.Addresses[1].Added != (i == 0) {
			t.Fatalf("unexpected registration result: %+v", result)
		}
		for _, address := range result.Addresses {
			client, allowed := w.p.DNS.Policy().Client(netip.MustParseAddr(address.IP))
			if !allowed || client == nil || client.ID != address.Client.ID {
				t.Fatalf("%s was saved but is missing from live whitelist policy", address.IP)
			}
		}
		if i == 0 {
			version = w.p.cfgVer.Load()
			if version == 0 {
				t.Fatal("registration did not rebuild policy")
			}
		} else if w.p.cfgVer.Load() != version {
			t.Fatal("a duplicate registration needlessly rebuilt policy")
		}
	}
}
