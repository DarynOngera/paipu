package service

import "testing"

func TestParseOpenPortsWithVersions(t *testing.T) {
	xml := `<?xml version="1.0" encoding="UTF-8"?>
<nmaprun>
  <host>
    <status state="up"/>
    <address addr="127.0.0.1" addrtype="ipv4"/>
    <ports>
      <port protocol="tcp" portid="22">
        <state state="open"/>
        <service name="ssh" product="OpenSSH" version="9.6"/>
      </port>
      <port protocol="tcp" portid="8000">
        <state state="open"/>
        <service name="http" product="Uvicorn"/>
      </port>
      <port protocol="tcp" portid="5432">
        <state state="open"/>
        <service name="postgresql" version="16.3"/>
      </port>
    </ports>
  </host>
</nmaprun>`
	inv, err := ParseNmapOutput(xml)
	if err != nil {
		t.Fatal(err)
	}
	if inv.Host != "127.0.0.1" {
		t.Fatalf("host = %q", inv.Host)
	}
	if len(inv.Services) != 3 {
		t.Fatalf("services = %d, want 3", len(inv.Services))
	}
	s := inv.Services[0]
	if s.Port != 22 || s.Name != "ssh" || s.Product != "OpenSSH" || s.Version != "9.6" {
		t.Fatalf("bad service: %+v", s)
	}
	if !inv.HasHTTP() {
		t.Fatal("expected HTTP service")
	}
	if len(inv.HTTPEndpoints()) != 1 || inv.HTTPEndpoints()[0] != "127.0.0.1:8000" {
		t.Fatalf("endpoints = %v", inv.HTTPEndpoints())
	}
}

func TestParseClosedPorts(t *testing.T) {
	xml := `<nmaprun><host>
  <address addr="10.0.0.5" addrtype="ipv4"/>
  <ports>
    <port protocol="tcp" portid="21"><state state="closed"/></port>
    <port protocol="tcp" portid="443"><state state="filtered"/></port>
  </ports>
</host></nmaprun>`
	inv, err := ParseNmapOutput(xml)
	if err != nil {
		t.Fatal(err)
	}
	if inv.HasHTTP() {
		t.Fatal("no open HTTP service expected")
	}
	if len(inv.Services) != 2 || inv.Services[0].State != "closed" {
		t.Fatalf("services = %+v", inv.Services)
	}
}

func TestParseNoHosts(t *testing.T) {
	inv, err := ParseNmapOutput(`<nmaprun></nmaprun>`)
	if err != nil {
		t.Fatal(err)
	}
	if inv.Host != "" || len(inv.Services) != 0 {
		t.Fatalf("expected empty inventory, got %+v", inv)
	}
}

func TestParseMalformed(t *testing.T) {
	if _, err := ParseNmapOutput("this is not xml <"); err == nil {
		t.Fatal("expected error for malformed input")
	}
}

func TestClassification(t *testing.T) {
	cases := []struct {
		s    Service
		http bool
		ssh  bool
		pg   bool
	}{
		{Service{Protocol: "tcp", Name: "http"}, true, false, false},
		{Service{Protocol: "tcp", Name: "https"}, true, false, false},
		{Service{Protocol: "tcp", Name: "ssl", Tunnel: "ssl"}, true, false, false},
		{Service{Protocol: "tcp", Name: "ssh"}, false, true, false},
		{Service{Protocol: "tcp", Name: "postgresql"}, false, false, true},
		{Service{Protocol: "udp", Name: "http"}, false, false, false},
		{Service{Protocol: "tcp", Name: "domain"}, false, false, false},
	}
	for _, c := range cases {
		if got := ClassifyHTTP(c.s); got != c.http {
			t.Errorf("%+v: http = %v, want %v", c.s, got, c.http)
		}
		if got := ClassifySSH(c.s); got != c.ssh {
			t.Errorf("%+v: ssh = %v, want %v", c.s, got, c.ssh)
		}
		if got := ClassifyPostgres(c.s); got != c.pg {
			t.Errorf("%+v: pg = %v, want %v", c.s, got, c.pg)
		}
	}
}

func TestEndpointPort80Bare(t *testing.T) {
	if got := endpoint("example.com", 80); got != "example.com" {
		t.Fatalf("endpoint = %q", got)
	}
	if got := endpoint("example.com", 8080); got != "example.com:8080" {
		t.Fatalf("endpoint = %q", got)
	}
}
