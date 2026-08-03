// Package service parses scan output into a structured inventory of exposed
// services and classifies them for downstream pipeline stages.
package service

import (
	"encoding/xml"
	"fmt"
	"strings"
)

// Service is one exposed port/service discovered by a network scan.
type Service struct {
	Port     int    `json:"port"`
	Protocol string `json:"protocol"`
	State    string `json:"state"`
	Name     string `json:"name"`
	Product  string `json:"product"`
	Version  string `json:"version"`
	Tunnel   string `json:"tunnel,omitempty"`
	Extra    string `json:"extra,omitempty"`
}

// Inventory is the normalized result of a network discovery stage.
type Inventory struct {
	Host     string    `json:"host"`
	Services []Service `json:"services"`
}

// HTTP returns the services that are HTTP-related.
func (inv *Inventory) HTTP() []Service {
	out := []Service{}
	for _, s := range inv.Services {
		if ClassifyHTTP(s) {
			out = append(out, s)
		}
	}
	return out
}

// HasHTTP reports whether any HTTP service was found.
func (inv *Inventory) HasHTTP() bool { return len(inv.HTTP()) > 0 }

// HTTPEndpoints returns host:port strings for web tooling. Port 80 is left
// bare to stay httpx-friendly; all others carry an explicit port.
func (inv *Inventory) HTTPEndpoints() []string {
	out := []string{}
	for _, s := range inv.HTTP() {
		out = append(out, endpoint(inv.Host, s.Port))
	}
	return out
}

func endpoint(host string, port int) string {
	if port == 80 {
		return host
	}
	return fmt.Sprintf("%s:%d", host, port)
}

// ClassifyHTTP reports whether s is an HTTP-family service.
func ClassifyHTTP(s Service) bool {
	if s.Protocol != "tcp" {
		return false
	}
	name := strings.ToLower(s.Name)
	if s.Tunnel == "ssl" && (name == "" || name == "ssl" || name == "http") {
		return true
	}
	switch name {
	case "http", "https", "http-alt", "http-proxy", "http-mgmt", "http-wmap", "appserv-http":
		return true
	}
	return strings.Contains(name, "http")
}

// ClassifySSH reports whether s is an SSH service.
func ClassifySSH(s Service) bool {
	return s.Protocol == "tcp" && strings.ToLower(s.Name) == "ssh"
}

// ClassifyPostgres reports whether s is a PostgreSQL service.
func ClassifyPostgres(s Service) bool {
	name := strings.ToLower(s.Name)
	return strings.Contains(name, "postgres")
}

// ClassifyWebServer reports whether s looks like a plain web-server service.
func ClassifyWebServer(s Service) bool {
	name := strings.ToLower(s.Product)
	return strings.Contains(name, "nginx") || strings.Contains(name, "apache") ||
		strings.Contains(name, "iis") || strings.Contains(name, "werkzeug") ||
		strings.Contains(name, "uvicorn") || strings.Contains(name, "gunicorn") ||
		strings.Contains(name, "jetty")
}

// ---------- Nmap XML parsing ----------

type nmapRun struct {
	Hosts []nmapHost `xml:"host"`
}

type nmapHost struct {
	Addresses []struct {
		Addr string `xml:"addr,attr"`
		Type string `xml:"addrtype,attr"`
	} `xml:"address"`
	Ports struct {
		Ports []nmapPort `xml:"port"`
	} `xml:"ports"`
}

type nmapPort struct {
	PortID   int    `xml:"portid,attr"`
	Protocol string `xml:"protocol,attr"`
	State    struct {
		State string `xml:"state,attr"`
	} `xml:"state"`
	Service struct {
		Name      string `xml:"name,attr"`
		Product   string `xml:"product,attr"`
		Version   string `xml:"version,attr"`
		ExtraInfo string `xml:"extrainfo,attr"`
		Tunnel    string `xml:"tunnel,attr"`
	} `xml:"service"`
}

// ParseNmapXML parses `nmap -oX -` output into an Inventory. It returns an
// error on structurally invalid XML so callers can record a failed stage.
func ParseNmapXML(data []byte) (*Inventory, error) {
	var run nmapRun
	if err := xml.Unmarshal(data, &run); err != nil {
		return nil, fmt.Errorf("invalid nmap xml: %v", err)
	}
	if len(run.Hosts) == 0 {
		return &Inventory{}, nil
	}
	host := run.Hosts[0]
	inv := &Inventory{Services: []Service{}}
	for _, a := range host.Addresses {
		if a.Type == "ipv4" || a.Type == "ipv6" {
			inv.Host = a.Addr
			break
		}
	}
	for _, p := range host.Ports.Ports {
		inv.Services = append(inv.Services, Service{
			Port:     p.PortID,
			Protocol: p.Protocol,
			State:    p.State.State,
			Name:     p.Service.Name,
			Product:  p.Service.Product,
			Version:  p.Service.Version,
			Tunnel:   p.Service.Tunnel,
			Extra:    p.Service.ExtraInfo,
		})
	}
	return inv, nil
}

// ParseNmapOutput is an alias accepting a string, for convenience in tests
// and adapters.
func ParseNmapOutput(data string) (*Inventory, error) {
	return ParseNmapXML([]byte(data))
}
