package adapter

import (
	"context"
	"encoding/xml"
	"fmt"
	"time"

	"securitypipeline/internal/registry"
	"securitypipeline/internal/runner"
	"securitypipeline/internal/service"
	"securitypipeline/internal/target"
)

// MasscanAdapter performs high-speed port scanning with masscan. It is part
// of the deep profile only and typically requires root or CAP_NET_RAW; when
// the local user lacks privileges the tool result is honestly marked failed.
type MasscanAdapter struct{}

// Name returns the registry tool name.
func (a *MasscanAdapter) Name() string { return "masscan" }

// Available reports whether the binary is present.
func (a *MasscanAdapter) Available(reg *registry.Registry) bool {
	tt := reg.Get("masscan")
	return tt != nil && tt.Present()
}

// Args builds the scan command. All 65535 TCP ports are probed at a bounded
// rate; results are emitted as XML on stdout.
func (a *MasscanAdapter) Args(t *target.Target) []string {
	return []string{"-p-", "--rate", "1000", "-oX", "-", t.NetworkTarget()}
}

// Run executes masscan and returns the result plus any services it found.
func (a *MasscanAdapter) Run(ctx context.Context, r Runner, t *target.Target) (runner.Result, []service.Service, error) {
	args := append([]string{"masscan"}, a.Args(t)...)
	res := r.Run(ctx, runner.Options{Timeout: 20 * time.Minute}, args...)
	services := parseMasscanXML([]byte(res.Stdout))
	if res.NotFound {
		return res, services, ErrToolUnavailable
	}
	if res.TimedOut {
		return res, services, ErrToolTimedOut
	}
	return res, services, nil
}

type masscanRun struct {
	Hosts []struct {
		Addresses []struct {
			Addr string `xml:"addr,attr"`
			Type string `xml:"addrtype,attr"`
		} `xml:"address"`
		Ports struct {
			Ports []struct {
				PortID   int    `xml:"portid,attr"`
				Protocol string `xml:"protocol,attr"`
				State    struct {
					State string `xml:"state,attr"`
				} `xml:"state"`
			} `xml:"port"`
		} `xml:"ports"`
	} `xml:"host"`
}

// parseMasscanXML parses `masscan -oX -` output into open services. Masscan
// does not fingerprint services, so only the port/protocol/state are known.
func parseMasscanXML(data []byte) []service.Service {
	services := []service.Service{}
	var run masscanRun
	if err := xml.Unmarshal(data, &run); err != nil {
		return services
	}
	seen := map[string]bool{}
	for _, h := range run.Hosts {
		for _, p := range h.Ports.Ports {
			if p.State.State != "open" {
				continue
			}
			key := fmt.Sprintf("%s/%d", p.Protocol, p.PortID)
			if seen[key] {
				continue
			}
			seen[key] = true
			services = append(services, service.Service{
				Port:     p.PortID,
				Protocol: p.Protocol,
				State:    p.State.State,
			})
		}
	}
	return services
}
