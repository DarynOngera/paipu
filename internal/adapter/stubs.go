package adapter

import (
	"time"

	"securitypipeline/internal/registry"
	"securitypipeline/internal/tool"
)

// Stub definitions catalog tools that are part of the framework's toolset but
// not yet implemented. Their Run is nil, so the executor records an honest
// "skipped: not implemented" row instead of pretending they ran. They still
// show up in --list-tools and --dry-run.

// FeroxbusterDefinition describes the feroxbuster tool.
func FeroxbusterDefinition() tool.Definition {
	return tool.Definition{
		Name:        "feroxbuster",
		Description: "recursive content discovery",
		Spec: &registry.Tool{Name: "feroxbuster", Binary: "feroxbuster", Category: "http",
			Purpose: "recursive content discovery", Profiles: []string{registry.ProfileStandard, registry.ProfileDeep},
			Risk: "medium", Active: true, Timeout: 20 * time.Minute, VersionArgs: []string{"--version"}},
		Stage: tool.StageContent, Order: 1, Fanout: tool.FanoutPerURL, NeedsWeb: true,
		Active: true, NeedsWordlist: true, DependsOn: []string{"httpx"},
	}
}

// FfufDefinition describes the ffuf tool.
func FfufDefinition() tool.Definition {
	return tool.Definition{
		Name:        "ffuf",
		Description: "fuzzing and content discovery",
		Spec: &registry.Tool{Name: "ffuf", Binary: "ffuf", Category: "http",
			Purpose: "fuzzing and content discovery", Profiles: []string{registry.ProfileDeep},
			Risk: "medium", Active: true, Timeout: 20 * time.Minute, VersionArgs: []string{"-V"}},
		Stage: tool.StageContent, Order: 2, Fanout: tool.FanoutPerURL, NeedsWeb: true,
		Active: true, NeedsWordlist: true, DependsOn: []string{"httpx"},
	}
}

// ArjunDefinition describes the arjun tool.
func ArjunDefinition() tool.Definition {
	return tool.Definition{
		Name:        "arjun",
		Description: "HTTP parameter discovery",
		Spec: &registry.Tool{Name: "arjun", Binary: "arjun", Category: "param",
			Purpose: "HTTP parameter discovery", Profiles: []string{registry.ProfileDeep},
			Risk: "medium", Active: true, Timeout: 15 * time.Minute, VersionArgs: []string{"--version"}},
		Stage: tool.StageParam, Order: 0, Fanout: tool.FanoutPerURL, NeedsWeb: true,
		Active: true, DependsOn: []string{"httpx"},
	}
}

// ParamspiderDefinition describes the paramspider tool.
func ParamspiderDefinition() tool.Definition {
	return tool.Definition{
		Name:        "paramspider",
		Description: "URL parameter spidering",
		Spec: &registry.Tool{Name: "paramspider", Binary: "paramspider", Category: "param",
			Purpose: "URL parameter spidering", Profiles: []string{registry.ProfileDeep},
			Risk: "medium", Active: true, Timeout: 15 * time.Minute, VersionArgs: []string{"--version"}},
		Stage: tool.StageParam, Order: 1, Fanout: tool.FanoutPerURL, NeedsWeb: true,
		Active: true, DependsOn: []string{"httpx"},
	}
}

// TrivyDefinition describes the trivy tool. It scans local containers and
// filesystems, so it only applies to local targets in the deep profile.
func TrivyDefinition() tool.Definition {
	return tool.Definition{
		Name:        "trivy",
		Description: "container and filesystem vulnerability scanning",
		Spec: &registry.Tool{Name: "trivy", Binary: "trivy", Category: "container",
			Purpose: "container and filesystem vulnerability scanning", Profiles: []string{registry.ProfileDeep},
			Risk: "low", Timeout: 30 * time.Minute, VersionArgs: []string{"--version"}},
		Stage: tool.StageIaC, Order: 0, Fanout: tool.FanoutSingle, LocalOnly: true,
	}
}

// CheckovDefinition describes the checkov tool. It scans local IaC
// directories, so it only applies to local targets in the deep profile.
func CheckovDefinition() tool.Definition {
	return tool.Definition{
		Name:        "checkov",
		Description: "IaC misconfiguration scanning",
		Spec: &registry.Tool{Name: "checkov", Binary: "checkov", Category: "iac",
			Purpose: "IaC misconfiguration scanning", Profiles: []string{registry.ProfileDeep},
			Risk: "low", Timeout: 20 * time.Minute, VersionArgs: []string{"--version"}},
		Stage: tool.StageIaC, Order: 1, Fanout: tool.FanoutSingle, LocalOnly: true,
	}
}

// TerrascanDefinition describes the terrascan tool. It scans local IaC
// directories, so it only applies to local targets in the deep profile.
func TerrascanDefinition() tool.Definition {
	return tool.Definition{
		Name:        "terrascan",
		Description: "IaC misconfiguration scanning",
		Spec: &registry.Tool{Name: "terrascan", Binary: "terrascan", Category: "iac",
			Purpose: "IaC misconfiguration scanning", Profiles: []string{registry.ProfileDeep},
			Risk: "low", Timeout: 20 * time.Minute, VersionArgs: []string{"version"}},
		Stage: tool.StageIaC, Order: 2, Fanout: tool.FanoutSingle, LocalOnly: true,
	}
}
