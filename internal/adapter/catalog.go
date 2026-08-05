package adapter

import (
	"context"

	"securitypipeline/internal/registry"
	"securitypipeline/internal/tool"
)

// Definitions returns the full catalog of tool definitions. Each adapter file
// contributes one entry; unimplemented tools contribute a definition with a
// nil Run so they stay visible in --list-tools/--dry-run and are honestly
// recorded as skipped during execution.
func Definitions() []tool.Definition {
	return []tool.Definition{
		NmapDefinition(),
		RustscanDefinition(),
		MasscanDefinition(),
		SubfinderDefinition(),
		AmassDefinition(),
		HttpxDefinition(),
		KatanaDefinition(),
		GobusterDefinition(),
		FeroxbusterDefinition(),
		FfufDefinition(),
		NucleiDefinition(),
		NiktoDefinition(),
		ArjunDefinition(),
		ParamspiderDefinition(),
		TrivyDefinition(),
		CheckovDefinition(),
		TerrascanDefinition(),
		WhatWebDefinition(),
		SQLMapDefinition(),
		HydraDefinition(),
		MedusaDefinition(),
		MsfDefinition(),
	}
}

// NewRegistry builds a registry from the catalog and probes it for local
// availability.
func NewRegistry(ctx context.Context) *registry.Registry {
	specs := make([]*registry.Tool, 0, len(Definitions()))
	for _, d := range Definitions() {
		if d.Spec != nil {
			specs = append(specs, d.Spec)
		}
	}
	r := registry.FromSpecs(specs)
	r.Probe(ctx)
	return r
}
