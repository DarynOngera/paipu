package registry

// Profile identifiers.
const (
	ProfileQuick    = "quick"
	ProfileStandard = "standard"
	ProfileDeep     = "deep"
)

// DefaultProfiles are the supported assessment profiles in execution order
// (display and default selection only; the stage DAG orders actual runs).
var DefaultProfiles = []string{ProfileQuick, ProfileStandard, ProfileDeep}

// FromSpecs builds a registry from tool descriptors. The catalog lives in the
// adapter package (one definition per tool); this keeps the registry a pure
// container and availability prober.
func FromSpecs(specs []*Tool) *Registry {
	r := New()
	for _, t := range specs {
		r.Register(t)
	}
	return r
}
