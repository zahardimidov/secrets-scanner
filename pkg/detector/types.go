package detector

type Detector interface {
	Keywords() []string
	Detect(data []byte) []Match
	Type() string
}

type Match struct {
	Value  string
	Offset int
}

type Registry struct {
	detectors []Detector
}

func NewRegistry() *Registry {
	return &Registry{
		detectors: make([]Detector, 0),
	}
}

func (r *Registry) Register(d Detector) {
	r.detectors = append(r.detectors, d)
}

func (r *Registry) All() []Detector {
	return r.detectors
}

func DefaultRegistry() *Registry {
	r := NewRegistry()
	for _, d := range DefaultDetectors() {
		r.Register(d)
	}
	return r
}
