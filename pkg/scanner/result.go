package scanner

type Result struct {
	File    string  `json:"file"`
	Line    int     `json:"line"`
	Type    string  `json:"type"`
	Secret  string  `json:"secret"`
	Entropy float64 `json:"entropy"` // Shannon entropy in bits
}
