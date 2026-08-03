package service

import "fmt"

// WebTarget is a live HTTP service confirmed by probing.
type WebTarget struct {
	URL    string   `json:"url"`
	Scheme string   `json:"scheme"`
	Host   string   `json:"host"`
	Port   int      `json:"port,omitempty"`
	Status int      `json:"status_code,omitempty"`
	Title  string   `json:"title,omitempty"`
	Tech   []string `json:"tech,omitempty"`
	Source string   `json:"source,omitempty"`
}

// String returns a short label for the target.
func (w WebTarget) String() string {
	return w.URL
}

// Key returns a stable deduplication identifier for the target.
func (w WebTarget) Key() string {
	return fmt.Sprintf("%s|%s|%d", w.Scheme, w.Host, w.Port)
}
