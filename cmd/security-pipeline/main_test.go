package main

import "testing"

func TestIntrusiveGate(t *testing.T) {
	cases := []struct {
		name       string
		enable     bool
		authorized bool
		wantErr    bool
	}{
		{name: "neither", enable: false, authorized: false, wantErr: false},
		{name: "authorized only", enable: false, authorized: true, wantErr: false},
		{name: "enable only", enable: true, authorized: false, wantErr: true},
		{name: "both", enable: true, authorized: true, wantErr: false},
	}
	for _, c := range cases {
		err := intrusiveGate(c.enable, c.authorized)
		if (err != nil) != c.wantErr {
			t.Fatalf("%s: intrusiveGate(%v,%v) err = %v, wantErr = %v", c.name, c.enable, c.authorized, err, c.wantErr)
		}
	}
}
