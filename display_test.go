package main

import (
	"os/exec"
	"testing"
	"time"
)

func TestVirtualDisplay(t *testing.T) {
	if _, err := exec.LookPath("Xvfb"); err != nil {
		t.Skip("Xvfb is not installed")
	}

	if hasDisplay([]string{"HOME=/root"}) {
		t.Fatal("an environment without DISPLAY or WAYLAND_DISPLAY has no display")
	}
	if hasDisplay([]string{"DISPLAY=:9999"}) {
		t.Fatal("a DISPLAY nothing listens on is not a display")
	}

	d, err := startVirtualDisplay()
	if err != nil {
		t.Fatal(err)
	}
	if !hasDisplay([]string{"DISPLAY=" + d}) {
		t.Fatalf("the virtual display %s does not answer", d)
	}

	// a second launcher at the same time gets another one
	d2, err := startVirtualDisplay()
	if err != nil {
		t.Fatal(err)
	}
	if d2 == d {
		t.Fatalf("both launchers got %s", d)
	}

	onExit() // what the launcher does when it ends: Xvfb goes with it
	time.Sleep(500 * time.Millisecond)
	if hasDisplay([]string{"DISPLAY=" + d}) || hasDisplay([]string{"DISPLAY=" + d2}) {
		t.Fatal("Xvfb is still running after onExit")
	}
}
