package main

import (
	"io"
	"testing"
	"time"
)

func TestResourceFlags(t *testing.T) {
	for _, memory := range []uint64{0, 1 << 30, 8 << 30} {
		r := resourceFlags(newFlagSet("run", io.Discard), memory)
		if r.workers != "auto" || r.shutdown != 2*time.Minute || r.reload != 15*time.Second {
			t.Fatalf("%d: %+v", memory, r)
		}
	}
	fs := newFlagSet("run", io.Discard)
	r := resourceFlags(fs, 432<<20)
	if r.workers != "1" || r.shutdown != 30*time.Second || r.interval < r.shutdown || r.reload != time.Minute ||
		r.imageWorkers != 1 || r.mdWorkers != 1 || r.imageMemoryMB != 96 || r.mdMemoryMB != 64 {
		t.Fatalf("low memory: %+v", r)
	}
	t.Setenv("EDGEWEIR_WORKER_PROCESSES", "2")
	t.Setenv("EDGEWEIR_MARKDOWN_MEMORY_MB", "128")
	if ok, _ := parse(fs, []string{"--worker-processes=auto", "--stream-shutdown-timeout=0", "--image-workers=0",
		"--markdown-workers=3", "--image-memory-mb=256", "--reload-timeout=90s"}); !ok {
		t.Fatal("parse failed")
	}
	if r.workers != "auto" || r.shutdown != 0 || r.imageWorkers != 0 || r.mdWorkers != 3 ||
		r.imageMemoryMB != 256 || r.mdMemoryMB != 128 || r.reload != 90*time.Second {
		t.Fatalf("overrides: %+v", r)
	}
}
