// Package bench holds what the Go servers share: the allocation counter
// protocol that run.py speaks over stdin and stdout.
package bench

import (
	"bufio"
	"fmt"
	"os"
	"runtime"
)

// ServeAllocCounts answers each line on stdin with the number of heap
// allocations so far, as "allocs=N", when BENCH_ALLOCS is set. It mirrors
// src/allocs.rs, so run.py can ask the Go servers the same way.
func ServeAllocCounts() {
	if os.Getenv("BENCH_ALLOCS") == "" {
		return
	}
	go func() {
		in := bufio.NewReader(os.Stdin)
		for {
			if _, err := in.ReadString('\n'); err != nil {
				return
			}
			var m runtime.MemStats
			runtime.ReadMemStats(&m)
			fmt.Printf("allocs=%d\n", m.Mallocs)
		}
	}()
}
