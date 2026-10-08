// Project: Safe Massage
// Author: AMISEF / AMISEF STUDIO
// License: Apache-2.0

// wasm-runner executes Rust's wasm32-wasip1 test binaries without a native
// C linker or an externally installed WebAssembly runtime.
package main

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"os"

	"github.com/tetratelabs/wazero"
	"github.com/tetratelabs/wazero/imports/wasi_snapshot_preview1"
	"github.com/tetratelabs/wazero/sys"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: wasm-runner test.wasm [test args]")
		os.Exit(2)
	}
	code, err := os.ReadFile(os.Args[1])
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	ctx := context.Background()
	r := wazero.NewRuntime(ctx)
	defer r.Close(ctx)
	if _, err = wasi_snapshot_preview1.Instantiate(ctx, r); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	_, err = r.InstantiateWithConfig(ctx, code, wazero.NewModuleConfig().
		WithArgs(os.Args[1:]...).WithStdout(os.Stdout).WithStderr(os.Stderr).WithRandSource(rand.Reader))
	if err != nil {
		var exitErr *sys.ExitError
		if errors.As(err, &exitErr) {
			os.Exit(int(exitErr.ExitCode()))
		}
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
