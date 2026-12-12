// Command errors demonstrates reconciliation after a provider may have accepted a write.
package main

import (
	"context"
	"errors"
	"fmt"
	"os"

	"goforj.dev/secret"
)

// uncertainWriter simulates a lost acknowledgement without contacting a provider.
type uncertainWriter struct{}

// Set models a write whose response was lost when its deadline expired.
func (uncertainWriter) Set(context.Context, string, string) error {
	return errors.Join(secret.ErrIndeterminate, context.DeadlineExceeded)
}

// main reports any unexpected result from the example.
func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

// run checks uncertainty first because caller cancellation cannot prove a write did not commit.
func run() error {
	var writer secret.Writer = uncertainWriter{}
	// snippet:start
	err := writer.Set(context.Background(), "DATABASE_PASSWORD", "public-replacement")
	if errors.Is(err, secret.ErrIndeterminate) {
		// Read back or reconcile through provider tooling before attempting another write.
		fmt.Println("check provider state before retrying")
		// Output: check provider state before retrying
	} else if err != nil {
		return err
	}
	fmt.Println("deadline still detectable:", errors.Is(err, context.DeadlineExceeded))
	// Output: deadline still detectable: true
	return nil
	// snippet:end
}
