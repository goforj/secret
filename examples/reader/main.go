// Command reader adapts application-owned secret retrieval without provider dependencies.
package main

import (
	"context"
	"errors"
	"fmt"
	"os"

	"goforj.dev/secret"
)

// main reports any unexpected result from the example.
func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

// run classifies a missing name without printing any secret values.
func run() error {
	// snippet:start
	reader := secret.Func(func(ctx context.Context, name string) (string, error) {
		if name != "DATABASE_PASSWORD" {
			return "", secret.ErrNotFound
		}
		return "public-example-password", nil
	})

	ctx := context.Background()
	if _, err := reader.Get(ctx, "DATABASE_PASSWORD"); err != nil {
		return err
	}
	fmt.Println("credential loaded")
	// Output: credential loaded

	if _, err := reader.Get(ctx, "UNKNOWN"); !errors.Is(err, secret.ErrNotFound) {
		return errors.New("expected ErrNotFound for an unknown name")
	}
	fmt.Println("unknown name rejected")
	// Output: unknown name rejected
	return nil
	// snippet:end
}
