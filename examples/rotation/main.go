// Command rotation migrates encrypted files while keeping previous keys readable.
package main

import (
	"context"
	"crypto/rand"
	"fmt"
	"os"

	"goforj.dev/secret/driver/filesecret"
)

// main reports failures after the example has released its resources.
func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

// run uses disposable keys and prepares an old-key fixture before demonstrating rotation.
func run() error {
	directory, err := os.MkdirTemp("", "secret-rotation-example-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(directory)
	root, err := os.OpenRoot(directory)
	if err != nil {
		return err
	}
	defer root.Close()
	currentKey, previousKey := make([]byte, 32), make([]byte, 32)
	if _, err := rand.Read(currentKey); err != nil {
		return err
	}
	if _, err := rand.Read(previousKey); err != nil {
		return err
	}
	bindings := map[string]string{"DATABASE_PASSWORD": "database-password.enc"}
	old, err := filesecret.NewStore(root, previousKey, bindings)
	if err != nil {
		return err
	}
	if err := old.Set(context.Background(), "DATABASE_PASSWORD", "public-example-password"); err != nil {
		return err
	}
	// snippet:start
	ctx := context.Background()
	store, err := filesecret.NewStoreWithKeys(root, currentKey, bindings, previousKey)
	if err != nil {
		return err
	}
	if _, err := store.Get(ctx, "DATABASE_PASSWORD"); err != nil {
		return err
	}
	fmt.Println("old-key credential readable")
	// Output: old-key credential readable

	if err := store.Rotate(ctx); err != nil {
		return err
	}
	fmt.Println("files rotated")
	// Output: files rotated

	currentOnly, err := filesecret.NewStore(root, currentKey, bindings)
	if err != nil {
		return err
	}
	if _, err := currentOnly.Get(ctx, "DATABASE_PASSWORD"); err != nil {
		return err
	}
	fmt.Println("credential readable without previous key")
	// Output: credential readable without previous key
	return nil
	// snippet:end
}
