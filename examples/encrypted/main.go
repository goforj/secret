// Command encrypted stores a secret without writing its plaintext to disk.
package main

import (
	"context"
	"crypto/rand"
	"fmt"
	"log"
	"os"

	"github.com/goforj/secret/driver/filesecret"
)

// main reports failures after the example has released its resources.
func main() {
	if err := run(); err != nil {
		log.Fatal(err)
	}
}

// run uses a temporary key and directory solely for this disposable example.
func run() error {
	directory, err := os.MkdirTemp("", "secret-encrypted-example-")
	if err != nil {
		return fmt.Errorf("create temporary directory: %w", err)
	}
	defer os.RemoveAll(directory)
	// Real applications load a persistent key from a separate key manager.
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return fmt.Errorf("generate encryption key: %w", err)
	}
	// snippet:start
	root, err := os.OpenRoot(directory)
	if err != nil {
		return fmt.Errorf("open secret directory: %w", err)
	}
	defer root.Close()

	store, err := filesecret.NewStore(root, key, map[string]string{
		"DATABASE_PASSWORD": "database-password.enc",
	})
	if err != nil {
		return fmt.Errorf("create encrypted store: %w", err)
	}
	ctx := context.Background()
	if err := store.Set(ctx, "DATABASE_PASSWORD", "public-example-password"); err != nil {
		return fmt.Errorf("store credential: %w", err)
	}
	password, err := store.Get(ctx, "DATABASE_PASSWORD")
	if err != nil {
		return fmt.Errorf("load credential: %w", err)
	}
	// Pass password to your database client instead of logging it.
	_ = password
	fmt.Println("credential loaded")
	// Output: credential loaded

	if err := store.Delete(ctx, "DATABASE_PASSWORD"); err != nil {
		return fmt.Errorf("delete credential: %w", err)
	}
	fmt.Println("credential deleted")
	// Output: credential deleted
	return nil
	// snippet:end
}
