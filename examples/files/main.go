// Command files reads mounted credentials without trimming their bytes or printing their values.
package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"

	"goforj.dev/secret/driver/filesecret"
)

// main reports failures after the example has released its resources.
func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

// run keeps the mounted files available until the reader finishes.
func run() error {
	directory, err := os.MkdirTemp("", "secret-example-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(directory)
	// These public fixtures stand in for Docker or Kubernetes mounted secrets.
	if err := os.WriteFile(filepath.Join(directory, "database-username"), []byte("public-example-user"), 0600); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(directory, "database-password"), []byte("public-example-password\n"), 0600); err != nil {
		return err
	}
	// snippet:start
	root, err := os.OpenRoot(directory)
	if err != nil {
		return err
	}
	defer root.Close()

	reader, err := filesecret.New(root, map[string]string{
		"DATABASE_USERNAME": "database-username",
		"DATABASE_PASSWORD": "database-password",
	})
	if err != nil {
		return err
	}

	ctx := context.Background()
	username, err := reader.Get(ctx, "DATABASE_USERNAME")
	if err != nil {
		return err
	}
	password, err := reader.Get(ctx, "DATABASE_PASSWORD")
	if err != nil {
		return err
	}
	// Pass both values directly to your database client. Keep them out of logs.
	_, _ = username, password
	fmt.Println("database credentials loaded")
	// Output: database credentials loaded
	return nil
	// snippet:end
}
