package main

import (
	"os"

	"github.com/9uiLe/verlock/internal/cli"
)

func main() {
	os.Exit(cli.Main(os.Args[1:], os.Stdout, os.Stderr))
}
