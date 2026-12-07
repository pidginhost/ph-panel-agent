package main

import (
	"os"

	"github.com/pidginhost/ph-panel-agent/internal/agenttools/maildirunblock"
)

func main() {
	os.Exit(maildirunblock.Run(os.Args[1:], os.Stdout, os.Stderr))
}
