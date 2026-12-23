package main

import (
	"context"
	"os"
	"os/signal"
	"syscall"

	"github.com/desonglll/ipa-signer/internal/cli"
	"github.com/desonglll/ipa-signer/internal/service"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	container := service.NewDefaultContainer()
	os.Exit(cli.Execute(ctx, container))
}
