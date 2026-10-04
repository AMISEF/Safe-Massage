// Project: Safe Massage
// Author:  AMISEF
// Company: AMISEF STUDIO
// License: Apache-2.0 — Copyright 2026 AMISEF STUDIO

// Package transport wires the runtime transport manager CLI into Safe Massage.
// It is CLI-only: external transports need no GUI face and no rebuild.
package transport

import (
	"github.com/AMISEF/safe-massage/core"
	"github.com/AMISEF/safe-massage/internal/config"
	"github.com/AMISEF/safe-massage/internal/registry"
	"github.com/spf13/cobra"
)

func init() {
	registry.Register(registry.Entry{
		CLI:       &transportCLITransport{},
		MenuOrder: 90,
	})
}

type transportCLITransport struct{}

func (t *transportCLITransport) RegisterCLI(parent *cobra.Command, engine *core.Engine, cfg config.Config) {
	Register(parent, engine, cfg)
}
