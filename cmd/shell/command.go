// Project: Safe Massage
// Author:  AMISEF
// Company: AMISEF STUDIO
// License: Apache-2.0 — Copyright 2026 AMISEF STUDIO

package shell

import (
	"github.com/AMISEF/safe-massage/core"
	"github.com/AMISEF/safe-massage/internal/config"
	"github.com/spf13/cobra"
)

func Register(parent *cobra.Command, engine *core.Engine) {
	cfg := config.Load()
	parent.AddCommand(&cobra.Command{
		Use:   "shell",
		Short: "Start Safe Massage interactive shell",
		Run: func(cmd *cobra.Command, args []string) {
			RunGUI(engine, cfg)
		},
	})
}
