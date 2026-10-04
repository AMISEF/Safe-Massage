// Project: Safe Massage
// Author:  AMISEF
// Company: AMISEF STUDIO
// License: Apache-2.0 — Copyright 2026 AMISEF STUDIO

// cmd/root.go
package cmd

import (
	"fmt"

	cmdcontact "github.com/AMISEF/safe-massage/cmd/contacts"
	cmdgui "github.com/AMISEF/safe-massage/cmd/shell"
	_ "github.com/AMISEF/safe-massage/cmd/transports" // triggers all transport init()s
	"github.com/AMISEF/safe-massage/core"
	"github.com/AMISEF/safe-massage/internal/buildinfo"
	"github.com/AMISEF/safe-massage/internal/config"
	"github.com/AMISEF/safe-massage/internal/registry"
	"github.com/joho/godotenv"
	"github.com/spf13/cobra"
)

var rootCmd = &cobra.Command{
	Use:     "safemassage",
	Short:   "Safe Massage CLI",
	Long:    "Safe Massage CLI\n\nAuthor:  " + buildinfo.Author + "\nCompany: " + buildinfo.Company,
	Version: buildinfo.Version,
}

var versionCmd = &cobra.Command{
	Use:   "version",
	Short: "Print the safemassage build version",
	Run: func(cmd *cobra.Command, args []string) {
		fmt.Println(buildinfo.String())
	},
}

func Execute() error {
	// Cobra's default behavior on Windows is to detect when the binary was
	// double-clicked from Explorer and print its own "This is a command
	// line tool..." splash before exiting — this runs *before* rootCmd.Run
	// ever gets a chance to fire. We want double-clicking to fall through
	// to our own shell instead, so disable that built-in splash.
	cobra.MousetrapHelpText = ""
	return rootCmd.Execute()
}

func init() {
	_ = godotenv.Load()

	cfg := config.Load()
	engine := core.NewEngine()

	for _, entry := range registry.CLITransports() {
		entry.CLI.RegisterCLI(rootCmd, engine, cfg)
	}

	cmdgui.Register(rootCmd, engine)

	// Contacts are a global address book (internal/contacts), independent of
	// any client profile, so registering them needs no engine/active client.
	cmdcontact.Register(rootCmd)

	rootCmd.AddCommand(versionCmd)

	// No subcommand given (e.g. the exe was double-clicked from Explorer
	// instead of run via `safemassage shell`) -> just launch the interactive
	// shell instead of printing help and exiting immediately.
	rootCmd.Run = func(cmd *cobra.Command, args []string) {
		cmdgui.RunGUI(engine, cfg)
	}
}
