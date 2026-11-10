// Project: AmiseWire
// Author:  AMISEF
// Company: AMISEF STUDIO
// License: Apache-2.0 — Copyright 2026 AMISEF STUDIO
// Modified for the AmiseWire distribution; binary wire format unchanged.

// Package sendpacket is a worked example of a amisewire packet type. The
// struct below is what you'd hand-write and tag; sendpacket_amisewire.go
// in this same directory is what `bingen -type=SendPacket sendpacket.go`
// generates from it. Both are checked in so you can compare them without
// needing to run the generator yourself.
package sendpacket

import "github.com/AMISEF/amisewire"

// RelaySchema identifies this packet type on the wire (for WrapPacket's
// schemaID) and would be used if you preferred the name-based
// Encoder/Decode path instead of the generated ID-based one.
var RelaySchema = amisewire.MustSchema(3, "mailbox", "message", "time")

//amisewire:schema id=3
type SendPacket struct {
	Mailbox []byte `bin:"1"`
	Message []byte `bin:"2"`
	Time    uint64 `bin:"3"`
}
