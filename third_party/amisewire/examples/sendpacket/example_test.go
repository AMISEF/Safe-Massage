// Project: AmiseWire
// Author:  AMISEF
// Company: AMISEF STUDIO
// License: Apache-2.0 — Copyright 2026 AMISEF STUDIO
// Modified for the AmiseWire distribution; binary wire format unchanged.

package sendpacket_test

import (
	"fmt"

	"github.com/AMISEF/amisewire"
	"github.com/AMISEF/amisewire/examples/sendpacket"
)

// Example_generated shows the fully generated, reflection-free path: no
// field-name string appears anywhere in Marshal/UnmarshalBinID, only the
// Go consts bingen emitted.
func Example_generated() {
	pkt := &sendpacket.SendPacket{
		Mailbox: []byte("A1"),
		Message: []byte("hello wire"),
		Time:    1234,
	}

	body, err := amisewire.MarshalFastID(pkt)
	if err != nil {
		panic(err)
	}
	framed := amisewire.WrapPacket(sendpacket.RelaySchema.ID, body, 0)

	// ... send framed over the wire ...

	_, _, schemaID, _, recvBody, _, err := amisewire.UnwrapPacket(framed)
	if err != nil {
		panic(err)
	}
	if schemaID != sendpacket.RelaySchema.ID {
		panic("unexpected schema id")
	}

	var got sendpacket.SendPacket
	if err := amisewire.UnmarshalFastID(recvBody, &got); err != nil {
		panic(err)
	}

	fmt.Printf("%s: %s (t=%d)\n", got.Mailbox, got.Message, got.Time)
	// Output: A1: hello wire (t=1234)
}

// Example_nameBased shows the name-based path (Encoder/Decode + Schema),
// useful for ad-hoc tooling, debugging, or packet types you haven't
// wired a generated struct for yet.
func Example_nameBased() {
	enc := amisewire.NewEncoder(sendpacket.RelaySchema)
	enc.Add("mailbox", []byte("B2"))
	enc.Add("message", []byte("ad-hoc"))
	if _, err := enc.AddUint64("time", 99); err != nil {
		panic(err)
	}
	payload, err := enc.Bytes()
	if err != nil {
		panic(err)
	}

	fields, err := amisewire.Decode(sendpacket.RelaySchema, payload)
	if err != nil {
		panic(err)
	}
	for _, f := range fields {
		if f.Name == "mailbox" || f.Name == "message" {
			fmt.Printf("%s=%s\n", f.Name, f.Data)
		}
	}
	// Output:
	// mailbox=B2
	// message=ad-hoc
}
