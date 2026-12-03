//go:build dnsid_foundry

// Command foundrycreate runs the Go configured foundry.Create facade once and
// prints the outcome for harness/hosted_create.py.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"os"

	dnsid "github.com/dnsid-ai/dnsid-go"
	"github.com/dnsid-ai/dnsid-go/foundry"
)

func main() {
	out := map[string]any{"ok": false}
	identity, err := foundry.Create(context.Background(), os.Args[1])
	if err == nil {
		out = map[string]any{"ok": true, "domain": identity.Domain(), "registryStatus": identity.RegistryStatus(), "state": string(identity.State())}
	} else {
		out["error"] = describe(err)
	}
	_ = json.NewEncoder(os.Stdout).Encode(out)
}

func describe(err error) map[string]any {
	var unsupported *foundry.UnsupportedRegistry
	if errors.As(err, &unsupported) {
		d := describeDetail(unsupported.Detail)
		d["category"] = "UnsupportedRegistry"
		return d
	}
	var detail *foundry.Error
	if errors.As(err, &detail) {
		return describeDetail(detail)
	}
	var argument *dnsid.ArgumentError
	if errors.As(err, &argument) {
		return map[string]any{"category": "ArgumentError", "message": err.Error()}
	}
	return map[string]any{"category": "other", "message": err.Error()}
}

func describeDetail(e *foundry.Error) map[string]any {
	return map[string]any{"category": string(e.Kind), "resumable": e.Resumable, "httpStatus": e.StatusCode, "identityId": e.IdentityID, "domain": e.Domain, "registryStatus": e.RegistryStatus, "message": e.Error()}
}
