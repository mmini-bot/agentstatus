// Package shim embeds the Hermes Agent plugin shim and its manifest for the
// sidecar print-shim and install-shim commands.
package shim

import _ "embed"

// ShimSource is the Python plugin shim source.
//
//go:embed agentstatus_shim.py
var ShimSource []byte

// PluginManifest is the Hermes plugin manifest installed next to the shim.
//
//go:embed plugin.yaml
var PluginManifest []byte
