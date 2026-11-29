// Package openapi holds the copies of the files of constellation-contracts
// that the service reads at run time: the OpenAPI file, for the
// x-required-scopes values of the operations, the permission manifest of
// the identity service and the event type registration of the identity service.
package openapi

import "embed"

// Spec is the OpenAPI file of constellation-contracts.
//
//go:embed Constellation.Identity.openapi.yaml
var Spec []byte

// Files holds the permission manifest of the identity service as
// identity-manifest.json, and its event type registration as
// identity.event-types.json.
//
//go:embed identity-manifest.json identity.event-types.json
var Files embed.FS

// IdentityEventTypesPath is the path of the event type registration in Files.
const IdentityEventTypesPath = "identity.event-types.json"

// IdentityManifestPath is the path of the manifest in Files.
const IdentityManifestPath = "identity-manifest.json"
