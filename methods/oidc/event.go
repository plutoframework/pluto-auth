package oidc

import (
	"context"
	"time"
	"unicode/utf8"
)

// EventType names an administrative auth event. Values are stable.
type EventType string

const (
	EventProviderCreated EventType = "oidc.provider.created"
	EventProviderUpdated EventType = "oidc.provider.updated"
	EventProviderDeleted EventType = "oidc.provider.deleted"
	EventSSOPolicy       EventType = "oidc.sso_policy.changed"
)

// Event is a redacted audit record. Actor is the administrator the host
// authorized; Tenant is the tenant key; Resource is the provider record ID
// where one exists; Change names what changed (for example "disabled",
// "secret_rotated" or "sso_required=true"). It never carries secrets, client
// IDs or domains.
type Event struct {
	Type     EventType
	Time     time.Time
	Actor    string
	Tenant   string
	Resource string
	Change   string
}

// EventSink receives events synchronously after the change committed. It must
// be concurrency safe and honor the context. Record cannot fail an operation
// that already committed, so hosts that need durable audit should enqueue to
// their own outbox.
type EventSink interface {
	Record(context.Context, Event)
}

const maxActor = 255

// ValidateActor checks the acting-subject identifier: non-empty, printable
// UTF-8, at most 255 bytes.
func ValidateActor(actor string) error {
	if actor == "" || len(actor) > maxActor || !utf8.ValidString(actor) {
		return ErrActorRequired
	}

	for _, r := range actor {
		if r < 0x20 || r == 0x7f {
			return ErrActorRequired
		}
	}

	return nil
}
