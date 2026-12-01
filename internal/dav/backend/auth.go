// Package backend implements the go-webdav CalDAV + CardDAV Backend
// interfaces over the per-tenant file store in
// `/home/<tenant>/.dav/`. The Backend is constructed once per agent
// instance; per-request tenant resolution rides on the request
// context, stamped by the auth middleware before the request reaches
// go-webdav.
package backend

import (
	"context"
	"errors"

	"github.com/pidginhost/phpanel-server-agent/internal/state"
)

// ctxAuthKey is the context key carrying the authenticated tenant
// identity. Defined as an unexported type so callers cannot collide.
type ctxAuthKey struct{}

// ErrAuthMissing is returned when a backend method is invoked without
// an auth-stamped context. Callers should always go through the
// auth middleware before reaching the backend.
var ErrAuthMissing = errors.New("dav/backend: request is not authenticated")

// ContextWithAuth stamps the resolved tenant identity onto ctx so
// the Backend methods can read it without a separate lookup. The
// listener's auth bridge calls this before invoking go-webdav.
func ContextWithAuth(ctx context.Context, id state.TenantIdentity) context.Context {
	return context.WithValue(ctx, ctxAuthKey{}, id)
}

// AuthFromContext returns the stamped identity, or ErrAuthMissing
// when the context never went through the auth bridge.
func AuthFromContext(ctx context.Context) (state.TenantIdentity, error) {
	v := ctx.Value(ctxAuthKey{})
	if v == nil {
		return state.TenantIdentity{}, ErrAuthMissing
	}
	id, ok := v.(state.TenantIdentity)
	if !ok || id.TenantID == "" {
		return state.TenantIdentity{}, ErrAuthMissing
	}
	return id, nil
}
