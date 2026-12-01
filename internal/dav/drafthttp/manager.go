package drafthttp

import (
	"context"
	"errors"

	"github.com/pidginhost/phpanel-server-agent/internal/dav/draftimap"
	"github.com/pidginhost/phpanel-server-agent/internal/state"
)

var _ Manager = (*draftIMAPManager)(nil)

type draftIMAPManager struct {
	manager *draftimap.Manager
}

// NewDraftIMAPManager adapts the concrete draftimap manager to the
// handler's testable Manager interface.
func NewDraftIMAPManager(manager *draftimap.Manager) (Manager, error) {
	if manager == nil {
		return nil, errors.New("drafthttp: draftimap manager is required")
	}
	return &draftIMAPManager{manager: manager}, nil
}

func (m *draftIMAPManager) WrapperFor(ctx context.Context, id state.TenantIdentity) (Wrapper, error) {
	return m.manager.WrapperFor(ctx, id)
}
