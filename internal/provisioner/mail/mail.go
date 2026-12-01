package mail

import (
	"context"

	"github.com/pidginhost/phpanel-server-agent/internal/provisioner"
)

// MailProvisioner extends Provisioner with mailbox-level operations.
type MailProvisioner interface {
	provisioner.Provisioner
	CreateMailbox(ctx context.Context, email provisioner.EmailInfo) error
	DeleteMailbox(ctx context.Context, address string) error
}
