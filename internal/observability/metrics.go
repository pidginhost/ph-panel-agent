package observability

import (
	agentv1 "github.com/pidginhost/phpanel-server-agent/gen/proto/agent/v1"
)

// AlertProvider supplies alerts to include in reports.
type AlertProvider func() []*agentv1.Alert
