package orchestrator

import (
	"google.golang.org/protobuf/proto"

	agentv1 "github.com/pidginhost/ph-panel-agent/gen/proto/agent/v1"
)

type StateDiff struct {
	ToCreate  []*agentv1.Tenant
	ToUpdate  []*agentv1.Tenant
	ToDelete  []*agentv1.Tenant
	ToSuspend []*agentv1.Tenant
	ToResume  []*agentv1.Tenant
}

func ComputeDiff(current, desired *agentv1.DesiredState) *StateDiff {
	return computeDiff(current, desired, nil)
}

func computeDiff(current, desired *agentv1.DesiredState, retry map[string]bool) *StateDiff {
	diff := &StateDiff{}

	currentByID := make(map[string]*agentv1.Tenant)
	if current != nil {
		for _, t := range current.Tenants {
			currentByID[t.Id] = t
		}
	}

	desiredByID := make(map[string]*agentv1.Tenant)
	for _, t := range desired.Tenants {
		desiredByID[t.Id] = t
	}

	for _, dt := range desired.Tenants {
		ct, exists := currentByID[dt.Id]
		if !exists {
			diff.ToCreate = append(diff.ToCreate, dt)
			continue
		}

		switch {
		case ct.Status == "active" && dt.Status == "suspended":
			diff.ToSuspend = append(diff.ToSuspend, dt)
		// Empty status also means active. Provision cannot unlock a suspended account.
		case ct.Status == "suspended" && (dt.Status == "active" || dt.Status == ""):
			diff.ToResume = append(diff.ToResume, dt)
		case retry[dt.Id] || tenantChanged(ct, dt):
			diff.ToUpdate = append(diff.ToUpdate, dt)
		}
	}

	for _, ct := range current.GetTenants() {
		if _, exists := desiredByID[ct.Id]; !exists {
			diff.ToDelete = append(diff.ToDelete, ct)
		}
	}

	return diff
}

// tenantChanged uses proto.Equal on secret-stripped copies for comprehensive comparison.
func tenantChanged(current, desired *agentv1.Tenant) bool {
	cStripped := proto.Clone(current).(*agentv1.Tenant)
	dStripped := proto.Clone(desired).(*agentv1.Tenant)
	stripTenantSecrets(cStripped)
	stripTenantSecrets(dStripped)
	return !proto.Equal(cStripped, dStripped)
}

func stripTenantSecrets(t *agentv1.Tenant) {
	for _, db := range t.GetDatabases() {
		db.Password = digestSecretString(db.Password)
	}
	for _, user := range t.GetDatabaseUsers() {
		user.Password = digestSecretString(user.Password)
	}
	for _, d := range t.GetDomains() {
		if d.GetSsl() != nil {
			d.Ssl.CustomKey = digestSecretBytes(d.Ssl.CustomKey)
		}
	}
}
