package docs

import (
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestStatusDocListsAllAgentProtoServices(t *testing.T) {
	root := repoRoot(t)
	status := readDoc(t, filepath.Join(root, "docs", "STATUS.md"))
	grpcServices := readDoc(t, filepath.Join(root, "docs", "book", "src", "grpc-services.md"))

	for _, service := range protoServiceNames(t, root) {
		t.Run(service, func(t *testing.T) {
			assert.Contains(t, status, "| "+service+" |")
			assert.Contains(t, grpcServices, "### "+service)
		})
	}
}

func TestAgentsDocListsExactAgentProtoServices(t *testing.T) {
	root := repoRoot(t)
	agents := readDoc(t, filepath.Join(root, "AGENTS.md"))

	for _, service := range protoServiceNames(t, root) {
		t.Run(service, func(t *testing.T) {
			assert.Contains(t, agents, service)
		})
	}
}

func TestStatusDocServiceSummariesCoverShippedRPCs(t *testing.T) {
	status := readDoc(t, filepath.Join(repoRoot(t), "docs", "STATUS.md"))

	for service, terms := range map[string][]string{
		"ProvisioningService": {
			"SyncStateStream",
			"SetFleetConfig",
			"SetRuntimes",
			"SetBackupConfig",
			"InitRepo",
		},
		"FileService": {
			"Stat",
			"Mkdir",
			"DirectoryUsage",
		},
		"DatabaseService": {
			"ListAccessibleDatabases",
			"GetTableData",
			"ListSlowQueries",
			"ExportDatabaseCredential",
			"CreateMigratedDatabase",
			"ImportMigratedDatabase",
		},
		"AppInstallerService": {
			"InstallApp",
			"InstallAppStatus",
			"UninstallApp",
		},
		"DNSService": {
			"ApplyDNSCluster",
			"DNSClusterResult",
		},
		"MailService": {
			"GetMailboxUsage",
			"CleanupMailbox",
		},
		"AgentWebmailImportService": {
			"CreateAddressBook",
			"PutContact",
			"AppendRecipientHistory",
			"CreateCalendar",
			"PutEvent",
			"ImportUploadBlob",
			"ImportDraft",
		},
	} {
		t.Run(service, func(t *testing.T) {
			row := markdownTableRow(t, status, service)
			for _, term := range terms {
				assert.Contains(t, row, term)
			}
		})
	}
}

func TestGrpcServicesReferenceListsAgentProtoRPCs(t *testing.T) {
	root := repoRoot(t)
	grpcServices := readDoc(t, filepath.Join(root, "docs", "book", "src", "grpc-services.md"))

	for service, rpcs := range protoServiceRPCs(t, root) {
		t.Run(service, func(t *testing.T) {
			section := markdownSection(t, grpcServices, "### "+service, "### ")
			for _, rpc := range rpcs {
				assert.Contains(t, section, "`"+rpc+"`")
			}
		})
	}
}

// Removed RPC names must not be listed as current RPCs again.
func TestDocsOmitRemovedDNSClusterRPCs(t *testing.T) {
	root := repoRoot(t)
	status := readDoc(t, filepath.Join(root, "docs", "STATUS.md"))
	grpcServices := readDoc(t, filepath.Join(root, "docs", "book", "src", "grpc-services.md"))
	clustering := readDoc(t, filepath.Join(root, "docs", "book", "src", "dns-clustering.md"))
	for _, doc := range []struct{ name, body string }{
		{"STATUS.md DNSService row", markdownTableRow(t, status, "DNSService")},
		{"grpc-services.md DNSService", markdownSection(t, grpcServices, "### DNSService", "### ")},
		{"dns-clustering.md gRPC operations", markdownSection(t, clustering, "## gRPC operations", "## ")},
	} {
		for _, rpc := range []string{"ConfigureCluster", "ConfigureZoneRole"} {
			assert.NotContains(t, doc.body, "| `"+rpc+"` |", doc.name)
			assert.NotContains(t, doc.body, rpc+",", doc.name)
		}
	}
	for _, rpc := range []string{"ApplyDNSCluster", "DNSClusterResult", "ZoneHealth", "PromoteZone"} {
		assert.Contains(t, markdownSection(t, clustering, "## gRPC operations", "## "), "`"+rpc+"`")
	}
}

func TestDocsProvisionerOrderMatchesOrchestrator(t *testing.T) {
	root := repoRoot(t)
	order := orchestratorProvisionOrder(t, root)
	commaOrder := strings.Join(order, ", ")
	arrowOrder := strings.Join(order, " \u2192 ")

	for _, tc := range []struct {
		name string
		path string
		want string
	}{
		{name: "status", path: filepath.Join(root, "docs", "STATUS.md"), want: commaOrder},
		{name: "agents", path: filepath.Join(root, "AGENTS.md"), want: arrowOrder},
		{name: "architecture", path: filepath.Join(root, "docs", "book", "src", "architecture.md"), want: arrowOrder},
		{name: "provisioners", path: filepath.Join(root, "docs", "book", "src", "provisioners.md"), want: arrowOrder},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assert.Contains(t, readDoc(t, tc.path), tc.want)
		})
	}
}

func TestDocsTeardownOrderMatchesOrchestrator(t *testing.T) {
	root := repoRoot(t)
	provision := orchestratorProvisionOrder(t, root)
	teardown := orchestratorOrder(t, root, "teardownOrder")
	assert.ElementsMatch(t, provision, teardown, "teardown must run every provisioner exactly once")
	assert.Contains(t, readDoc(t, filepath.Join(root, "docs", "book", "src", "provisioners.md")),
		strings.Join(teardown, " \u2192 "))
}

func TestStatusDocQualifiesRuntimeIsolationMode(t *testing.T) {
	status := readDoc(t, filepath.Join(repoRoot(t), "docs", "STATUS.md"))
	normalizedStatus := strings.Join(strings.Fields(status), " ")

	assert.Contains(t, status, "`runtimes.require_nsjail: true`")
	assert.Contains(t, normalizedStatus, "direct launcher fallback")
}

// A known gap is listed in STATUS.md next to the test that pins it, so the
// entry and the test change together when the gap closes. A closed gap names
// the regression test that keeps it closed.
func TestStatusDocListsPinnedGaps(t *testing.T) {
	status := readDoc(t, filepath.Join(repoRoot(t), "docs", "STATUS.md"))
	assert.NotContains(t, status, "TestKnownGapTenantCanRedirectItsBackendSocket")
	assert.Contains(t, status, "TestTenantCannotRedirectItsBackendSocket")
}

func readDoc(t *testing.T, path string) string {
	t.Helper()

	body, err := os.ReadFile(path)
	require.NoError(t, err)
	return string(body)
}

func protoServiceNames(t *testing.T, root string) []string {
	t.Helper()

	seen := make(map[string]bool)
	for service := range protoServiceRPCs(t, root) {
		seen[service] = true
	}

	services := make([]string, 0, len(seen))
	for service := range seen {
		services = append(services, service)
	}
	sort.Strings(services)
	require.NotEmpty(t, services)
	return services
}

func protoServiceRPCs(t *testing.T, root string) map[string][]string {
	t.Helper()

	paths, err := filepath.Glob(filepath.Join(root, "api", "proto", "agent", "v1", "*.proto"))
	require.NoError(t, err)

	serviceRE := regexp.MustCompile(`(?ms)^\s*service\s+([A-Za-z0-9_]+)\s+\{(.*?)^\}`)
	rpcRE := regexp.MustCompile(`(?m)^\s*rpc\s+([A-Za-z0-9_]+)\s*\(`)
	services := make(map[string][]string)
	for _, path := range paths {
		body := readDoc(t, path)
		for _, serviceMatch := range serviceRE.FindAllStringSubmatch(body, -1) {
			var rpcs []string
			for _, rpcMatch := range rpcRE.FindAllStringSubmatch(serviceMatch[2], -1) {
				rpcs = append(rpcs, rpcMatch[1])
			}
			sort.Strings(rpcs)
			services[serviceMatch[1]] = rpcs
		}
	}
	require.NotEmpty(t, services)
	return services
}

func markdownTableRow(t *testing.T, body, firstCell string) string {
	t.Helper()

	prefix := "| " + firstCell + " |"
	for _, line := range strings.Split(body, "\n") {
		if strings.HasPrefix(line, prefix) {
			return line
		}
	}
	t.Fatalf("markdown table row for %q not found", firstCell)
	return ""
}

func orchestratorProvisionOrder(t *testing.T, root string) []string {
	t.Helper()
	return orchestratorOrder(t, root, "provisionOrder")
}

func orchestratorOrder(t *testing.T, root, variable string) []string {
	t.Helper()

	body := readDoc(t, filepath.Join(root, "internal", "orchestrator", "orchestrator.go"))
	orderRE := regexp.MustCompile(`var ` + variable + ` = \[\]string\{([^}]+)\}`)
	match := orderRE.FindStringSubmatch(body)
	require.Len(t, match, 2)

	var order []string
	for _, raw := range strings.Split(match[1], ",") {
		name := strings.Trim(strings.TrimSpace(raw), `"`)
		if name != "" {
			order = append(order, name)
		}
	}
	require.NotEmpty(t, order)
	return order
}
