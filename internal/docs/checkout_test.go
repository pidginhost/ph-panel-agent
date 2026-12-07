package docs

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestContributorCheckoutMatchesPanelWorkspace(t *testing.T) {
	lines := strings.Split(readDoc(t, repoRootPath(t, "CONTRIBUTING.md")), "\n")
	for _, command := range []string{
		"git clone https://" + repositoryModulePath + ".git phpanel-server-agent",
		"cd phpanel-server-agent",
	} {
		assert.Contains(t, lines, command)
	}
}
