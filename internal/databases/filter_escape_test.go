package databases

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	agentv1 "github.com/pidginhost/ph-panel-agent/gen/proto/agent/v1"
)

func TestTypedFiltersEscapeBackslashes(t *testing.T) {
	for _, tc := range []struct{ engine, value, want string }{
		{"mariadb", `x\`, "`a` = 'x\\\\'"},
		{"mariadb", `\' OR 1=1 -- `, "`a` = '\\\\'' OR 1=1 -- '"},
		{"mysql", `it's`, "`a` = 'it''s'"},
		{"postgresql", `C:\x'`, `"a" = 'C:\x'''`},
	} {
		sql, err := typedFiltersSQL(&agentv1.Database{Engine: tc.engine}, []*agentv1.DatabaseColumnFilter{{Column: "a", Operator: "=", Value: tc.value}})
		require.NoError(t, err)
		assert.Equal(t, tc.want, sql)
	}
}
