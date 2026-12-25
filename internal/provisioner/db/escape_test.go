package db_test

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/pidginhost/ph-panel-agent/internal/provisioner/db"
)

func TestEscapeMySQL(t *testing.T) {
	assert.Equal(t, "`simple`", db.QuoteIdentMySQL("simple"))
	assert.Equal(t, "`back``tick`", db.QuoteIdentMySQL("back`tick"))
	assert.Equal(t, "'hello'", db.QuoteValueMySQL("hello"))
	assert.Equal(t, "'it\\'s'", db.QuoteValueMySQL("it's"))
	assert.Equal(t, "'back\\\\slash'", db.QuoteValueMySQL("back\\slash"))
}

// A database-level grant reads _ and % as LIKE wildcards even inside
// backticks, so they and the escape character itself must be escaped.
func TestQuoteGrantDatabaseMySQL(t *testing.T) {
	assert.Equal(t, "`plain`", db.QuoteGrantDatabaseMySQL("plain"))
	assert.Equal(t, "`john\\_\\_wp`", db.QuoteGrantDatabaseMySQL("john__wp"))
	assert.Equal(t, "`100\\%\\\\x`", db.QuoteGrantDatabaseMySQL(`100%\x`))
	assert.Equal(t, "`back``tick\\_`", db.QuoteGrantDatabaseMySQL("back`tick_"))
}

func TestEscapePostgreSQL(t *testing.T) {
	assert.Equal(t, `"simple"`, db.QuoteIdentPG("simple"))
	assert.Equal(t, `"dbl""quote"`, db.QuoteIdentPG(`dbl"quote`))
	assert.Equal(t, "$$hello$$", db.QuoteValuePG("hello"))
	assert.Equal(t, "$q0$has$$dollars$q0$", db.QuoteValuePG("has$$dollars"))
	// Test double collision: value contains both $$ and $q0$
	val := "has$$and$q0$both"
	result := db.QuoteValuePG(val)
	assert.True(t, strings.HasPrefix(result, "$q1$"))
	// A trailing $ would join the closing delimiter.
	assert.Equal(t, "$q0$end$$q0$", db.QuoteValuePG("end$"))
	assert.Equal(t, "$q1$a$$b$q0$q1$", db.QuoteValuePG("a$$b$q0"))
}

func TestValidateDatabaseName(t *testing.T) {
	assert.NoError(t, db.ValidateName("my_database_123"))
	assert.NoError(t, db.ValidateName("A"))
	assert.Error(t, db.ValidateName(""))
	assert.Error(t, db.ValidateName("Robert'; DROP TABLE--"))
	assert.Error(t, db.ValidateName("name with spaces"))
	assert.Error(t, db.ValidateName("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")) // > 64 chars
}
