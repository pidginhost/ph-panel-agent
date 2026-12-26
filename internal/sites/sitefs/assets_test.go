package sitefs

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

// TestHashedAssetMatchesNginx, in package nginx, compares it with the rule.
func TestHashedAsset(t *testing.T) {
	assert.True(t, HashedAsset(hashedJS))
	assert.True(t, HashedAsset("_astro/x.css"))
	assert.False(t, HashedAsset("assets/app.js"))
	assert.False(t, HashedAsset("a.css"))
}
