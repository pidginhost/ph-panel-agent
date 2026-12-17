package ssl

import "testing"

// UseStaticWebroots points static challenge directories at base until the
// test ends.
func UseStaticWebroots(t *testing.T, base string) { useStaticWebroots(t, base) }
