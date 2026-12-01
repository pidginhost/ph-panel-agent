package runtime

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/encoding/prototext"
	"google.golang.org/protobuf/types/descriptorpb"
)

// nsjail parses its config as protobuf text format. Run each escaped value
// through a text-format parser (a repeated string field of a descriptor
// message stands in for nsjail's envar) and require the exact bytes back, so
// no value can terminate its string early or smuggle in another field.
func TestEscapeProtoTextRoundTrips(t *testing.T) {
	for _, value := range []string{
		"APP_ENV=production",
		`DB_DSN=mysql://u:p=ss@h/db?x="1"\y`,
		`TRAILING=\`,
		`QUOTE_END=abc"`,
		"TAB=a\tb",
		"BELL=\a\x1b\x7f",
		"UNICODE=café ☃",
		`INJECT=x" envar: "LD_PRELOAD=/tmp/evil.so`,
	} {
		t.Run(value, func(t *testing.T) {
			var msg descriptorpb.FileDescriptorProto
			require.NoError(t, prototext.Unmarshal([]byte(`dependency: "`+escapeProtoText(value)+`"`), &msg))
			require.Len(t, msg.GetDependency(), 1)
			assert.Equal(t, value, msg.GetDependency()[0])
		})
	}
}
