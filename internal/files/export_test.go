package files

import "bytes"

// FramedUpload encodes body as the complete upload a write worker reads on
// stdin, for tests that drive RunWorker directly.
func FramedUpload(body []byte) []byte {
	var buf bytes.Buffer
	upload := uploadWriter{w: &buf}
	if err := upload.WriteChunk(body); err != nil {
		panic(err)
	}
	if err := upload.Finish(); err != nil {
		panic(err)
	}
	return buf.Bytes()
}
