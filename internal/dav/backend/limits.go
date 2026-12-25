package backend

import (
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"

	"github.com/emersion/go-ical"
	"github.com/emersion/go-vcard"
	"github.com/emersion/go-webdav"
)

// go-webdav, go-ical and go-vcard recurse per nesting level, copy parameters
// quadratically and hold a whole listing decoded in memory. They run inside
// the root agent on content a mailbox user or tenant controls, and Go cannot
// recover from a stack overflow or running out of memory. Everything here
// therefore runs on the raw bytes, before those packages see them.
const (
	// maxXMLBodyBytes matches the cap the webmail panel puts on the bodies
	// it forwards; a multiget lists one href per object.
	maxXMLBodyBytes = 256 << 10
	// maxXMLElements bounds the elements of a request other than the hrefs
	// of a multiget, and with them the nesting. Each property is answered
	// for every listed object, and each filter is run on it.
	maxXMLElements = 256
	// maxXMLNameBytes bounds a name or namespace, which the answer repeats
	// for every listed object.
	maxXMLNameBytes = 256
	// maxICalDepth leaves room above VCALENDAR, VEVENT, VALARM.
	maxICalDepth = 16
	// maxParamWork bounds the bytes parameter decoding copies per object,
	// which grows with the square of a value: one 64 KiB value, enough for
	// the HTML description some clients store in ALTREP.
	maxParamWork = 64 << 10 * 64 << 10

	// maxTenantReadBytes bounds the estimated memory of all calendar and
	// contact requests a tenant has in flight.
	maxTenantReadBytes = 512 << 20
	// decodedBytesPerByte covers an object's text held decoded and encoded.
	decodedBytesPerByte = 4
	// decodedBytesPerItem covers the structs of a content line or parameter.
	decodedBytesPerItem = 200
	// responseBytesPerProp covers one property of one listed object, with
	// names of usual length.
	responseBytesPerProp = 256
	// paramWorkPerByte prices parameter decoding in the same budget, so a
	// listing cannot burn CPU on many objects that each stay in bounds.
	paramWorkPerByte = 256
)

// errResourceContent marks an object the decoders cannot process in bounded
// time and stack.
var errResourceContent = errors.New("resource content exceeds the supported limits")

type ctxRequestKey struct{}

// request accounts one DAV request against its tenant. A nil request, as in
// the migration imports, which handle one object at a time, is not charged.
type request struct {
	tenant       *tenantState
	used         int64
	refused      error
	readReserved bool
	// perObject is the response size of one listed object without its data.
	perObject int64
	// metadataOnly is set when the response cannot contain object data, so
	// listings skip decoding and any size of calendar can be synchronized.
	metadataOnly bool
	// go-webdav does not forward these headers on deletes.
	ifMatch, ifNoneMatch webdav.ConditionalMatch
}

func requestFrom(ctx context.Context) *request {
	r, _ := ctx.Value(ctxRequestKey{}).(*request)
	return r
}

// charge reserves n bytes until the request ends. Exceeding the limit is an
// HTTP error: leaving objects out would look like deletions to a client.
func (r *request) charge(n int64) error {
	if r == nil {
		return nil
	}
	if r.refused != nil {
		return r.refused
	}
	switch {
	case n > maxTenantReadBytes-r.used:
		r.refused = webdav.NewHTTPError(http.StatusInsufficientStorage, errors.New("dav/backend: too much data for one request, ask for fewer objects"))
	case r.tenant.readBytes.Add(n) > maxTenantReadBytes:
		r.tenant.readBytes.Add(-n)
		r.refused = webdav.NewHTTPError(http.StatusServiceUnavailable, errors.New("dav/backend: too many large requests for this account, try again"))
	default:
		r.used += n
	}
	return r.refused
}

func (r *request) reserveRead() error {
	if r == nil {
		return nil
	}
	// Reserve scratch space once, before reading any file. Metadata
	// listings reuse it as each object is discarded.
	if !r.readReserved {
		if err := r.charge(decodedBytesPerByte * maxResourceBytes); err != nil {
			return err
		}
		r.readReserved = true
	}
	return nil
}

func (r *request) chargeObject() error {
	if r == nil {
		return nil
	}
	if err := r.reserveRead(); err != nil {
		return err
	}
	return r.charge(r.perObject)
}

// chargeRead charges an object before it is checked and keeps the charge when
// it is refused, since one multiget can name the same object many times. A
// metadata listing reads each object once and does not keep it.
func (r *request) chargeRead(body []byte) error {
	if r == nil || r.metadataOnly {
		return nil
	}
	return r.charge(int64(len(body)))
}

func (r *request) decodeCalendar(body []byte) (*ical.Calendar, error) {
	if err := r.chargeRead(body); err != nil {
		return nil, err
	}
	cost, err := checkICalendar(body)
	if err != nil {
		return nil, err
	}
	if r != nil && r.metadataOnly {
		return nil, nil
	}
	if err := r.charge(cost); err != nil {
		return nil, err
	}
	return ical.NewDecoder(bytes.NewReader(body)).Decode()
}

func (r *request) decodeCard(body []byte) (vcard.Card, error) {
	if err := r.chargeRead(body); err != nil {
		return nil, err
	}
	cost, err := checkVCard(body)
	if err != nil {
		return nil, err
	}
	if r != nil && r.metadataOnly {
		return nil, nil
	}
	if err := r.charge(cost); err != nil {
		return nil, err
	}
	return vcard.NewDecoder(bytes.NewReader(body)).Decode()
}

// LimitRequests wraps a CalDAV or CardDAV handler over b: it bounds the
// request body and what the handler may load while answering it. The request
// context must carry the tenant (ContextWithAuth).
func (b *Backend) LimitRequests(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id, err := AuthFromContext(r.Context())
		if err != nil {
			http.Error(w, "Unauthorized", http.StatusUnauthorized)
			return
		}
		limit := int64(maxXMLBodyBytes)
		if r.Method == http.MethodPut {
			limit = maxResourceBytes
		}
		if r.Body == nil { // a request that did not come through a server
			r.Body = http.NoBody
		}
		req := &request{tenant: b.tenant(id)}
		r = r.WithContext(context.WithValue(r.Context(), ctxRequestKey{}, req))
		if r.Method == http.MethodPut || r.Method == http.MethodDelete {
			// go-webdav reads only the first header field on PUT. An empty
			// condition cannot safely be treated as an absent condition.
			for _, name := range []string{"If-Match", "If-None-Match"} {
				fields := r.Header.Values(name)
				if len(fields) == 0 {
					continue
				}
				value := strings.Trim(strings.Join(fields, ","), " \t")
				if value == "" {
					http.Error(w, "empty "+name+" header", http.StatusBadRequest)
					return
				}
				if value != fields[0] {
					r.Header = r.Header.Clone()
					r.Header.Set(name, value)
				}
			}
			req.ifMatch = webdav.ConditionalMatch(r.Header.Get("If-Match"))
			req.ifNoneMatch = webdav.ConditionalMatch(r.Header.Get("If-None-Match"))
		}
		defer func() { req.tenant.readBytes.Add(-req.used) }()
		// Reserve before buffering. A chunked body has no known size and
		// may take all of the limit.
		size := r.ContentLength
		if size > limit {
			http.Error(w, "request body too large", http.StatusRequestEntityTooLarge)
			return
		}
		if size < 0 {
			size = limit
		}
		if err := req.charge(decodedBytesPerByte * size); err != nil {
			http.Error(w, err.Error(), http.StatusServiceUnavailable)
			return
		}
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, size))
		if err != nil {
			var tooLarge *http.MaxBytesError
			if errors.As(err, &tooLarge) {
				http.Error(w, "request body too large", http.StatusRequestEntityTooLarge)
				return
			}
			http.Error(w, "could not read request body", http.StatusBadRequest)
			return
		}
		if r.ContentLength >= 0 && int64(len(body)) != r.ContentLength {
			http.Error(w, "incomplete request body", http.StatusBadRequest)
			return
		}
		if r.Method == http.MethodPut {
			check := checkICalendar
			if strings.HasPrefix(r.URL.Path, AddressbookPrefix+"/") {
				check = checkVCard
			}
			cost, err := check(body)
			if err != nil {
				http.Error(w, err.Error(), http.StatusRequestEntityTooLarge)
				return
			}
			if err := req.charge(cost); err != nil {
				http.Error(w, "account is busy, try again", http.StatusServiceUnavailable)
				return
			}
		} else {
			elements, nameBytes, data, err := inspectXML(body)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			req.perObject = responseBytesPerProp*int64(8+elements) + decodedBytesPerByte*int64(nameBytes)
			req.metadataOnly = r.Method == "PROPFIND" && len(body) > 0 && !data
		}
		r.Body = io.NopCloser(bytes.NewReader(body))
		next.ServeHTTP(w, r)
	})
}

// inspectXML counts the elements of a request body, leaving out the hrefs a
// multiget lists, and the bytes their names and namespaces take in the
// answer, and reports whether that may contain object data. Use the same
// namespace resolution and nesting checks as the handler.
func inspectXML(body []byte) (elements, nameBytes int, data bool, err error) {
	dec := xml.NewDecoder(bytes.NewReader(body))
	depth, dataElements := 0, 0
	multiget := false
	for {
		token, err := dec.Token()
		if errors.Is(err, io.EOF) {
			return elements, nameBytes, data, nil
		}
		if err != nil {
			return 0, 0, false, errors.New("malformed XML request")
		}
		switch tok := token.(type) {
		case xml.StartElement:
			depth++
			if depth == 1 {
				multiget = tok.Name.Local == "calendar-multiget" || tok.Name.Local == "addressbook-multiget"
			}
			if len(tok.Name.Space) > maxXMLNameBytes || len(tok.Name.Local) > maxXMLNameBytes {
				return 0, 0, false, errors.New("request uses a name or namespace that is too long")
			}
			for _, attr := range tok.Attr {
				if len(attr.Name.Local) > maxXMLNameBytes || len(attr.Name.Space) > maxXMLNameBytes ||
					(attr.Name.Space == "xmlns" || attr.Name.Local == "xmlns" || attr.Name.Local == "name") && len(attr.Value) > maxXMLNameBytes {
					return 0, 0, false, errors.New("request uses an attribute name or namespace that is too long")
				}
			}
			switch tok.Name.Local {
			case "href":
				if multiget && depth == 2 && tok.Name.Space == "DAV:" {
					continue
				}
			case "calendar-data", "address-data":
				dataElements++
				data = true
			case "allprop":
				data = true
			}
			elements++
			nameBytes += len(tok.Name.Local) + len(tok.Name.Space)
			if elements > maxXMLElements || dataElements > 1 {
				return 0, 0, false, errors.New("request asks for too many properties or filters")
			}
		case xml.EndElement:
			depth--
		}
	}
}

// nextContentLine returns the first content line of body, unfolded as the
// decoders do, and what follows it.
func nextContentLine(body []byte, card bool) (line, rest []byte) {
	physical := func(body []byte) ([]byte, []byte) {
		line, rest, newline := bytes.Cut(body, []byte("\n"))
		// go-vcard trims all trailing CRs. go-ical uses bufio.ReadLine,
		// which removes only the CR immediately before LF.
		if card {
			line = bytes.TrimRight(line, "\r")
		} else if newline {
			line = bytes.TrimSuffix(line, []byte("\r"))
		}
		return line, rest
	}
	line, rest = physical(body)
	for folded := false; len(rest) > 0 && (rest[0] == ' ' || rest[0] == '\t'); folded = true {
		if !folded {
			line = bytes.Clone(line) // appending must not write into body
		}
		var more []byte
		more, rest = physical(rest[1:])
		line = append(line, more...)
	}
	return line, rest
}

// checkICalendar refuses a body that would overflow the stack or take
// quadratic time in go-ical, and estimates what decoding it costs.
func checkICalendar(body []byte) (cost int64, err error) {
	cost = decodedBytesPerByte * int64(len(body))
	var work int64
	for depth := 0; len(body) > 0; {
		var line []byte
		line, body = nextContentLine(body, false)
		end := bytes.IndexAny(line, ";:")
		if end < 0 {
			continue
		}
		// go-ical decodes the parameters of every line, BEGIN and END too.
		values, lineWork := icalParams(line[end:])
		if work += lineWork; work > maxParamWork {
			return 0, fmt.Errorf("%w: property parameters too long", errResourceContent)
		}
		cost += decodedBytesPerItem * int64(1+values)
		// ToUpper as in go-ical, which folds some non-ASCII letters too.
		switch strings.ToUpper(string(line[:end])) {
		case "BEGIN":
			if depth++; depth > maxICalDepth {
				return 0, fmt.Errorf("%w: components nested too deeply", errResourceContent)
			}
		case "END":
			if depth--; depth <= 0 {
				return objectCost(cost, work)
			}
		}
	}
	return objectCost(cost, work)
}

// objectCost refuses an object that no request could ever load.
func objectCost(cost, work int64) (int64, error) {
	if cost += work / paramWorkPerByte; cost > maxTenantReadBytes {
		return 0, fmt.Errorf("%w: too many properties", errResourceContent)
	}
	return cost, nil
}

// icalParams splits the parameters at the start of s exactly as go-ical does
// and returns the number of values and the sum of their squared lengths. A
// malformed line stops where go-ical fails.
func icalParams(s []byte) (values int, work int64) {
	for len(s) > 0 && s[0] == ';' {
		_, value, ok := bytes.Cut(s, []byte("="))
		if !ok {
			return values, work
		}
		s = value
		for {
			end := bytes.IndexAny(s, `";,:`)
			if end == 0 && s[0] == '"' {
				s = s[1:]
				end = bytes.IndexByte(s, '"')
			}
			values++
			if end < 0 {
				return values, work + int64(len(s))*int64(len(s))
			}
			work += int64(end) * int64(end)
			if s = s[end:]; s[0] == '"' {
				s = s[1:]
			}
			if len(s) == 0 || s[0] != ',' {
				break
			}
			s = s[1:]
		}
	}
	return values, work
}

// checkVCard is checkICalendar for vCards, which do not nest. go-vcard
// repeats the parameter name for each value it encodes, and copies the line
// so far for each of them.
func checkVCard(body []byte) (cost int64, err error) {
	cost = decodedBytesPerByte * int64(len(body))
	var work int64
	for len(body) > 0 {
		var line []byte
		line, body = nextContentLine(body, true)
		cost += decodedBytesPerItem
		end := bytes.IndexAny(line, ";:")
		if end < 0 || line[end] != ';' {
			continue
		}
		values, size := vcardParams(string(line[end+1:]))
		// Each appended parameter also copies the group and property name.
		// Check before multiplying: a single name can be repeated many times.
		lineSize := int64(end) + size
		if values > 0 && lineSize > (maxParamWork-work)/values {
			return 0, fmt.Errorf("%w: too many property parameters", errResourceContent)
		}
		work += values * lineSize
		cost += decodedBytesPerItem*values + decodedBytesPerByte*size
	}
	return objectCost(cost, work)
}

// vcardParams splits the parameters at the start of s exactly as go-vcard
// does, which can take text after the first colon for parameters. It returns
// the number of values, or more, and the bytes they take encoded.
func vcardParams(s string) (values, size int64) {
	for len(s) > 0 {
		i := strings.IndexAny(s, "=;:")
		if i < 0 {
			break
		}
		if s[i] == ';' {
			s = s[i+1:]
			continue
		}
		name := int64(i)
		s = s[i+1:]
		var end int
		n := int64(1)
		if len(s) > 0 && s[0] == '"' {
			// Like go-vcard, unquote before splitting on commas. Counting
			// every escape as a separator rejects valid multi-line labels.
			tail := s[1:]
			for len(tail) > 0 && tail[0] != '"' {
				ch, _, rest, err := strconv.UnquoteChar(tail, '"')
				if err != nil {
					// go-vcard discards the malformed property.
					return values, size
				}
				if ch == ',' {
					n++
				}
				tail = rest
			}
			end = min(len(s)-len(tail)+1, len(s))
		} else {
			end = strings.IndexAny(s, ";:")
			if end < 0 {
				end = len(s)
			}
			n += int64(strings.Count(s[:end], ","))
		}
		values += n
		size += n*(name+2) + int64(end)
		if end == len(s) || s[end] != ';' {
			break
		}
		s = s[end+1:]
	}
	return values, size
}
