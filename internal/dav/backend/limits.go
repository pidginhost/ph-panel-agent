package backend

import (
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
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
	// responseBytesPerProp covers one property of one listed object.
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
	tenant *tenantState
	used   int64
	// perObject is the response size of one listed object without its data.
	perObject int64
	// metadataOnly is set when the response cannot contain object data, so
	// listings skip decoding and any size of calendar can be synchronized.
	metadataOnly bool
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
	r.used += n
	if r.tenant.readBytes.Add(n) <= maxTenantReadBytes {
		return nil
	}
	if r.used <= maxTenantReadBytes {
		return webdav.NewHTTPError(http.StatusServiceUnavailable, errors.New("dav/backend: too many large requests for this account, try again"))
	}
	return webdav.NewHTTPError(http.StatusInsufficientStorage, errors.New("dav/backend: too much data for one request, ask for fewer objects"))
}

func (r *request) chargeObject() error {
	if r == nil {
		return nil
	}
	return r.charge(r.perObject)
}

func (r *request) decodeCalendar(body []byte) (*ical.Calendar, error) {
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
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, limit))
		if err != nil {
			var tooLarge *http.MaxBytesError
			if errors.As(err, &tooLarge) {
				http.Error(w, "request body too large", http.StatusRequestEntityTooLarge)
				return
			}
			http.Error(w, "could not read request body", http.StatusBadRequest)
			return
		}
		req := &request{tenant: b.tenant(id)}
		defer func() { req.tenant.readBytes.Add(-req.used) }()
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
			elements, data, err := inspectXML(body)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			req.perObject = responseBytesPerProp * int64(8+elements)
			req.metadataOnly = r.Method == "PROPFIND" && len(body) > 0 && !data
		}
		r = r.WithContext(context.WithValue(r.Context(), ctxRequestKey{}, req))
		r.Body = io.NopCloser(bytes.NewReader(body))
		next.ServeHTTP(w, r)
	})
}

// inspectXML counts the elements of a request body, leaving out the hrefs a
// multiget lists, and reports whether the answer may contain object data.
// The handler reports malformed XML; it stops at the same token.
func inspectXML(body []byte) (elements int, data bool, err error) {
	dec := xml.NewDecoder(bytes.NewReader(body))
	depth, dataElements := 0, 0
	for tok, err := dec.RawToken(); err == nil; tok, err = dec.RawToken() {
		switch tok := tok.(type) {
		case xml.StartElement:
			depth++
			switch tok.Name.Local {
			case "href":
				if depth == 2 {
					continue
				}
			case "calendar-data", "address-data":
				dataElements++
				data = true
			case "allprop":
				data = true
			}
			elements++
			if elements > maxXMLElements || dataElements > 1 {
				return 0, false, errors.New("request asks for too many properties or filters")
			}
		case xml.EndElement:
			depth--
		}
	}
	return elements, data, nil
}

// nextContentLine returns the first content line of body, unfolded as the
// decoders do, and what follows it.
func nextContentLine(body []byte) (line, rest []byte) {
	line, rest, _ = bytes.Cut(body, []byte("\n"))
	line = bytes.TrimSuffix(line, []byte("\r"))
	for folded := false; len(rest) > 0 && (rest[0] == ' ' || rest[0] == '\t'); folded = true {
		if !folded {
			line = bytes.Clone(line) // appending must not write into body
		}
		var more []byte
		more, rest, _ = bytes.Cut(rest[1:], []byte("\n"))
		line = append(line, bytes.TrimSuffix(more, []byte("\r"))...)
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
		line, body = nextContentLine(body)
		end := bytes.IndexAny(line, ";:")
		if end < 0 {
			continue
		}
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
		values, lineWork := icalParams(line[end:])
		if work += lineWork; work > maxParamWork {
			return 0, fmt.Errorf("%w: property parameters too long", errResourceContent)
		}
		cost += decodedBytesPerItem * int64(1+values)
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
// rebuilds a line for each parameter it encodes. Its parser can take text
// after the first colon for parameters, so the whole line counts.
func checkVCard(body []byte) (cost int64, err error) {
	cost = decodedBytesPerByte * int64(len(body))
	var work int64
	for len(body) > 0 {
		var line []byte
		line, body = nextContentLine(body)
		items := int64(bytes.Count(line, []byte(";")) + bytes.Count(line, []byte(",")))
		if end := bytes.IndexAny(line, ";:"); end >= 0 && line[end] == ';' {
			if work += items * int64(len(line)); work > maxParamWork {
				return 0, fmt.Errorf("%w: too many property parameters", errResourceContent)
			}
		}
		cost += decodedBytesPerItem * (1 + items)
	}
	return objectCost(cost, work)
}
