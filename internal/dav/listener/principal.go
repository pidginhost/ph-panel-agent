package listener

import (
	"bytes"
	"encoding/xml"
	"errors"
	"io"
	"mime"
	"net/http"
	"strings"

	"github.com/pidginhost/phpanel-server-agent/internal/dav/backend"
)

const maxPrincipalPropFindBodyBytes int64 = 64 << 10

func newPrincipalHandler(b *backend.Backend) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodOptions:
			w.Header().Set("Allow", "OPTIONS, PROPFIND")
			w.Header().Set("DAV", "1, calendar-access, addressbook")
			w.WriteHeader(http.StatusNoContent)
		case "PROPFIND":
			servePrincipalPropFind(w, r, b)
		default:
			w.Header().Set("Allow", "OPTIONS, PROPFIND")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		}
	})
}

func servePrincipalPropFind(w http.ResponseWriter, r *http.Request, b *backend.Backend) {
	if !validatePrincipalPropFind(w, r) {
		return
	}

	principalPath, err := b.CurrentUserPrincipal(r.Context())
	if err != nil {
		writeUnauthorized(w)
		return
	}
	if r.URL.Path != principalPath {
		http.NotFound(w, r)
		return
	}
	calendarHomeSetPath, err := b.CalendarHomeSetPath(r.Context())
	if err != nil {
		writeUnauthorized(w)
		return
	}
	addressBookHomeSetPath, err := b.AddressBookHomeSetPath(r.Context())
	if err != nil {
		writeUnauthorized(w)
		return
	}

	payload, err := xml.Marshal(principalMultiStatus{
		XMLNSDAV:  "DAV:",
		XMLNSCal:  "urn:ietf:params:xml:ns:caldav",
		XMLNSCard: "urn:ietf:params:xml:ns:carddav",
		Response: principalResponse{
			Href: principalPath,
			PropStat: principalPropStat{
				Prop: principalProp{
					CurrentUserPrincipal: principalHref{Href: principalPath},
					CalendarHomeSet:      principalHref{Href: calendarHomeSetPath},
					AddressBookHomeSet:   principalHref{Href: addressBookHomeSetPath},
					ResourceType: principalResourceType{
						Collection: struct{}{},
						Principal:  struct{}{},
					},
				},
				Status: "HTTP/1.1 200 OK",
			},
		},
	})
	if err != nil {
		http.Error(w, "dav/listener: marshal principal response", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/xml; charset=utf-8")
	w.WriteHeader(http.StatusMultiStatus)
	if _, err := w.Write([]byte(xml.Header)); err != nil {
		return
	}
	if _, err := w.Write(payload); err != nil {
		return
	}
}

func validatePrincipalPropFind(w http.ResponseWriter, r *http.Request) bool {
	switch strings.ToLower(strings.TrimSpace(r.Header.Get("Depth"))) {
	case "", "0", "1", "infinity":
	default:
		http.Error(w, "dav/listener: invalid PROPFIND depth", http.StatusBadRequest)
		return false
	}

	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxPrincipalPropFindBodyBytes))
	if err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			http.Error(w, "dav/listener: PROPFIND body too large", http.StatusRequestEntityTooLarge)
			return false
		}
		http.Error(w, "dav/listener: read PROPFIND body", http.StatusBadRequest)
		return false
	}
	if len(bytes.TrimSpace(body)) == 0 {
		return true
	}
	if !isPrincipalXMLContent(r.Header.Get("Content-Type")) {
		http.Error(w, "dav/listener: expected application/xml request", http.StatusBadRequest)
		return false
	}

	var req principalPropFindRequest
	if err := xml.Unmarshal(body, &req); err != nil {
		http.Error(w, "dav/listener: malformed PROPFIND XML", http.StatusBadRequest)
		return false
	}
	if req.XMLName.Space != "DAV:" || req.XMLName.Local != "propfind" {
		http.Error(w, "dav/listener: expected DAV propfind request", http.StatusBadRequest)
		return false
	}
	return true
}

func isPrincipalXMLContent(contentType string) bool {
	mediaType, _, err := mime.ParseMediaType(contentType)
	if err != nil {
		return false
	}
	return mediaType == "application/xml" || mediaType == "text/xml"
}

type principalPropFindRequest struct {
	XMLName xml.Name
}

type principalMultiStatus struct {
	XMLName   xml.Name          `xml:"D:multistatus"`
	XMLNSDAV  string            `xml:"xmlns:D,attr"`
	XMLNSCal  string            `xml:"xmlns:C,attr"`
	XMLNSCard string            `xml:"xmlns:CARD,attr"`
	Response  principalResponse `xml:"D:response"`
}

type principalResponse struct {
	Href     string            `xml:"D:href"`
	PropStat principalPropStat `xml:"D:propstat"`
}

type principalPropStat struct {
	Prop   principalProp `xml:"D:prop"`
	Status string        `xml:"D:status"`
}

type principalProp struct {
	CurrentUserPrincipal principalHref         `xml:"D:current-user-principal"`
	CalendarHomeSet      principalHref         `xml:"C:calendar-home-set"`
	AddressBookHomeSet   principalHref         `xml:"CARD:addressbook-home-set"`
	ResourceType         principalResourceType `xml:"D:resourcetype"`
}

type principalHref struct {
	Href string `xml:"D:href"`
}

type principalResourceType struct {
	Collection struct{} `xml:"D:collection"`
	Principal  struct{} `xml:"D:principal"`
}
