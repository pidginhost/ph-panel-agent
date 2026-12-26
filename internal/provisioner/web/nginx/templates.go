package nginx

import (
	"bytes"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"text/template"
	"unicode"

	"github.com/pidginhost/ph-panel-agent/internal/acme/solver"
	"github.com/pidginhost/ph-panel-agent/internal/domlogs"
	"github.com/pidginhost/ph-panel-agent/internal/provisioner"
)

// runtimeKind classifies how nginx must talk to the tenant's runtime.
//   - kindStatic: no upstream, nginx serves files directly.
//   - kindFastCGI: nginx proxies via FastCGI to a unix socket
//     (php-fpm). Requires a `location ~ \.php$` block + fastcgi_params
//   - SCRIPT_FILENAME, otherwise the .php files are served as text.
//   - kindHTTP: nginx proxies via HTTP-over-unix to gunicorn / node /
//     anything else that speaks HTTP on the per-tenant socket.
//
// The first FastCGI/HTTP split is the one that bit the first live
// smoke test: the legacy template used proxy_pass for
// every non-static runtime, so an attempted PHP request fed HTTP
// to a FastCGI socket and the response was nonsense.
type runtimeKind int

const (
	kindStatic runtimeKind = iota
	kindFastCGI
	kindHTTP
)

func classifyRuntime(name string) runtimeKind {
	switch name {
	case "", "static":
		return kindStatic
	case "php":
		return kindFastCGI
	default:
		return kindHTTP
	}
}

type vhostData struct {
	// LocationIndent keeps shared request handlers readable at either nesting level.
	LocationIndent string
	ServerName     string
	Aliases        string
	DocumentRoot   string
	Username       string
	HomeDir        string
	SocketPath     string
	IsStatic       bool
	IsPHP          bool
	// IsStaticSite serves the domain's live version whatever the runtime:
	// see staticServer. StaticRulesFile is the site's rules include,
	// StaticPrevious the version before the live one, and StaticDirTry the
	// try_files entry for a folder: $uri/ where listing is on.
	IsStaticSite      bool
	Placeholder       bool
	CanonicalName     string
	RedirectNames     string
	SharedRequestZone bool
	StaticRulesFile   string
	StaticPrevious    string
	StaticDirTry      string
	// ACMERoot serves HTTP-01 challenges: the document root, or for a static
	// site the agent-owned directory its challenges are written to.
	ACMERoot    string
	TLSReady    bool
	LegacyHTTP2 bool // HTTP/2 form of the TLS listen lines, see TLSListen
	// Listen holds the listen addresses of the domain's server blocks, and
	// SharedListen the same without default_server, for the block that only
	// redirects to the canonical name. See accountListens.
	Listen       listenSet
	SharedListen listenSet
	Certificates string
	// AccessLogPath, ErrorLogPath, and BandwidthLogPath live in the
	// tenant's root-owned domlogs dir. nginx's master opens them as
	// root, so they must never resolve inside the tenant home.
	AccessLogPath    string
	ErrorLogPath     string
	BandwidthLogPath string
	LimitReqZone     string
	MaxBodySize      string
	// LimitRate caps per-connection download bandwidth — emitted
	// as nginx's `limit_rate <N>k` when non-empty. Sourced from
	// the plan's `bandwidth_mb` (translated to KB/s by the panel
	// hook). Empty disables the cap so dev / unmetered plans see
	// no throttle.
	LimitRate string
	// RootRedirect is a whole-site redirect (source "/" keeping the path).
	// It takes the place of the root location: a second "location /"
	// fails nginx -t as a duplicate.
	RootRedirect *redirectData
	Redirects    []redirectData
	// SiteRules are the server-level lines of the domain's own rules.
	SiteRules string
	// RootScript is where a PHP site sends requests for missing files;
	// FrontControllers give folders their own.
	RootScript       string
	FrontControllers []frontControllerData
	RootAuth         *protectedDirectoryData
	ProtectedDirs    []protectedDirectoryData
	ErrorPages       []errorPageData
	ErrorPageDir     string
	// Hotlink, IPRules and DirectoryIndexMode are tenant-managed site
	// controls. Hotlink is nil when no referer gate applies; IPRules is
	// empty when there are no access rules; DirectoryIndexMode is
	// "default" (emit nothing), "enabled" or "disabled".
	Hotlink            *hotlinkData
	IPRules            []ipRuleData
	DirectoryIndexMode string
	// DirectoryIndexRules are per-path overrides of DirectoryIndexMode,
	// rendered as prefix location blocks after the protected directories.
	DirectoryIndexRules []directoryIndexRuleData
	// WAFRulesFile, when non-empty, turns ModSecurity on for the vhost
	// with this per-domain rules file (engine mode lives inside it).
	WAFRulesFile string
	// SymlinkCheckFrom is the cleaned tenant home, the from= prefix of
	// disable_symlinks. The home sits in a root-owned directory, so nginx
	// skips it and checks every component below it, the document root
	// included, since the tenant can replace any of them with a link.
	SymlinkCheckFrom string
	// PageCacheZone, when set, caches the vhost's PHP responses in the
	// tenant's fastcgi_cache zone. Bypass rules live in pageCacheHTTPConfig.
	PageCacheZone string
}

type redirectData struct {
	SourcePath   string
	TargetURL    string
	StatusCode   uint32
	PreservePath bool
}

type protectedDirectoryData struct {
	LocationPath string
	ExactPath    string
	PrefixPath   string
	Realm        string
	UserFile     string
}

// directoryIndexRuleData is one rendered per-directory autoindex override.
// PrefixPath is the trailing-slash prefix the location matches; Autoindex
// is "on" or "off"; Enabled suppresses the front-controller fallback so a
// directory with no index file is listed rather than handed to the app.
type directoryIndexRuleData struct {
	PrefixPath string
	Autoindex  string
	Enabled    bool
}

const vhostTemplate = `# Managed by phpanel-agent — do not edit manually
{{- if .RedirectNames }}
{{- with sharedListen . }}
server {
{{- template "requestAccount" . }}
{{ httpListen .Listen.HTTP }}
{{- template "staticTLS" . }}
    server_name {{ .RedirectNames }};
{{ template "staticChallenge" . }}
    location / {
        return 301 {{ if .TLSReady }}https{{ else }}http{{ end }}://{{ .CanonicalName }}$request_uri;
    }
}
{{- end }}
{{- end }}
{{- if .Placeholder }}
server {
{{- template "requestAccount" . }}
{{ httpListen .Listen.HTTP }}
{{- template "staticTLS" . }}
    server_name {{ .ServerName }}{{ if .Aliases }} {{ .Aliases }}{{ end }};
    access_log {{ .AccessLogPath }};
    access_log {{ .BandwidthLogPath }} phpanel_usage;
    error_log  {{ .ErrorLogPath }};
{{- if .SharedRequestZone }}
    limit_req zone={{ .LimitReqZone }} burst=100 nodelay;
    limit_req_status 429;
    limit_conn_status 429;
{{- else }}
    limit_req zone={{ .LimitReqZone }} burst=20 nodelay;
{{- end }}
    limit_conn addr 100;
{{ template "staticChallenge" . }}
{{- template "staticLanguageHeaders" }}
    add_header Cache-Control no-store always;
    error_page 404 /__phpanel_errors/unpublished.html;
    location = /__phpanel_errors/unpublished.html {
        internal;
        default_type text/html;
{{- template "staticLanguage" }}
        alias {{ .ErrorPageDir }}/${ph_page_prefix}unpublished.html;
    }
    location / {
        return 404;
    }
}
{{- else }}
{{- if .TLSReady }}
server {
{{- template "requestAccount" . }}
{{ httpListen .Listen.HTTP }}
    server_name {{ .ServerName }}{{ if .Aliases }} {{ .Aliases }}{{ end }};
{{- if .CanonicalName }}
{{ template "staticChallenge" . }}
    location / {
        return 301 https://{{ .CanonicalName }}$request_uri;
    }
{{- else }}
    return 301 https://$host$request_uri;
{{- end }}
}

server {
{{- template "requestAccount" . }}
{{ tlsListen .LegacyHTTP2 .Listen.TLS }}
    server_name {{ .ServerName }}{{ if .Aliases }} {{ .Aliases }}{{ end }};
    {{ .Certificates }}
    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_ciphers HIGH:!aNULL:!MD5;
{{- else }}
server {
{{- template "requestAccount" . }}
{{ httpListen .Listen.HTTP }}
    server_name {{ .ServerName }}{{ if .Aliases }} {{ .Aliases }}{{ end }};
{{- end }}

    root {{ .DocumentRoot }};
    # The web server user is in every tenant group. Serve a symbolic link
    # only when the link and its target have the same owner, so a tenant
    # cannot link to files of another tenant or of the host.
    disable_symlinks if_not_owner from={{ .SymlinkCheckFrom }};
{{- if .IsPHP }}
    index index.php index.html;
{{- if .PageCacheZone }}
    # Evaluate the map on the original decoded path before internal redirects.
    set $ph_cache_bypass $ph_cache_skip;
{{- end }}
{{- end }}
    access_log {{ .AccessLogPath }};
    # Per-tenant bandwidth accounting log. One file per tenant
    # (every vhost appends), parseable by the agent's usage
    # collector. The phpanel_usage log_format is defined in
    # /etc/nginx/conf.d/phpanel-bandwidth-format.conf, written by
    # the agent's host bootstrap. Append from concurrent vhost
    # workers is atomic up to PIPE_BUF on Linux, which is more
    # than the line size we emit here.
    access_log {{ .BandwidthLogPath }} phpanel_usage;
    error_log  {{ .ErrorLogPath }};

    # Rate limiting
{{- if .SharedRequestZone }}
    limit_req zone={{ .LimitReqZone }} burst=100 nodelay;
    limit_req_status 429;
    limit_conn_status 429;
{{- else }}
    limit_req zone={{ .LimitReqZone }} burst=20 nodelay;
{{- end }}
    limit_conn addr 100;
    client_max_body_size {{ .MaxBodySize }};
{{- if .Hotlink }}
    # valid_referers hashes the server names and allowed hosts; fit the
    # longest name the agent accepts.
    referer_hash_bucket_size {{ hashBucketSize }};
{{- end }}
{{- if .WAFRulesFile }}

    # Web application firewall (ModSecurity + OWASP CRS). The engine
    # mode (blocking vs detection-only) lives in the rules file.
    modsecurity on;
    modsecurity_rules_file {{ .WAFRulesFile }};
{{- end }}
{{- if .LimitRate }}
    limit_rate {{ .LimitRate }};
{{- end }}
{{- if eq .DirectoryIndexMode "enabled" }}
    autoindex on;
{{- else if eq .DirectoryIndexMode "disabled" }}
    autoindex off;
{{- end }}
{{- range .IPRules }}
    {{ .Action }} {{ .CIDR }};
{{- end }}
{{- if and .Hotlink .FrontControllers }}
    # The hotlink regex wins over a folder's plain prefix location.
    set $ph_front {{ .RootScript }};
{{- range .FrontControllers }}
    if ($uri ~ "{{ folderPattern .PrefixPath }}") {
        set $ph_front {{ .Script }};
    }
{{- end }}
{{- end }}
{{- .SiteRules }}
{{- if .IsStaticSite }}
{{- template "staticServer" . }}
{{- end }}
{{- range .ErrorPages }}
{{- if not .Variant }}
    error_page {{ .StatusCode }} /__phpanel_errors/{{ .FileName }};
{{- end }}
{{- end }}
{{- range .ErrorPages }}
{{- if and .TryRelease (not .Variant) }}
    location = /__phpanel_errors/{{ .FileName }} {
        internal;
        # Re-enter the normal URI handler so protected files stay protected.
        if (-f {{ $.DocumentRoot }}/{{ .StatusCode }}.html) {
            rewrite ^ /{{ .StatusCode }}.html last;
        }
{{- template "staticLanguage" }}
        alias {{ $.ErrorPageDir }}/${ph_page_prefix}{{ .FileName }};
    }
{{- end }}
{{- end }}
{{- if .RootAuth }}
    auth_basic {{ authRealm .RootAuth.Realm }};
    auth_basic_user_file {{ .RootAuth.UserFile }};
{{- end }}

    # ACME challenge location
    location ^~ /.well-known/acme-challenge/ {
        auth_basic off;
{{- if .WAFRulesFile }}
        # Tokens are written by the agent's ACME solver. Keep certificate
        # issuance reachable even when tenant rules reject an unusual path.
        modsecurity off;
{{- end }}
{{- if .IPRules }}
        # Keep cert issuance/renewal reachable regardless of tenant IP
        # deny rules applied at the server level above.
        allow all;
{{- end }}
        root {{ .ACMERoot }};
    }
{{- if .ErrorPages }}

    # Custom error pages. internal so the files are only reachable
    # through an error_page redirect, never by direct request.
    location ^~ /__phpanel_errors/ {
        internal;
        auth_basic off;
        alias {{ .ErrorPageDir }}/;
    }
{{- end }}
{{- template "requestHandlers" . }}

{{- range .Redirects }}
{{- if .PreservePath }}
    location ^~ {{ .SourcePath }} {
        return {{ .StatusCode }} {{ .TargetURL }}$request_uri;
    }
{{- else }}
    location = {{ .SourcePath }} {
        return {{ .StatusCode }} {{ .TargetURL }};
    }
{{- end }}

{{- end }}
{{- range .ProtectedDirs }}
    location = {{ .ExactPath }} {
        auth_basic {{ authRealm .Realm }};
        auth_basic_user_file {{ .UserFile }};
{{- if hotlinkPath .ExactPath $.Hotlink }}
{{- template "hotlinkGate" $ }}
{{- end }}
{{- if and $.IsPHP (dotPath .ExactPath) }}
        deny all;
{{- else if and $.IsPHP (phpPath .ExactPath) }}
{{- template "fastcgi" $ }}
{{- else if $.IsStaticSite }}
{{- $try := staticExact .ExactPath $.Hotlink $.StaticDirTry }}
        {{ $try }}
{{- if eq $try staticFileTry }}
{{- template "staticFileGone" $ }}
{{- end }}
{{- else if $.IsStatic }}
        try_files $uri $uri/ =404;
{{- else if $.IsPHP }}
        try_files $uri $uri/ {{ $.PHPFallback .ExactPath }};
{{- else }}
        try_files $uri $uri/ @backend;
{{- end }}
    }

    location ^~ {{ .PrefixPath }} {
        auth_basic {{ authRealm .Realm }};
        auth_basic_user_file {{ .UserFile }};
{{- if $.IsStaticSite }}
        try_files $uri $ph_html {{ $.StaticDirTry }} @ph_fallback;
{{- else if $.IsStatic }}
        try_files $uri $uri/ =404;
{{- else if $.IsPHP }}
        try_files $uri $uri/ {{ $.PHPFallback .PrefixPath }};
{{- else }}
        try_files $uri $uri/ @backend;
{{- end }}
        # Keep authentication in this prefix while preserving regex handlers.
{{- template "requestHandlers" (nestedLocations $) }}
    }

{{- end }}
{{- range .DirectoryIndexRules }}
    # Per-directory listing override. Plain prefix (no ^~) on purpose:
    # server-level regex locations still win for matching requests, so
    # PHP FastCGI, PHP dotfile deny, and hotlink gates are not bypassed.
    # This block only adds autoindex plus the directory fallback for
    # requests that match no regex location.
    location {{ .PrefixPath }} {
        autoindex {{ .Autoindex }};
{{- if $.IsStaticSite }}
        try_files $uri $ph_html {{ if .Enabled }}$uri/{{ else }}$uri/index.html{{ end }} @ph_fallback;
{{- else if .Enabled }}
        try_files $uri $uri/ =404;
{{- else if $.IsStatic }}
        try_files $uri $uri/ =404;
{{- else if $.IsPHP }}
        try_files $uri $uri/ {{ $.PHPFallback .PrefixPath }};
{{- else }}
        try_files $uri $uri/ @backend;
{{- end }}
    }

{{- end }}
{{- range .FrontControllers }}
    # Requests for missing files in this folder go to its own script.
    # Plain prefix, so the server's regex locations still win.
    location {{ .PrefixPath }} {
        try_files $uri $uri/ {{ .Script }}?$args;
    }

{{- end }}
{{- if .RootRedirect }}
    location ^~ / {
        return {{ .RootRedirect.StatusCode }} {{ .RootRedirect.TargetURL }}$request_uri;
    }
{{- else if .IsStaticSite }}
    location / {
        try_files $uri $ph_html {{ .StaticDirTry }} @ph_fallback;
    }
{{- else if .IsStatic }}
    location / {
        try_files $uri $uri/ =404;
    }
{{- else if .IsPHP }}
    location / {
        try_files $uri $uri/ {{ .RootScript }}?$args;
    }

{{- else }}
    location / {
        try_files $uri $uri/ @backend;
    }
{{- end }}
{{- if .IsStaticSite }}

    # A content-hashed name the live version lacks is the same file in the
    # version before it, which a page loaded before the switch still asks for.
    location @ph_previous {
        if ($ph_hashed = "") {
            return 404;
        }
        root {{ .StaticPrevious }};
        try_files $uri =404;
    }
{{- end }}
{{- if not (or .IsStatic .IsPHP .IsStaticSite) }}

    location @backend {
        proxy_pass http://unix:{{ .SocketPath }};
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
{{- if .ErrorPages }}
        proxy_intercept_errors on;
{{- end }}
    }
{{- end }}
}
{{- end }}
{{define "requestAccount"}}
{{- if .SharedRequestZone }}
    set $ph_account {{ .Username }};
{{- end }}{{end}}{{define "staticTLS"}}
{{- if .TLSReady }}
{{ tlsListen .LegacyHTTP2 .Listen.TLS }}
    {{ .Certificates }}
    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_ciphers HIGH:!aNULL:!MD5;
{{- end }}{{end}}{{define "staticChallenge"}}    location ^~ /.well-known/acme-challenge/ {
        root {{ .ACMERoot }};
{{- if not .IsStaticSite }}
        disable_symlinks if_not_owner from={{ .SymlinkCheckFrom }};
{{- end }}
    }{{end}}{{define "requestHandlers"}}{{- if .IsPHP }}

{{ .LocationIndent }}# Block access to dotfiles (.env, .htaccess, etc.)
{{ .LocationIndent }}location ~ /\. {
{{ .LocationIndent }}    deny all;
{{ .LocationIndent }}}
{{- end }}
{{- if .IsStaticSite }}

{{ .LocationIndent }}# Dotfiles other than .well-known, and PHP files, are never served: a
{{ .LocationIndent }}# static site would send PHP source as text.
{{ .LocationIndent }}location ~ /\.(?!well-known(?:/|$)) {
{{ .LocationIndent }}    return 404;
{{ .LocationIndent }}}

{{ .LocationIndent }}location ~* \.php(?:$|/) {
{{ .LocationIndent }}    return 404;
{{ .LocationIndent }}}
{{- end }}
{{- if .Hotlink }}

{{ .LocationIndent }}# Hotlink protection: gate the protected media extensions by Referer.
{{ .LocationIndent }}location ~* \.({{ .Hotlink.ExtAlternation }})$ {
{{- template "hotlinkGate" . }}
{{- if .IsStaticSite }}
{{ .LocationIndent }}    {{ staticFileTry }}
{{- template "staticFileGone" . }}
{{- else if .IsStatic }}
{{ .LocationIndent }}    try_files $uri =404;
{{- else if .IsPHP }}
{{ .LocationIndent }}    try_files $uri $uri/ {{ if .FrontControllers }}$ph_front{{ else }}{{ .RootScript }}{{ end }}?$args;
{{- else }}
{{ .LocationIndent }}    try_files $uri @backend;
{{- end }}
{{ .LocationIndent }}}
{{- end }}
{{- if .IsPHP }}

{{ .LocationIndent }}location ~ \.php(?:$|/) {
{{- template "fastcgi" . }}
{{ .LocationIndent }}}
{{- end }}
{{- if .IsStaticSite }}

{{ .LocationIndent }}# A missing script, style, image or font is a 404, never a page in its
{{ .LocationIndent }}# place, unless its hashed name is still in the previous version. So is a
{{ .LocationIndent }}# hashed name of any other extension: a page in its place would be cached
{{ .LocationIndent }}# for a year.
{{ .LocationIndent }}location ~* \.(?:{{ staticAssetExtensions }})$ {
{{ .LocationIndent }}    {{ staticFileTry }}
{{- template "staticFileGone" . }}
{{ .LocationIndent }}}
{{ .LocationIndent }}location ~ "{{ staticBroadHash }}" {
{{ .LocationIndent }}    {{ staticFileTry }}
{{- template "staticFileGone" . }}
{{ .LocationIndent }}}
{{- end }}{{end}}{{define "staticFileGone"}}
{{- /* An error_page in a location drops all of the server's, so those for the
other codes follow. The 404 pages still apply in @ph_previous. */}}
{{ .LocationIndent }}    # Found, but gone when opened: a deploy moved current in between.
{{ .LocationIndent }}    error_page 404 = @ph_previous;
{{- range .ErrorPages }}
{{- if and (ne .StatusCode 404) (not .Variant) }}
{{ $.LocationIndent }}    error_page {{ .StatusCode }} /__phpanel_errors/{{ .FileName }};
{{- end }}
{{- end }}
{{ .LocationIndent }}    log_not_found off;{{end}}{{define "staticLanguageHeaders"}}
    # Keep header inheritance intact. Only managed pages set these values.
    set $ph_page_language "";
    set $ph_page_vary "";
    add_header Content-Language $ph_page_language always;
    add_header Vary $ph_page_vary always;{{end}}{{define "staticLanguage"}}
        # First supported language in browser order, excluding q=0.
        # Only constant prefixes may select a file.
        set $ph_page_vary Accept-Language;
        set $ph_page_language en;
        set $ph_page_prefix "";
        set $ph_preference "";
        if ($http_accept_language ~* "(?:^|,)\s*(ro|en)(?:-[a-z0-9]+)*\s*(?:;\s*q\s*=\s*(?!0(?:\.0*)?\s*(?:,|$))[01](?:\.[0-9]{0,3})?\s*)?(?:,|$)") {
            set $ph_preference $1;
        }
        if ($ph_preference ~* ^ro$) {
            set $ph_page_language ro;
            set $ph_page_prefix ro-;
        }{{end}}{{define "unavailable"}}
    root {{ .Root }};
    disable_symlinks if_not_owner from={{ .Guard }};
    add_header Cache-Control no-store always;
{{- template "staticLanguageHeaders" }}
    error_page 503 /__phpanel_errors/unavailable;
    location = /__phpanel_errors/unavailable {
        internal;
{{- template "staticLanguage" }}
        default_type text/html;
        alias {{ .Root }}/${ph_page_prefix}index.html;
    }
{{- if .Challenge }}
    location ~ ^/\.well-known/acme-challenge/[A-Za-z0-9_-]+$ {
        root {{ .Challenge }};
        disable_symlinks on;
        try_files $uri =404;
    }
{{- end }}
    location / { return 503; }{{end}}{{define "staticServer"}}

    # Static site. $ph_uri is the decoded path of the original request,
    # which the site's rules match: a 404 page runs these directives again
    # with its own $uri. It and $ph_hashed are set before the include, whose
    # break for certificate challenges skips what follows it.
    if ($ph_uri = "") {
        set $ph_uri $uri;
    }
    # A content-hashed name has the same content in every version, so one
    # the live version lacks is looked up in the previous version (2). Only
    # a name that is surely a hash is cached for a year once found (1): in
    # assets/, eight characters with an upper-case letter after the first
    # and a character that is not one.
    if ($ph_uri ~ "{{ staticBroadHash }}") {
        set $ph_hashed 2;
    }
    if ($ph_uri ~ "{{ staticStrictHash }}") {
        set $ph_hashed 1;
    }
    # A page is also found by its name plus .html. An address ending in /
    # has no name: its .html would be a dot file. Set on every pass, so a
    # 404 page gets its own.
    set $ph_html $uri.html;
    if ($uri ~ "/$") {
        set $ph_html $uri;
    }
{{- template "staticLanguageHeaders" }}
    add_header Cache-Control $ph_cc always;
    gzip on;
    gzip_vary on;
    gzip_types text/plain text/css text/xml text/javascript application/javascript application/json application/manifest+json application/xml application/rss+xml application/atom+xml application/wasm image/svg+xml;
    include {{ .StaticRulesFile }};
    # After the site's redirects, so they win. A folder with an index gets
    # its final slash, or the page's relative links would break; a dot
    # folder other than .well-known does not, and answers 404.
    if (-f $document_root$uri/index.html) {
        rewrite "^(?!.*/\.(?!well-known(?:/|$)))(.*[^/])$" $1/ permanent;
    }{{end}}
{{define "fastcgi"}}
{{ .LocationIndent }}    try_files $fastcgi_script_name =404;
{{ .LocationIndent }}    fastcgi_split_path_info ^(.+?\.php)(/.*)$;
{{ .LocationIndent }}    fastcgi_pass unix:{{ .SocketPath }};
{{ .LocationIndent }}    fastcgi_index index.php;
{{ .LocationIndent }}    include fastcgi_params;
{{ .LocationIndent }}    fastcgi_param SCRIPT_FILENAME $document_root$fastcgi_script_name;
{{ .LocationIndent }}    fastcgi_param PATH_INFO $fastcgi_path_info;
{{- if .ErrorPages }}
{{ .LocationIndent }}    fastcgi_intercept_errors on;
{{- end }}
{{- if .PageCacheZone }}
{{ .LocationIndent }}    # Page cache: anonymous GET and HEAD only. nginx never stores a
{{ .LocationIndent }}    # response that sets a cookie or says private or no-store.
{{ .LocationIndent }}    fastcgi_cache {{ .PageCacheZone }};
{{ .LocationIndent }}    fastcgi_cache_key "{{ pageCacheKey }}";
{{ .LocationIndent }}    fastcgi_cache_valid 200 301 302 10m;
{{ .LocationIndent }}    fastcgi_cache_bypass $ph_cache_bypass;
{{ .LocationIndent }}    fastcgi_no_cache $ph_cache_bypass;
{{ .LocationIndent }}    fastcgi_cache_use_stale error timeout updating http_500 http_503;
{{ .LocationIndent }}    fastcgi_cache_background_update on;
{{ .LocationIndent }}    fastcgi_cache_lock on;
{{ .LocationIndent }}    add_header X-Cache $upstream_cache_status always;
{{- end }}{{end}}
{{define "hotlinkGate"}}
{{ .LocationIndent }}    valid_referers {{ if .Hotlink.AllowEmptyReferer }}none {{ end }}blocked server_names{{ range .Hotlink.AllowedHosts }} {{ . }}{{ end }};
{{ .LocationIndent }}    if ($invalid_referer) {
{{- if .Hotlink.RedirectURL }}
{{ .LocationIndent }}        return 302 {{ .Hotlink.RedirectURL }};
{{- else }}
{{ .LocationIndent }}        return 403;
{{- end }}
{{ .LocationIndent }}    }{{end}}
`

// maxFileNameLen is NAME_MAX on every filesystem the agent supports.
const maxFileNameLen = 255

// phpSize is the PHP size syntax the runtime provisioner accepts.
var phpSize = regexp.MustCompile(`^[0-9]+[KMGkmg]?$`)

var phpRequestPath = regexp.MustCompile(`\.php(?:$|/)`)

// staticAssetExtensions are the names a static site answers with the file or
// a 404, never with the client-side router's page: scripts, styles, maps,
// data, wasm, images, fonts and media.
const staticAssetExtensions = "js|mjs|css|map|json|wasm|" +
	"avif|bmp|gif|ico|jpe?g|png|svg|webp|" +
	"eot|otf|ttf|woff2?|" +
	"aac|flac|m4a|mov|mp3|mp4|oga|ogg|ogv|wav|webm"

// The content-hashed names of a static site, matched against the decoded
// path. Broad: a file below the framework build folders, or a name in assets/
// ending in -<8 characters>.<extension>. Strict, cached for a year: the same, but in
// assets/ the eight characters hold an upper-case letter after the first
// and a character that is not one, which a word such as -settings or
// -Settings does not.
const (
	staticBroadHash  = `^/(?:(?:_next/static|_astro|_nuxt|_app/immutable)/.*[^/]\z|assets/(?:[^/]*/)*[^/]*-[A-Za-z0-9_-]{8}\.[A-Za-z0-9]+\z)`
	staticStrictHash = `^/(?:(?:_next/static|_astro|_nuxt|_app/immutable)/.*[^/]\z|assets/(?:[^/]*/)*[^/]*-(?=[A-Za-z0-9_-]{1,7}[A-Z])(?=[A-Za-z0-9_-]{0,7}[a-z0-9_-])[A-Za-z0-9_-]{8}\.[A-Za-z0-9]+\z)`
)

var (
	staticAssetPath = regexp.MustCompile(`(?i)\.(?:` + staticAssetExtensions + `)$`)
	staticPHPPath   = regexp.MustCompile(`(?i)\.php(?:$|/)`)
	staticDotPath   = regexp.MustCompile(`/\.`)
	// Every strict name is a broad one too.
	staticHashedPath = regexp.MustCompile(staticBroadHash)
)

// staticFileTry looks for an asset in the live version, then in the one
// before it. The template adds "staticFileGone" wherever it stands.
const staticFileTry = "try_files $uri @ph_previous;"

// staticExactHandler is what a static site does for an exact location,
// which nginx matches before every regex location: the same as the regex
// locations would for that path.
func staticExactHandler(path string, hotlink *hotlinkData, dirTry string) string {
	hidden := false
	for _, m := range staticDotPath.FindAllStringIndex(path, -1) {
		rest := path[m[0]+2:]
		if rest != "well-known" && !strings.HasPrefix(rest, "well-known/") {
			hidden = true
		}
	}
	switch {
	case hidden || staticPHPPath.MatchString(path):
		return "return 404;"
	case staticAssetPath.MatchString(path) || staticHashedPath.MatchString(path) || hotlinkExtension(path, hotlink):
		return staticFileTry
	default:
		return "try_files $uri $ph_html " + dirTry + " @ph_fallback;"
	}
}

func hotlinkExtension(path string, hotlink *hotlinkData) bool {
	if hotlink == nil {
		return false
	}
	ext := strings.TrimPrefix(strings.ToLower(filepath.Ext(path)), ".")
	return slices.Contains(strings.Split(hotlink.ExtAlternation, "|"), ext)
}

var tmpl = template.Must(template.New("vhost").Funcs(template.FuncMap{
	"nestedLocations": func(data vhostData) vhostData {
		data.LocationIndent += "    "
		return data
	},
	"folderPattern": func(prefix string) string { return "^" + regexp.QuoteMeta(prefix) },
	"phpPath":       phpRequestPath.MatchString,
	"dotPath":       func(path string) bool { return strings.Contains(path, "/.") },
	"hotlinkPath":   hotlinkExtension,
	"tlsListen":     func(legacy bool, addrs []string) string { return TLSListen(legacy, addrs...) },
	"httpListen":    httpListen,
	"sharedListen": func(data vhostData) vhostData {
		data.Listen = data.SharedListen
		return data
	},
	"authRealm":             quoteAuthRealm,
	"hashBucketSize":        func() string { return hashBucketSize },
	"staticExact":           staticExactHandler,
	"staticFileTry":         func() string { return staticFileTry },
	"staticAssetExtensions": func() string { return staticAssetExtensions },
	"staticBroadHash":       func() string { return staticBroadHash },
	"staticStrictHash":      func() string { return staticStrictHash },
	"pageCacheKey":          func() string { return pageCacheKey },
}).Parse(vhostTemplate))

func hasCertificate(certDir, domain string) bool {
	certPath := filepath.Join(certDir, domain, "cert.pem")
	keyPath := filepath.Join(certDir, domain, "key.pem")
	if _, err := os.Stat(certPath); err != nil {
		return false
	}
	if _, err := os.Stat(keyPath); err != nil {
		return false
	}
	return true
}

// Managed pairs bind both paths in one include so an asynchronous reload can
// finish reading its generation after publication or a rejected change.
func certificateDirectives(certDir, domain string) (string, error) {
	dir := filepath.Join(certDir, domain)
	include, err := provisioner.CertPairConfigPath(dir)
	if err != nil {
		return "", err
	}
	return "include " + include + ";", nil
}

// RenderVHost generates an nginx server block for a tenant domain.
func RenderVHost(tenant *provisioner.TenantInfo, domain provisioner.DomainInfo, socketDir, certDir string) (string, error) {
	return renderVHostFull(tenant, domain, VHostDirs{SocketDir: socketDir, CertDir: certDir, ModsecDir: DefaultModsecDir, DomlogsDir: domlogs.DefaultBaseDir}, nil, nil, "")
}

// VHostDirs names the agent-owned trees a tenant domain vhost refers to.
// The web and SSL provisioners must render with the same values.
type VHostDirs struct {
	// ConfigDir is the vhost directory. It also holds the tenant htpasswd
	// (.auth) and custom error page (.errorpages) trees the vhost names.
	ConfigDir  string
	SocketDir  string
	CertDir    string
	ModsecDir  string
	DomlogsDir string
	// StaticDir holds the rules file of each static site, <site>.conf,
	// which its vhosts include. Empty means DefaultStaticDir.
	StaticDir         string
	SharedRequestZone bool
}

// DefaultStaticDir is where the rules files of static sites live.
const DefaultStaticDir = "/etc/phpanel/static"

// RenderVHostWithDirs shares the web and SSL plans so TLS rewrites preserve
// authentication, error pages and WAF settings. It changes no files, so web
// preflight can use it before publishing any site files.
func RenderVHostWithDirs(tenant *provisioner.TenantInfo, domain provisioner.DomainInfo, dirs VHostDirs) (string, error) {
	protected, err := planProtectedDirectories(dirs.ConfigDir, tenant, domain)
	if err != nil {
		return "", fmt.Errorf("render vhost for %s: %w", domain.Name, err)
	}
	errorPageDir, errorPages, err := planErrorPages(dirs.ConfigDir, tenant, domain)
	if err != nil {
		return "", fmt.Errorf("render vhost for %s: %w", domain.Name, err)
	}
	return renderVHostFull(tenant, domain, dirs,
		protectedDirectoryEntries(protected), errorPageEntries(errorPages), errorPageDir)
}

// renderSubdomainVHost coerces a SubdomainInfo into DomainInfo and
// renders it through the shared vhost template. A subdomain carries no
// PHP override of its own; it inherits its parent domain's effective
// version (longest-suffix match), resolved here so the coerced
// DomainInfo routes to the parent's pool socket.
func renderSubdomainVHost(tenant *provisioner.TenantInfo, sub provisioner.SubdomainInfo, socketDir, certDir, modsecDir, domlogsDir string) (string, error) {
	asDomain := provisioner.DomainInfo{
		Name:         sub.Name,
		DocumentRoot: sub.DocumentRoot,
		SSLEnabled:   sub.SSLEnabled,
		CustomCert:   sub.CustomCert,
		CustomKey:    sub.CustomKey,
	}
	if tenant.Runtime.Runtime == provisioner.PHPRuntimeName && tenant.Runtime.Version != "" {
		effective, err := provisioner.SubdomainPHPVersion(tenant, sub.Name)
		if err != nil {
			return "", err
		}
		asDomain.PHPVersion = effective
	}
	wafMode, err := provisioner.SubdomainWAFMode(tenant, sub.Name)
	if err != nil {
		return "", err
	}
	asDomain.WAFMode = wafMode
	asDomain.PageCache = provisioner.SubdomainPageCache(tenant, sub.Name)
	return renderVHostFull(tenant, asDomain, VHostDirs{SocketDir: socketDir, CertDir: certDir, ModsecDir: modsecDir, DomlogsDir: domlogsDir}, nil, nil, "")
}

// vhostSocketPath resolves the backend socket a vhost passes requests
// to. PHP tenants route per domain (MultiPHP): the domain's effective
// version selects the pool socket. Every path comes from
// provisioner.TenantSocketPath, the helper the runtime provisioner binds
// its pools with, so the two can never disagree and nginx only ever
// connects inside the tenant's private socket directory. Other runtime
// families keep the per-tenant socket. A php tenant with an empty version
// predates the runtime contract (its runtime cannot start either); its
// vhosts keep the tenant socket so static assets stay servable.
func vhostSocketPath(tenant *provisioner.TenantInfo, domain provisioner.DomainInfo, socketDir string) (string, error) {
	if tenant.Runtime.Runtime != provisioner.PHPRuntimeName || tenant.Runtime.Version == "" {
		return provisioner.TenantSocketPath(socketDir, tenant, "")
	}
	effective, err := provisioner.EffectivePHPVersion(tenant, domain.PHPVersion)
	if err != nil {
		return "", err
	}
	return provisioner.TenantSocketPath(socketDir, tenant, effective)
}

// RenderVHostWithAuth generates an nginx server block and inserts
// auth_basic directives for panel-managed protected directories plus
// error_page directives for panel-managed custom error pages.
func RenderVHostWithAuth(tenant *provisioner.TenantInfo, domain provisioner.DomainInfo, socketDir, certDir string, protected []protectedDirectoryData, errorPages []errorPageData, errorPageDir string) (string, error) {
	return renderVHostFull(tenant, domain, VHostDirs{SocketDir: socketDir, CertDir: certDir, ModsecDir: DefaultModsecDir, DomlogsDir: domlogs.DefaultBaseDir}, protected, errorPages, errorPageDir)
}

// ValidateVHostInputs shares the renderer's name and document root checks
// with SSL preflight so unsafe values never reach published vhosts.
func ValidateVHostInputs(tenant *provisioner.TenantInfo, domain provisioner.DomainInfo) error {
	_, err := vhostDocumentRoot(tenant, domain)
	return err
}

// Active workers read auth and error page files without a reload. Reject
// unrenderable vhosts before any domain can replace those shared files.
func validateTenantVHosts(tenant *provisioner.TenantInfo, dirs VHostDirs) error {
	for _, domain := range tenant.Domains {
		if _, err := RenderVHostWithDirs(tenant, domain, dirs); err != nil {
			return fmt.Errorf("validate vhost: %w", err)
		}
	}
	for _, sub := range tenant.Subdomains {
		if _, err := renderSubdomainVHost(tenant, sub, dirs.SocketDir, dirs.CertDir, dirs.ModsecDir, dirs.DomlogsDir); err != nil {
			return fmt.Errorf("validate subdomain vhost: %w", err)
		}
	}
	return nil
}

// vhostDocumentRoot validates the vhost's names and returns its resolved
// document root.
func vhostDocumentRoot(tenant *provisioner.TenantInfo, domain provisioner.DomainInfo) (string, error) {
	if err := validateWAFDomainName(domain.Name); err != nil {
		return "", fmt.Errorf("server name %q: %w", domain.Name, err)
	}
	// nginx opens <name>-access.log, the longest file name derived from
	// the server name, on every nginx -t. Teardown keeps the looser
	// validateWAFDomainName limit so an older vhost can still be removed.
	if len(domlogs.AccessLogName(domain.Name)) > maxFileNameLen {
		return "", fmt.Errorf("server name %q is too long for its log file name", domain.Name)
	}
	if err := validateAliases(domain); err != nil {
		return "", err
	}
	if name := domain.CanonicalName; name != "" && name != domain.Name && !slices.Contains(domain.Aliases, name) {
		return "", fmt.Errorf("canonical name %q of %s is not one of its names", name, domain.Name)
	}
	docRoot, err := provisioner.ResolveDocumentRoot(tenant.HomeDir, domain.DocumentRoot)
	if err != nil {
		return "", fmt.Errorf("document root of %s: %w", domain.Name, err)
	}
	if domain.StaticSite != nil {
		if err := validateStaticDocumentRoot(tenant, domain, docRoot); err != nil {
			return "", err
		}
	}
	return docRoot, nil
}

func validateAliases(domain provisioner.DomainInfo) error {
	for _, alias := range domain.Aliases {
		if err := validateHostname(alias); err != nil {
			return fmt.Errorf("server alias %q of %s: %w", alias, domain.Name, err)
		}
	}
	return nil
}

// validateStaticDocumentRoot keeps a static site's vhost on its own tree: the
// rules file and the previous version it names assume the document root is
// the site's current link.
func validateStaticDocumentRoot(tenant *provisioner.TenantInfo, domain provisioner.DomainInfo, docRoot string) error {
	if domain.StaticSite.Placeholder && domain.StaticSite.ReleaseID != "" {
		return fmt.Errorf("static site %s: a placeholder cannot have a release", domain.Name)
	}
	site := domain.StaticSite.Site
	// The site names a folder under sites/ and the rules file <site>.conf.
	if strings.HasSuffix(site, ".") || validateWAFDomainName(site) != nil {
		return fmt.Errorf("static site of %s: %q is not a domain name", domain.Name, site)
	}
	// The domain names its challenge directory, which solver.StaticWebroot
	// creates only for a name without the final dot.
	if strings.HasSuffix(domain.Name, ".") {
		return fmt.Errorf("static site %s: write the domain without its final dot", domain.Name)
	}
	// The site is one of the account's own domains, served as that site: a
	// rules file and its record belong to one account.
	if !ownsStaticSite(tenant, site) {
		return fmt.Errorf("static site of %s: %s is not a static site of this account", domain.Name, site)
	}
	want, err := provisioner.ResolveDocumentRoot(tenant.HomeDir, provisioner.StaticDocumentRoot(site))
	if err != nil {
		return fmt.Errorf("static site of %s: %w", domain.Name, err)
	}
	if docRoot != want {
		return fmt.Errorf("static site of %s: document root %s is not %s", domain.Name, docRoot, want)
	}
	return nil
}

// ownsStaticSite reports whether site names a domain of tenant that is
// itself that static site.
func ownsStaticSite(tenant *provisioner.TenantInfo, site string) bool {
	for _, domain := range tenant.Domains {
		if domain.Name == site {
			return domain.StaticSite != nil && domain.StaticSite.Site == site
		}
	}
	return false
}

// maxBodySize is the largest request body nginx passes on, in whole MiB: 10,
// or the account's PHP post_max_size when that is more, up to the 512 the
// panel allows, or wafMaxBodyMiB where ModSecurity refuses longer ones.
// A smaller disk quota caps it at the exact byte count.
// It is never 0, which nginx reads as no limit.
func maxBodySize(tenant *provisioner.TenantInfo, wafMode string) string {
	const mib, floor = 1 << 20, 10
	ceiling := uint64(512)
	if wafMode == provisioner.WAFModeOn {
		ceiling = wafMaxBodyMiB
	}
	limit := uint64(floor)
	value := tenant.Runtime.Settings["post_max_size"]
	if classifyRuntime(tenant.Runtime.Runtime) == kindFastCGI && phpSize.MatchString(value) {
		digits := strings.TrimRight(value, "KMGkmg")
		shift := map[string]uint{"": 0, "k": 10, "m": 20, "g": 30}[strings.ToLower(value[len(digits):])]
		limit = ceiling
		// PHP reads 0 as no limit. A number too large to parse is one too.
		if n, err := strconv.ParseUint(digits, 10, 64); err == nil && n > 0 && n <= ceiling*mib>>shift {
			limit = max(floor, (n<<shift+mib-1)/mib)
		}
	}
	if quota := tenant.Limits.DiskQuotaBytes; quota > 0 && quota < limit*mib {
		if quota%mib != 0 {
			return strconv.FormatUint(quota, 10)
		}
		limit = quota / mib
	}
	return fmt.Sprintf("%dm", limit)
}

func renderVHostFull(tenant *provisioner.TenantInfo, domain provisioner.DomainInfo, dirs VHostDirs, protected []protectedDirectoryData, errorPages []errorPageData, errorPageDir string) (string, error) {
	docRoot, err := vhostDocumentRoot(tenant, domain)
	if err != nil {
		return "", fmt.Errorf("render vhost: %w", err)
	}
	aliases := strings.Join(domain.Aliases, " ")

	kind := classifyRuntime(tenant.Runtime.Runtime)

	// Bandwidth cap: tenant.Limits.BandwidthKBps is sourced from
	// the plan's bandwidth_mb (panel-side hook converts MB/month
	// to KB/s — see service.BuildResourceLimits). Zero means no
	// cap; nginx's limit_rate is per-connection so the host's
	// total egress is `limit_rate * concurrent connections`,
	// which is intentional — the cap is a per-tenant fairness
	// floor, not a hard cluster-wide bandwidth limit.
	var limitRate string
	if tenant.Limits.BandwidthKBps > 0 {
		limitRate = fmt.Sprintf("%dk", tenant.Limits.BandwidthKBps)
	}

	var plainRedirects, ruleRedirectInfo []provisioner.HTTPRedirectInfo
	for _, r := range domain.Redirects {
		if isRuleRedirect(r) {
			ruleRedirectInfo = append(ruleRedirectInfo, r)
		} else {
			plainRedirects = append(plainRedirects, r)
		}
	}
	redirects, err := prepareRedirects(plainRedirects)
	if err != nil {
		return "", fmt.Errorf("render vhost for %s: %w", domain.Name, err)
	}
	ruleRedirects, err := prepareRuleRedirects(ruleRedirectInfo)
	if err != nil {
		return "", fmt.Errorf("render vhost for %s: %w", domain.Name, err)
	}
	// A shared cache cannot enforce the origin's address restrictions.
	rules := domain.SiteRules
	if len(domain.IPAccessRules) != 0 {
		rules.AssetCache = false
	}
	hotlink, err := prepareHotlink(domain.HotlinkProtection)
	if err != nil {
		return "", fmt.Errorf("render vhost for %s: %w", domain.Name, err)
	}
	siteRules, err := renderSiteRules(ruleRedirects, redirects, rules, domain.StaticSite != nil, hotlink)
	if err != nil {
		return "", fmt.Errorf("render vhost for %s: %w", domain.Name, err)
	}
	rootRedirect, redirects := splitRootRedirect(redirects)
	ipRules, err := prepareIPRules(domain.IPAccessRules)
	if err != nil {
		return "", fmt.Errorf("render vhost for %s: %w", domain.Name, err)
	}
	indexMode, err := normalizeDirectoryIndexMode(domain.DirectoryIndexMode)
	if err != nil {
		return "", fmt.Errorf("render vhost for %s: %w", domain.Name, err)
	}
	indexRules, err := prepareDirectoryIndexRules(docRoot, domain.DirectoryIndexRules, protected)
	if err != nil {
		return "", fmt.Errorf("render vhost for %s: %w", domain.Name, err)
	}
	rootAuth, protectedDirs, err := splitRootAuth(protected)
	if err != nil {
		return "", fmt.Errorf("render vhost for %s: %w", domain.Name, err)
	}
	if err := validateDirectoryIndexProtectedOverlap(indexRules, protectedDirs); err != nil {
		return "", fmt.Errorf("render vhost for %s: %w", domain.Name, err)
	}
	rootScript, frontControllers := "/index.php", []frontControllerData(nil)
	if kind == kindFastCGI && domain.StaticSite == nil && rootRedirect == nil {
		rootScript, frontControllers, err = prepareFrontControllers(domain.SiteRules.FrontControllers, protectedDirs)
		if err != nil {
			return "", fmt.Errorf("render vhost for %s: %w", domain.Name, err)
		}
	}
	if err := checkLocationConflicts(redirects, protectedDirs, indexRules, frontControllers, len(errorPages) > 0); err != nil {
		return "", fmt.Errorf("render vhost for %s: %w", domain.Name, err)
	}
	socketPath, err := vhostSocketPath(tenant, domain, dirs.SocketDir)
	if err != nil {
		return "", fmt.Errorf("render vhost for %s: %w", domain.Name, err)
	}
	wafMode, err := provisioner.NormalizeWAFMode(domain.WAFMode)
	if err != nil {
		return "", fmt.Errorf("render vhost for %s: %w", domain.Name, err)
	}
	maxBody := maxBodySize(tenant, wafMode)
	wafRulesFile := ""
	if wafMode != provisioner.WAFModeOff {
		wafRulesFile = wafRulesFilePath(dirs.ModsecDir, domain.Name)
	}
	logDir, err := domlogs.TenantDir(dirs.DomlogsDir, tenant.Username)
	if err != nil {
		return "", fmt.Errorf("render vhost for %s: %w", domain.Name, err)
	}
	accessLog, err := domlogs.LogPath(logDir, domlogs.AccessLogName(domain.Name))
	if err != nil {
		return "", fmt.Errorf("render vhost for %s: %w", domain.Name, err)
	}
	errorLog, err := domlogs.LogPath(logDir, domlogs.ErrorLogName(domain.Name))
	if err != nil {
		return "", fmt.Errorf("render vhost for %s: %w", domain.Name, err)
	}

	tlsReady := domain.SSLEnabled && hasCertificate(dirs.CertDir, domain.Name)
	var certificates string
	if tlsReady {
		certificates, err = certificateDirectives(dirs.CertDir, domain.Name)
		if err != nil {
			return "", fmt.Errorf("render certificates for %s: %w", domain.Name, err)
		}
	}
	staticSite := domain.StaticSite != nil
	acmeRoot := docRoot
	var staticRules, staticPrevious, staticDirTry string
	if staticSite {
		staticDir := dirs.StaticDir
		if staticDir == "" {
			staticDir = DefaultStaticDir
		}
		site := domain.StaticSite.Site
		staticRules = filepath.Join(staticDir, site+".conf")
		staticPrevious = filepath.Join(filepath.Dir(docRoot), "previous")
		// The certificate solver writes as root and refuses links, so it
		// cannot write behind current; a parked domain has its own directory.
		acmeRoot = filepath.Join(solver.StaticWebrootBase, domain.Name)
		staticDirTry = "$uri/index.html"
		if indexMode == "enabled" {
			staticDirTry = "$uri/"
		}
	}
	data := vhostData{
		LocationIndent:      "    ",
		ServerName:          domain.Name,
		Aliases:             aliases,
		DocumentRoot:        docRoot,
		Username:            tenant.Username,
		HomeDir:             tenant.HomeDir,
		SocketPath:          socketPath,
		IsStatic:            kind == kindStatic && !staticSite,
		IsPHP:               kind == kindFastCGI && !staticSite,
		IsStaticSite:        staticSite,
		StaticRulesFile:     staticRules,
		StaticPrevious:      staticPrevious,
		StaticDirTry:        staticDirTry,
		ACMERoot:            acmeRoot,
		TLSReady:            tlsReady,
		LegacyHTTP2:         legacyHTTP2.Load(),
		Certificates:        certificates,
		AccessLogPath:       accessLog,
		ErrorLogPath:        errorLog,
		BandwidthLogPath:    filepath.Join(logDir, domlogs.BandwidthLogName),
		LimitReqZone:        fmt.Sprintf("tenant_%s", tenant.Username),
		MaxBodySize:         maxBody,
		LimitRate:           limitRate,
		RootRedirect:        rootRedirect,
		Redirects:           redirects,
		SiteRules:           siteRules,
		RootScript:          rootScript,
		FrontControllers:    frontControllers,
		RootAuth:            rootAuth,
		ProtectedDirs:       protectedDirs,
		ErrorPages:          errorPages,
		ErrorPageDir:        errorPageDir,
		Hotlink:             hotlink,
		IPRules:             ipRules,
		DirectoryIndexMode:  indexMode,
		DirectoryIndexRules: indexRules,
		WAFRulesFile:        wafRulesFile,
		SymlinkCheckFrom:    filepath.Clean(tenant.HomeDir),
		Listen:              accountListens(tenant, domain.Name),
		SharedListen:        accountListens(tenant, ""),
	}
	if data.IsPHP && provisioner.DomainPageCache(tenant, domain) {
		data.PageCacheZone = provisioner.PageCacheZone(tenant.Username)
	}

	if dirs.SharedRequestZone {
		data.SharedRequestZone = true
		data.LimitReqZone = "phpanel_static"
	}
	if site := domain.StaticSite; site != nil {
		data.Placeholder = site.Placeholder
	}
	if name := domain.CanonicalName; name != "" {
		data.ServerName, data.Aliases, data.CanonicalName = name, "", name
		names := append([]string{domain.Name}, domain.Aliases...)
		others := slices.DeleteFunc(names, func(n string) bool { return strings.EqualFold(name, n) })
		data.RedirectNames = strings.Join(others, " ")
	}

	var buf bytes.Buffer
	if err := tmpl.Execute(&buf, data); err != nil {
		return "", fmt.Errorf("render vhost for %s: %w", domain.Name, err)
	}
	return buf.String(), nil
}

func splitRootAuth(in []protectedDirectoryData) (*protectedDirectoryData, []protectedDirectoryData, error) {
	out := make([]protectedDirectoryData, 0, len(in))
	var root *protectedDirectoryData
	for _, item := range in {
		if item.LocationPath == "/" {
			// Root auth has no location block, so the location check cannot
			// catch two rules that would replace each other's user list.
			if root != nil {
				return nil, nil, fmt.Errorf("duplicate protected directory /")
			}
			copy := item
			root = &copy
			continue
		}
		out = append(out, item)
	}
	return root, out, nil
}

// reservedLocationPaths are served by the agent itself in every vhost.
var reservedLocationPaths = []string{"/.well-known/acme-challenge", "/__phpanel_errors"}

// reservedLocationPath reports whether a tenant location would take over a
// path, or a path below one, that reservedLocationPaths names.
func reservedLocationPath(path string) bool {
	path = strings.TrimRight(path, "/")
	for _, reserved := range reservedLocationPaths {
		if path == reserved || strings.HasPrefix(path, reserved+"/") {
			return true
		}
	}
	return false
}

// checkLocationConflicts refuses two locations nginx loads as one name,
// which fails nginx -t for every vhost on the node. nginx keys exact (=)
// locations apart from prefix ones, and a prefix with ^~ the same as one
// without. rootRedirect is already out of redirects: it renders as the root
// location itself.
func checkLocationConflicts(redirects []redirectData, protected []protectedDirectoryData, indexRules []directoryIndexRuleData, frontControllers []frontControllerData, errorPages bool) error {
	exact := map[string]string{}
	prefix := map[string]string{
		"/":                            "the root location",
		"/.well-known/acme-challenge/": "the ACME challenge location",
	}
	if errorPages {
		prefix["/__phpanel_errors/"] = "the error page location"
	}
	add := func(set map[string]string, modifier, path, owner string) error {
		if other, taken := set[path]; taken {
			return fmt.Errorf("%s and %s both render location %s%s", other, owner, modifier, path)
		}
		set[path] = owner
		return nil
	}
	var errs []error
	for _, r := range redirects {
		owner := "redirect " + r.SourcePath
		if r.PreservePath {
			errs = append(errs, add(prefix, "", r.SourcePath, owner))
		} else {
			errs = append(errs, add(exact, "= ", r.SourcePath, owner))
		}
	}
	for _, dir := range protected {
		owner := "protected directory " + dir.LocationPath
		errs = append(errs, add(exact, "= ", dir.ExactPath, owner), add(prefix, "", dir.PrefixPath, owner))
	}
	for _, rule := range indexRules {
		errs = append(errs, add(prefix, "", rule.PrefixPath, "directory index rule "+rule.PrefixPath))
	}
	for _, fc := range frontControllers {
		errs = append(errs, add(prefix, "", fc.PrefixPath, "front controller "+fc.PrefixPath))
	}
	return errors.Join(errs...)
}

// splitRootRedirect separates a whole-site redirect from the others.
func splitRootRedirect(in []redirectData) (*redirectData, []redirectData) {
	out := make([]redirectData, 0, len(in))
	var root *redirectData
	for _, r := range in {
		if r.SourcePath == "/" && r.PreservePath && root == nil {
			root = &r
			continue
		}
		out = append(out, r)
	}
	return root, out
}

func validateDirectoryIndexProtectedOverlap(indexRules []directoryIndexRuleData, protectedDirs []protectedDirectoryData) error {
	for _, rule := range indexRules {
		for _, protected := range protectedDirs {
			if protected.PrefixPath == "/" {
				continue
			}
			if rule.PrefixPath == protected.PrefixPath || strings.HasPrefix(rule.PrefixPath, protected.PrefixPath) {
				return fmt.Errorf("directory index rule %s overlaps protected directory %s", strings.TrimRight(rule.PrefixPath, "/"), protected.LocationPath)
			}
		}
	}
	return nil
}

func prepareRedirects(in []provisioner.HTTPRedirectInfo) ([]redirectData, error) {
	out := make([]redirectData, 0, len(in))
	for _, r := range in {
		source := strings.TrimSpace(r.SourcePath)
		if source == "" {
			source = "/"
		}
		if err := validateRedirectSource(source); err != nil {
			return nil, err
		}
		target := strings.TrimSpace(r.TargetURL)
		if err := validateRedirectTarget(target); err != nil {
			return nil, err
		}
		code := r.StatusCode
		if code == 0 {
			code = 301
		}
		switch code {
		case 301, 302, 307, 308:
		default:
			return nil, fmt.Errorf("invalid redirect status code %d", code)
		}
		if r.PreservePath {
			target = strings.TrimRight(target, "/")
		}
		out = append(out, redirectData{
			SourcePath:   source,
			TargetURL:    target,
			StatusCode:   code,
			PreservePath: r.PreservePath,
		})
	}
	return out, nil
}

func validateRedirectSource(source string) error {
	if !strings.HasPrefix(source, "/") {
		return fmt.Errorf("redirect source_path must start with /")
	}
	if strings.ContainsAny(source, "?#;${}\\") {
		return fmt.Errorf("redirect source_path contains an unsafe character")
	}
	if reservedLocationPath(source) {
		return fmt.Errorf("redirect source_path %s is reserved for the agent", source)
	}
	for _, r := range source {
		if unicode.IsControl(r) || unicode.IsSpace(r) {
			return fmt.Errorf("redirect source_path contains whitespace or control characters")
		}
	}
	return nil
}

func validateRedirectTarget(target string) error {
	if target == "" {
		return fmt.Errorf("redirect target_url is required")
	}
	if strings.ContainsAny(target, " \t\r\n$;{}\\#'\"") {
		return fmt.Errorf("redirect target_url contains an unsafe character")
	}
	u, err := url.Parse(target)
	if err != nil {
		return fmt.Errorf("redirect target_url is invalid: %w", err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return fmt.Errorf("redirect target_url must use http or https")
	}
	if u.Host == "" {
		return fmt.Errorf("redirect target_url must include a host")
	}
	return nil
}
