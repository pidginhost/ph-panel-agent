# Page Cache

nginx can cache the pages a PHP site renders for anonymous visitors. The
cache is off until the plan gives the account cache space
(`ResourceLimits.page_cache_max_bytes`) and the panel turns it on for a domain
(`Domain.page_cache`). Subdomains follow their parent domain. Static sites and
accounts on other runtimes are never cached. A static node has no PHP
accounts and refuses purges with `FAILED_PRECONDITION`. Nodes that can cache
report `page_cache_v1` in their heartbeat (see
[Node capabilities](control-channel.md#node-capabilities)); the panel offers
the cache only on those.

## Where it lives

Each account gets one cache directory, `/var/cache/nginx/phpanel/<username>`,
declared in `/etc/nginx/conf.d/phpanel-pagecache-<username>.conf`:

```nginx
fastcgi_cache_path /var/cache/nginx/phpanel/alice levels=1:2 keys_zone=ph_alice:1m max_size=<plan bytes> inactive=60m use_temp_path=off;
```

The agent creates the base directory as root with mode `0711`. nginx creates
the account directory owned by its worker user. The cache is outside every
home and jail, so a tenant can neither read nor plant entries. It is operator
disk, not tenant quota: budget the sum of the plans' cache sizes per node.
nginx's cache manager keeps each account under its `max_size` and drops pages
unused for an hour. A 1 MiB key zone holds about 8,000 pages.

The declaration is written only while a vhost of the account uses it. Turning
the cache off for the last domain, or a plan without cache space, removes it
and, once nginx has reloaded, deletes the account's cached pages. Deleting
or suspending the account does the same. Resuming starts with an empty cache.

## What is cached

The `\.php` location of a cached vhost adds:

```nginx
fastcgi_cache ph_alice;
fastcgi_cache_key "$document_root $scheme|$request_method|$host|$request_uri";
fastcgi_cache_valid 200 301 302 10m;
fastcgi_cache_bypass $ph_cache_bypass;
fastcgi_no_cache $ph_cache_bypass;
fastcgi_cache_use_stale error timeout updating http_500 http_503;
fastcgi_cache_background_update on;
fastcgi_cache_lock on;
add_header X-Cache $upstream_cache_status always;
```

Only `GET` and `HEAD` are cached, for 10 minutes unless the response's own
`Cache-Control`, `Expires` or `X-Accel-Expires` says otherwise. nginx never
stores a response that sets a cookie or sends `Cache-Control: private`,
`no-cache` or `no-store`; PHP sessions send the latter. `X-Cache` shows `HIT`,
`MISS`, `BYPASS`, `EXPIRED`, `STALE` or `UPDATING`.

The document root in the key keeps a moved domain from serving the old
site's pages. The vhost evaluates `$ph_cache_skip` on the decoded path before
internal redirects and saves it in `$ph_cache_bypass`. The following requests
neither read nor fill the cache.

- the cookies `wordpress_logged_in`, `wordpress_sec_`, `wp-postpass`,
  `comment_author`, the WooCommerce cart and session cookies, the Easy Digital
  Downloads cart cookies and `PHPSESSID`
- paths containing `/wp-login.php`, `/xmlrpc.php` or `/wp-cron.php`, or a
  `wp-admin`, `wp-json`, `cart`, `checkout` or `my-account` segment with or
  without a trailing slash
- any query string, including an empty one

A request with an `Authorization` header also skips the cache.

An application that personalises pages without a cookie or a no-cache header
would serve one visitor's page to another. That is why the cache is a
per-domain choice.

## Purging

`CacheService.PurgePageCache` deletes cached pages of an account: all of
them, the pages of given domains and every name below them, or single URLs
(both schemes, `GET` and `HEAD`). The agent reads the `KEY:` line nginx writes
in each entry to match hosts and URLs, including all variants stored for
a response with a `Vary` header. It walks the account directory without
following links and leaves files nginx is still writing. A cancelled purge
may have removed some entries and can be repeated. nginx answers the next request
for a deleted page from PHP.

A successful `AppInstallerService.UpdateWordPress` purges the whole account.
If the purge fails, the response reports the successful update and warns
that the purge needs to be retried.
WordPress does not purge on its own when a post changes; the 10-minute
lifetime and the panel's purge button cover that.
