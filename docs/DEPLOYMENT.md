# Deploying behind a web server, CDN or load balancer

Shield is an HTTP (or HTTPS) service on `listen.api` (default `0.0.0.0:8443`). Anything that forwards HTTP can stand in front of it. This page has a recipe for the common products and a checklist for everything else. Installing Shield itself: [install guide](INSTALL.md). Korean version: [docs/ko/deployment-recipes.md](ko/deployment-recipes.md).

The example files are in [deploy/proxy/](../deploy/proxy/README.md). They use these placeholders:

| Placeholder | Meaning |
|---|---|
| `llm.example.com` | The name your applications call |
| `shield.example.net:8443` | Where the proxy reaches Shield (`127.0.0.1:8443` on the same host) |
| `#tls ` lines | For a Shield that serves HTTPS itself: remove the `#tls ` prefix and follow the comment above them |

## Pick a method

| You have | Use | Recipe | Checked by |
|---|---|---|---|
| No web server, one Shield host | Shield's own TLS (`tls:`); no proxy needed | [install guide](INSTALL.md#8-enterprise-deployment) | |
| nginx | nginx as TLS proxy | [nginx](#nginx) | Running in a container |
| Apache httpd (often the web tier in front of Tomcat) | `mod_proxy_http` | [Apache httpd](#apache-httpd) | Running in a container |
| Java applications on Tomcat that call the LLM | Point the application at Shield | [Apache Tomcat](#apache-tomcat-and-java-applications) | Running in a container |
| Cloudflare | Tunnel, proxied DNS, Access, AI Gateway | [Cloudflare](#cloudflare) | Vendor documents (tunnel file: syntax check) |
| HAProxy | HTTP frontend and backend | [HAProxy](#haproxy) | Running in a container |
| Caddy | `reverse_proxy` | [Caddy](#caddy) | Running in a container |
| Traefik v3 | Router and service | [Traefik](#traefik) | Running in a container |
| Kubernetes | Gateway API `HTTPRoute` | [Kubernetes](#kubernetes-gateway-api) | Schema check only |
| AWS | Application Load Balancer | [AWS ALB](#aws-application-load-balancer) | Vendor documents |
| WebtoB, F5 BIG-IP, IIS ARR, anything else | Apply the checklist to your product's settings | [Common checklist](#common-checklist) | |

Versions run for these recipes (December 2026): nginx 1.30.9, Apache httpd 2.4.72, HAProxy 3.2.29, Caddy 2.11.9, Traefik 3.8.3, Tomcat 10.1.63 on JDK 21, with Shield behind them and a mock model server.

## Common checklist

| | Requirement | Details |
|---|---|---|
| a | Do not buffer streamed answers | Pass each piece on as it arrives. Do not compress `text/event-stream`: compressed sizes can give away what `stream.padding` hides. |
| b | Read/idle timeout longer than the keepalive | While a stream is silent Shield sends `: keepalive` every `stream.keepalive_s` (15 s). A non-streaming answer sends nothing until it is complete, so the timeout must also cover your longest generation (`upstream.max_response_s`, default 1800 s). The examples use 600 s. |
| c | Request body limit at least Shield's | `inbound.max_body_kb` (8192) for text. Images, audio and files travel base64 inside JSON, and such a request may reach `inbound.media.max_body_kb` (32768). Allow 32 MiB. |
| d | Client address in `X-Forwarded-For` | List the address Shield sees the proxy connect from in `auto_block.trusted_proxies`, and check `inbound.ip_allow`. See [below](#client-addresses). |
| e | Proxy the API listener only | Never proxy or publish `listen.admin` (default `127.0.0.1:9000`). |
| f | Health check `GET /healthz` | No authentication; `200` with `ok`. |
| g | No way around Shield | Clients must not reach the LLM server directly: bind it to loopback or firewall its port. |
| h | TLS | End it at the proxy and reach Shield over loopback or a private network, or proxy to Shield's own TLS with your internal CA. See [below](#tls-between-the-proxy-and-shield). |

Also check these; they cause most of the surprises:

| | Behaviour of Shield | What to do |
|---|---|---|
| i | An idle connection is closed after `inbound.http.header_read_timeout_s` (10 s) | Set the proxy's idle keep-alive to Shield below that (the examples use 5 s), or raise the setting (restart). Otherwise a reused connection can fail with 502. |
| j | An `Upgrade` header is refused (`400 upgrade_not_supported`). The one exception is an HTTP/1.1 offer of `h2c` alone (the JDK `HttpClient` sends one on `http://` URLs): Shield ignores it and answers over HTTP/1.1 | Do not forward `Upgrade` / `Connection: upgrade`; remove WebSocket snippets copied from other sites. |
| k | Only `Authorization: Bearer` is accepted | The proxy must pass the header through and must not add its own `Basic` credentials to it. |
| l | Browser requests are checked (`Origin`, `Host`) | If a web page calls Shield through the proxy, add the public name to `inbound.http.browser.allowed_hosts` and the page's origin to `allowed_origins` (reload). Otherwise `403 origin_not_allowed`. SDKs and `curl` are not affected. |
| m | `inbound.http.body_read_timeout_s` (30 s) is the total time to receive a body | A proxy that streams uploads passes slow clients on to Shield; raise it (restart) for large files over slow links. nginx buffers request bodies by default. |
| n | The response checks hold back the end of the text | A short answer can arrive in one piece at the end. Test streaming with a long answer before blaming the proxy. |
| o | Native Ollama streams (`/api/chat`, `/api/generate`, NDJSON) carry no keepalive | Ollama clients parse every line as JSON, so no filler can be sent. Set the proxy's read/idle timeout for these routes to at least `upstream.timeout_s` (120 s, the wait for the model server's first answer) plus `upstream.idle_timeout_s` (300 s, the longest silence Shield accepts from it mid-stream); 600 s, as in the examples, covers both defaults. A long tool call that Shield holds back until it is complete can add to the silence. Or use the `/v1` routes, which get `: keepalive`. |

### Shield settings behind any proxy

```yaml
auto_block:
  trusted_proxies: ["192.0.2.10/32"]   # the proxy, as Shield sees it (restart)
inbound:
  http:
    browser:                           # only when browsers call Shield through the proxy (reload)
      allowed_hosts: ["llm.example.com"]
      allowed_origins: ["https://chat.example.com"]
```

### What a client without a key sees

| Request | Default | With `auth.check_before_routing: true` |
|---|---|---|
| A path Shield serves | `401` | `401` |
| A wrong method on a served path | `405` with `Allow` | `401` |
| A path Shield does not serve | `404` with the list of served routes | `401` (the same answer as a served path) |
| CORS preflight (`OPTIONS` with `Origin` and `Access-Control-Request-Method`) from an allowed origin | The same `204` for every path, served or not | The same |
| `GET /healthz` | `200` | `200` |

`auth.check_before_routing` (default `false`, reloads) checks the key or JWT before Shield looks at the path, as `auth.cloudflare_access` does with its token: a client without valid credentials cannot tell which routes exist. With a valid key the answers are as in the default column. A request to a path that is not served still raises its event (`admin_endpoint_probe` for an admin or scanner path, `path_not_allowed` otherwise); a request to a probe path earns one block-list strike (the probe), not an authentication failure on top. Every other refusal counts as an authentication failure (`auto_block.auth_failure_threshold`), so a front-end without a key that polls `/health` or `/api/tags` is counted too. It is off by default because the `404` that lists the served routes helps clients with a wrong base URL, and because such polls would then count as authentication failures. With `auth.required: false` only wrong credentials are refused before the route.

### Outbound connections and proxies

| Connection | Proxy |
|---|---|
| Upstream model server, guard model (`guard.endpoint`), webhooks, cluster peers | Always direct. `HTTP_PROXY`, `HTTPS_PROXY` and `ALL_PROXY` are never read |
| Signing keys (`auth.jwt.jwks_url`, `auth.cloudflare_access`, `admin.jwt.jwks_url`) | `auth.key_fetch_proxy` when set ([below](#cloudflare-access-in-front)); never the environment |
| `shield models fetch` (a command, not the server) | Reads `HTTPS_PROXY` / `https_proxy`, `ALL_PROXY` and `NO_PROXY` like curl, and prints the proxy it uses before downloading (without its user name and password) |

Earlier versions sent guard model calls through a proxy named in the environment. When one of these variables names a proxy for `guard.endpoint`, Shield logs a warning at startup and `shield doctor` reports `guard.proxy`: the guard model receives every prompt, so run it where Shield reaches it directly (or list its host in `NO_PROXY` to silence the note when it is reachable). Errors of these connections are logged without the user name and password of any URL in them.

### Client addresses

Shield reads the client address from `X-Forwarded-For` only. It does not read `Forwarded`, `X-Real-IP`, `True-Client-IP` or `CF-Connecting-IP`. The header counts only when the TCP peer is in `auto_block.trusted_proxies`. Shield walks it from right to left, skips trusted addresses and takes the first other one, so list every hop of a chain (CDN, load balancer, web server). A range that covers every address is refused.

Without this setting every client looks like the proxy: they share rate limits, `ip_allow` and `allowed_ips` cannot tell them apart, and one attacker can get the proxy's address blocked for everyone. If the proxy runs on the Shield host, `127.0.0.1/32` also lets any local process claim any address.

**Client allow list.** A configuration written by `shield init`, `start` or `setup` for a non-loopback address allows private networks only (`inbound.ip_allow`). With a list set, both the client address and the proxy's address must be in it. A client with a public address, for example one coming through a CDN, gets `403 request_blocked` (event `ip_denied`). Add the networks with `shield set allow <cidr>` (the proxy's too), or remove the list with `shield unset allow all` when API keys and a firewall protect Shield. Then `shield reload`.

### TLS between the proxy and Shield

| Layout | `shield doctor --compliance`, check TLS-01 | `shield doctor`, check `listen` | `shield init --profile enterprise` |
|---|---|---|---|
| TLS ends at a proxy on the same host; Shield on `127.0.0.1:8443` without `tls` | WARN; PASS when declared (below) | no warning | allowed |
| TLS ends at a proxy on another host; Shield on a private address without `tls` | **FAIL**; PASS when declared (below) | WARN | refused without `--tls-cert` / `--tls-key` |
| Proxy connects to Shield with TLS (`tls.enabled: true`) | PASS | no warning | allowed |

Shield cannot see the proxy. When a trusted proxy terminates TLS in front of it, declare that deployment so the compliance check can take it into account:

```yaml
listen:
  api: "10.0.0.5:8443"            # loopback or a private address the proxy connects to
inbound:
  http:
    tls_terminated_by_proxy: true # only read by `shield doctor --compliance`
```

TLS-01 then passes for a loopback or private (RFC 1918, IPv6 unique local) `listen.api`, and the report notes that TLS is terminated upstream. With `0.0.0.0` / `::` it warns (the plain-HTTP port may be reachable without the proxy), and with a public address it still fails. The setting changes nothing at runtime: make sure, with a firewall or the bind address, that only the proxy reaches the port. `shield --check` still warns `TLS is disabled`. Where a review requires encryption on every hop, use the third layout.

If Shield requires client certificates (`tls.client_ca` with `client_auth: required`), give the proxy one:

| Proxy | Setting |
|---|---|
| nginx | `proxy_ssl_certificate`, `proxy_ssl_certificate_key` |
| Apache httpd | `SSLProxyMachineCertificateFile` (certificate and key in one file) |
| HAProxy | `crt <file>` on the `server` line |
| Caddy | `tls_client_auth <cert> <key>` in `transport http` |
| Traefik | `serversTransports.<name>.certificates` |

These client-certificate settings come from the vendors' documents and were not run for this page.

### Check commands

The "check that it works" tables below use these. Replace the name, the key and `<MODEL>`.

```sh
# health
curl -i https://llm.example.com/healthz

# streaming: the data: lines must arrive over time, not all at the end
curl -N https://llm.example.com/v1/chat/completions -H "Authorization: Bearer $API_KEY" \
  -H 'content-type: application/json' \
  -d '{"model":"<MODEL>","stream":true,"messages":[{"role":"user","content":"Write 20 sentences about the sea."}]}'

# client address, on the Shield host: your address, not the proxy's
shield requests --limit 1

# body limit: a 5 MB request must not get 413 from the proxy
python3 -c 'import json;print(json.dumps({"model":"<MODEL>","messages":[{"role":"user","content":"hello"}]})+" "*5000000)' > big.json
curl -s -o /dev/null -w '%{http_code}\n' https://llm.example.com/v1/chat/completions \
  -H "Authorization: Bearer $API_KEY" -H 'content-type: application/json' --data-binary @big.json
```

## nginx

**Use it when** you already run nginx, or want a small TLS proxy in front of Shield.

| Step | What to do | Setting or command |
|---|---|---|
| 1 | Put the certificate for the public name in place | `/etc/nginx/tls/llm.example.com.crt`, `.key` |
| 2 | Copy [nginx/shield.conf](../deploy/proxy/nginx/shield.conf) and set the names | `/etc/nginx/conf.d/shield.conf` |
| 3 | Tell Shield about the proxy, then restart Shield | `auto_block.trusted_proxies` |
| 4 | RHEL family with SELinux: let nginx open connections | `sudo setsebool -P httpd_can_network_connect 1` |
| 5 | Check and apply | `sudo nginx -t && sudo nginx -s reload` |
| 6 | Only if Shield serves HTTPS: use `https://`, remove `#tls `, copy the CA | `proxy_ssl_verify on` (off by default) |

```nginx
# LLM Shield behind nginx (TLS to clients ends here).
# Install: /etc/nginx/conf.d/shield.conf, then `nginx -t && nginx -s reload`.
# Guide: docs/DEPLOYMENT.md#nginx

upstream llm_shield {
    # Shield's API listener (listen.api). On the same host: 127.0.0.1:8443.
    server shield.example.net:8443;
    keepalive 32;
    # Shield closes an idle connection after 10 s
    # (inbound.http.header_read_timeout_s): drop it here first.
    keepalive_timeout 5s;
}

server {
    listen 443 ssl;
    http2 on;
    server_name llm.example.com;

    ssl_certificate     /etc/nginx/tls/llm.example.com.crt;
    ssl_certificate_key /etc/nginx/tls/llm.example.com.key;
    ssl_protocols       TLSv1.2 TLSv1.3;

    # Images and files travel base64 inside JSON; Shield takes up to
    # inbound.media.max_body_kb (32 MiB). The nginx default, 1m, answers
    # 413 to most of them.
    client_max_body_size 32m;

    location / {
        proxy_pass         http://llm_shield;
        proxy_http_version 1.1;
        proxy_set_header   Connection "";
        proxy_set_header   Host              $host;
        proxy_set_header   X-Forwarded-For   $proxy_add_x_forwarded_for;
        proxy_set_header   X-Forwarded-Proto $scheme;

        # Streamed answers: pass every piece on as it arrives.
        proxy_buffering    off;
        # Longest silence between two reads (not the whole answer). Streams
        # get a keepalive from Shield every 15 s; a non-streaming answer
        # sends nothing until it is complete. Native Ollama streams (/api/*)
        # get no keepalive: 600 s covers Shield's default upstream limits.
        proxy_read_timeout 600s;
        proxy_send_timeout 600s;

        # Shield serves HTTPS itself (tls.enabled: true): change http:// to
        # https:// in proxy_pass above and remove "#tls " below.
        #tls proxy_ssl_trusted_certificate /etc/nginx/tls/shield-ca.crt;
        #tls proxy_ssl_verify              on;
        #tls proxy_ssl_verify_depth        2;
        #tls proxy_ssl_server_name         on;
        #tls proxy_ssl_name                shield.example.net;
    }
}
```

| Check | How | Expected |
|---|---|---|
| Configuration | `sudo nginx -t` | No errors |
| Health | `curl -i https://llm.example.com/healthz` | `200`, `ok` |
| Streaming | [streaming command](#check-commands) | Text arrives piece by piece |
| Client address | `shield requests --limit 1` | Your address, not the proxy's |
| Body limit | [5 MB request](#check-commands) | Not `413` |
| Admin not exposed | `curl -i https://llm.example.com/admin/status` | `404` |

| Pitfall | What happens |
|---|---|
| `client_max_body_size` left at its default, 1m | `413` for most images and files (seen with a 5 MB request) |
| `proxy_buffering` left on | nginx collects the answer before sending it (Shield's event streams ask it not to; keep the setting off anyway) |
| `proxy_read_timeout` left at 60 s | Streams survive thanks to the keepalive, but a non-streaming answer that takes longer is cut. With `stream.keepalive_s: 0` silent streams are cut too |
| nginx older than 1.29.7 without `proxy_http_version 1.1` | HTTP/1.0 to Shield, no connection reuse |

## Apache httpd

**Use it when** Apache httpd is your web tier, for example in front of Tomcat.

| Step | What to do | Setting or command |
|---|---|---|
| 1 | Enable the modules | Debian/Ubuntu: `sudo a2enmod ssl proxy proxy_http headers`; RHEL: `sudo dnf install mod_ssl` |
| 2 | Copy [apache/shield.conf](../deploy/proxy/apache/shield.conf) and set the names and certificate paths | `/etc/httpd/conf.d/shield.conf`, or `/etc/apache2/sites-available/shield.conf` then `sudo a2ensite shield` |
| 3 | Tell Shield about the proxy, then restart Shield | `auto_block.trusted_proxies` |
| 4 | RHEL family with SELinux: let httpd open connections | `sudo setsebool -P httpd_can_network_connect 1` |
| 5 | Check and apply | `sudo apachectl configtest && sudo systemctl reload httpd` (`apache2` on Debian/Ubuntu) |
| 6 | Only if Shield serves HTTPS: use `https://`, remove `#tls `, copy the CA | `SSLProxyEngine on`, `SSLProxyVerify require` |

```apache
# LLM Shield behind Apache httpd 2.4 (TLS to clients ends here).
# Modules: ssl, proxy, proxy_http, headers (Debian/Ubuntu: `a2enmod ssl proxy
# proxy_http headers`; RHEL: the mod_ssl package).
# Install: /etc/apache2/sites-available/ (then `a2ensite shield`) or
# /etc/httpd/conf.d/. Guide: docs/DEPLOYMENT.md#apache-httpd

# Delete this line if your main configuration already listens on 443.
Listen 443

<VirtualHost *:443>
    ServerName llm.example.com

    SSLEngine             on
    SSLCertificateFile    /etc/httpd/tls/llm.example.com.crt
    SSLCertificateKeyFile /etc/httpd/tls/llm.example.com.key
    SSLProtocol           -all +TLSv1.2 +TLSv1.3

    # Images and files travel base64 inside JSON; Shield takes up to
    # inbound.media.max_body_kb (32 MiB).
    LimitRequestBody 33554432

    # Do not compress answers here: compressed sizes can give away what
    # Shield's stream.padding hides.
    SetEnv no-gzip 1

    ProxyRequests     Off
    ProxyPreserveHost On
    # mod_proxy_http appends the client address to X-Forwarded-For itself.
    RequestHeader set X-Forwarded-Proto "https"

    # flushpackets=on: send on each piece at once. httpd documents it for AJP
    # and FastCGI only; mod_proxy_http already forwards data as it arrives.
    # timeout: longest silence on the connection to Shield (a non-streaming
    # answer sends nothing until it is complete).
    # ttl: Shield closes an idle connection after 10 s
    # (inbound.http.header_read_timeout_s), so never reuse an older one.
    ProxyPass        "/" "http://shield.example.net:8443/" flushpackets=on timeout=600 ttl=5
    ProxyPassReverse "/" "http://shield.example.net:8443/"

    # Shield serves HTTPS itself (tls.enabled: true): change http:// to
    # https:// in the two lines above and remove "#tls " below.
    # SSLProxyVerify is "none" by default: without it the certificate is not
    # checked at all. ProxyPreserveHost must be Off here, or httpd checks
    # Shield's certificate against the public name.
    #tls ProxyPreserveHost          Off
    #tls SSLProxyEngine             on
    #tls SSLProxyVerify             require
    #tls SSLProxyVerifyDepth        2
    #tls SSLProxyCheckPeerName      on
    #tls SSLProxyCACertificateFile  /etc/httpd/tls/shield-ca.crt
</VirtualHost>
```

| Check | How | Expected |
|---|---|---|
| Configuration | `sudo apachectl configtest` | No errors |
| Health | `curl -i https://llm.example.com/healthz` | `200`, `ok` |
| Streaming | [streaming command](#check-commands) | Text arrives piece by piece |
| Client address | `shield requests --limit 1` | Your address, not the proxy's |
| Body limit | [5 MB request](#check-commands) | Not `413` |
| Admin not exposed | `curl -i https://llm.example.com/admin/status` | `404` |

| Pitfall | What happens |
|---|---|
| `SSLProxyEngine on` without `SSLProxyVerify require` | Shield's certificate is not checked: a certificate from any CA is accepted (seen in the test) |
| `ProxyPreserveHost On` with TLS to Shield | httpd compares Shield's certificate with the public name and answers `500` |
| Answers compressed by `mod_deflate` | Keep `SetEnv no-gzip 1`. In the test, deflate did not delay the events, but the sizes it produces undo `stream.padding` |
| No `timeout=` on `ProxyPass` | `Timeout` / `ProxyTimeout` applies (60 s in many packages): long non-streaming answers are cut |
| `LimitRequestBody` set lower elsewhere | `413` for images and files |
| Many concurrent streams | Each open stream holds a worker thread: size `MaxRequestWorkers` for it |

If httpd already forwards your web application to Tomcat (`mod_jk`, AJP or `mod_proxy`), leave that as it is. The LLM calls go out from Tomcat; see the next recipe.

## Apache Tomcat and Java applications

**Use it when** a Java application on Tomcat (or another WAS) calls the LLM. Tomcat is not the proxy: change where the application sends its LLM calls, and keep everything else.

| Step | What to do | Setting or command |
|---|---|---|
| 1 | Create an API key for the application and put its hash in Shield's `auth.keys`, then `shield reload` | `shield --hash-key < app.key` |
| 2 | Set the base URL | [Table below](#base-url-by-library) |
| 3 | Keep the key out of the WAR | A file only the Tomcat account can read, or your secret store |
| 4 | Private CA: make a trust store | [`keytool` commands below](#trusting-a-private-ca) |
| 5 | Copy [tomcat/setenv.sh](../deploy/proxy/tomcat/setenv.sh), adjust, restart Tomcat | `$CATALINA_BASE/bin/setenv.sh` |
| 6 | Client certificate, if `tls.client_ca` is set | `javax.net.ssl.keyStore` |
| 7 | Allow for long answers | Client timeout of several minutes; prefer streaming |

### Base URL by library

| Library | Setting | Ends with `/v1`? |
|---|---|---|
| OpenAI Java SDK | `.baseUrl(...)`, or `fromEnv()` with `OPENAI_BASE_URL` or `-Dopenai.baseUrl` | yes |
| Spring AI 2.x | `spring.ai.openai.base-url` | yes |
| Spring AI 1.x | `spring.ai.openai.base-url` | **no** (Spring AI adds `/v1/chat/completions`) |
| LangChain4j | `OpenAiChatModel.builder().baseUrl(...)` | yes |
| `java.net.http.HttpClient` | the full URL, `.../v1/chat/completions` | |

```java
// OpenAI Java SDK
OpenAIClient client = OpenAIOkHttpClient.builder()
        .baseUrl("https://llm.example.com/v1")
        .apiKey(System.getenv("OPENAI_API_KEY"))
        .timeout(Duration.ofMinutes(10))
        .build();

// LangChain4j
OpenAiChatModel model = OpenAiChatModel.builder()
        .baseUrl("https://llm.example.com/v1")
        .apiKey(System.getenv("OPENAI_API_KEY"))
        .modelName("<MODEL>")
        .timeout(Duration.ofMinutes(10))
        .build();
```

```properties
# Spring AI 2.x, application.properties
spring.ai.openai.base-url=https://llm.example.com/v1
spring.ai.openai.api-key=${OPENAI_API_KEY}
spring.ai.openai.timeout=10m
```

```java
// Plain JDK. On an http:// URL the default version offers an h2c upgrade;
// Shield ignores the offer and answers over HTTP/1.1. HTTP_1_1 saves the
// extra headers (and is required with Shield versions before this change,
// which answer the offer with 400 upgrade_not_supported).
HttpClient client = HttpClient.newBuilder()
        .version(HttpClient.Version.HTTP_1_1)
        .connectTimeout(Duration.ofSeconds(5))
        .build();
HttpRequest request = HttpRequest.newBuilder(URI.create(System.getenv("OPENAI_BASE_URL") + "/chat/completions"))
        .header("Authorization", "Bearer " + System.getenv("OPENAI_API_KEY"))
        .header("Content-Type", "application/json")
        .timeout(Duration.ofMinutes(10))   // until the response headers arrive
        .POST(HttpRequest.BodyPublishers.ofString(body))
        .build();
```

Libraries that use the JDK client for a plain `http://` URL work with the default version too. With `https://` the version does not matter.

### Trusting a private CA

Make a separate trust store: a copy of the JDK's `cacerts` plus your CA. The application keeps trusting public CAs, the JDK stays untouched, and a JDK update does not remove your CA. The CA is the one that signed the certificate of the server the application calls (your proxy, or Shield).

```sh
cp "$JAVA_HOME/lib/security/cacerts" cacerts.copy
keytool -importkeystore -srckeystore cacerts.copy -srcstorepass changeit \
  -destkeystore shield-truststore.p12 -deststoretype PKCS12 -deststorepass changeit
keytool -importcert -noprompt -alias llm-shield-ca -file shield-ca.crt \
  -keystore shield-truststore.p12 -storetype PKCS12 -storepass changeit
```

Copy `shield-truststore.p12` to `$CATALINA_BASE/conf/`. The setting applies to the whole JVM, every application in that Tomcat included.

For a client certificate, pack it with its key and uncomment the `keyStore` lines:

```sh
openssl pkcs12 -export -in client.crt -inkey client.key -name llm-app -out shield-client.p12
```

### Where Tomcat reads the settings

```sh
# shellcheck shell=sh
# Apache Tomcat: $CATALINA_BASE/bin/setenv.sh, for Java applications that call
# the LLM through Shield. Tomcat is not the proxy: only the outbound LLM call
# changes. Guide: docs/DEPLOYMENT.md#apache-tomcat-and-java-applications

# Read by the OpenAI Java SDK's fromEnv(), and by Spring AI 2.x when no base
# URL is configured. Use your proxy's name, or Shield's own address.
export OPENAI_BASE_URL="https://llm.example.com/v1"

# The API key stays in a file only the Tomcat account can read.
if [ -r "$CATALINA_BASE/conf/shield-api-key" ]; then
    OPENAI_API_KEY="$(cat "$CATALINA_BASE/conf/shield-api-key")"
    export OPENAI_API_KEY
fi

# Private CA: a copy of the JDK's cacerts plus your CA (commands in the guide).
# "changeit" is the JDK's default; a trust store holds certificates only.
CATALINA_OPTS="$CATALINA_OPTS -Djavax.net.ssl.trustStore=$CATALINA_BASE/conf/shield-truststore.p12"
CATALINA_OPTS="$CATALINA_OPTS -Djavax.net.ssl.trustStorePassword=changeit"
CATALINA_OPTS="$CATALINA_OPTS -Djavax.net.ssl.trustStoreType=PKCS12"

# Only when the server you call requires a client certificate (tls.client_ca).
# The key store holds the private key: give it a password of its own and make
# it readable by the Tomcat account only (other accounts on the host can see
# this password in the process list).
# CATALINA_OPTS="$CATALINA_OPTS -Djavax.net.ssl.keyStore=$CATALINA_BASE/conf/shield-client.p12"
# CATALINA_OPTS="$CATALINA_OPTS -Djavax.net.ssl.keyStorePassword=<key store password>"
# CATALINA_OPTS="$CATALINA_OPTS -Djavax.net.ssl.keyStoreType=PKCS12"

# JDK HttpClient: drop idle connections before Shield does (10 s).
CATALINA_OPTS="$CATALINA_OPTS -Djdk.httpclient.keepalive.timeout=5"
export CATALINA_OPTS
```

On Windows use `bin\setenv.bat` (not run for this page):

```bat
set "OPENAI_BASE_URL=https://llm.example.com/v1"
set /p OPENAI_API_KEY=<"%CATALINA_BASE%\conf\shield-api-key"
set CATALINA_OPTS=%CATALINA_OPTS% "-Djavax.net.ssl.trustStore=%CATALINA_BASE%\conf\shield-truststore.p12"
set CATALINA_OPTS=%CATALINA_OPTS% -Djavax.net.ssl.trustStorePassword=changeit -Djavax.net.ssl.trustStoreType=PKCS12
set CATALINA_OPTS=%CATALINA_OPTS% -Djdk.httpclient.keepalive.timeout=5
```

A Tomcat started as a Windows service, or by a distribution's systemd unit, may not run `setenv`. Set the same options where your service takes them (for the Windows service: its Java options, `++JvmOptions`).

| Check | How | Expected |
|---|---|---|
| Options reached the JVM | `jcmd <PID> VM.system_properties \| grep -E 'trustStore\|keepalive'` | Your values |
| The call works | Run one LLM function of the application | An answer, not `PKIX path building failed` |
| It went through Shield | `shield requests --limit 1` on the Shield host | A record with the Tomcat host's address |

| Pitfall | What happens |
|---|---|
| Private CA not in the trust store | `SSLHandshakeException: PKIX path building failed` |
| JDK `HttpClient` to `http://` with the default HTTP version, against an older Shield | `400 upgrade_not_supported` (current versions ignore the h2c offer) |
| Idle connections kept longer than Shield's 10 s (JDK default 30 s) | Occasional errors on the first call after a pause |
| Spring AI 1.x base URL with `/v1` | `/v1/v1/chat/completions`, `404` |

Tested: the `setenv.sh` above and the JDK client inside Tomcat, over HTTPS with a private CA. The SDK, Spring AI and LangChain4j lines follow their documents and were not run.

## Cloudflare

Cloudflare ends TLS at its edge, so **prompts and answers are readable there**. Check that your data rules allow this before using any option below. None of them was run for this page; the settings follow Cloudflare's documents as of December 2026.

| Option | Use it when |
|---|---|
| [Tunnel](#cloudflare-tunnel) (recommended) | You want Cloudflare in front without opening an inbound port |
| [Proxied DNS](#proxied-dns-to-a-public-origin) | Shield, or a proxy in front of it, already has a public address |
| [Access](#cloudflare-access-in-front) | Only known services or people may reach the hostname (with either of the above); Shield can verify the Access token itself |
| [AI Gateway](#ai-gateway-as-shields-upstream) | The model is at a provider and you want Cloudflare between Shield and it |

### Cloudflare Tunnel

| Step | What to do | Setting or command |
|---|---|---|
| 1 | Install `cloudflared` on the Shield host; create the tunnel | `cloudflared tunnel login`, `cloudflared tunnel create <NAME>` |
| 2 | Keep Shield on loopback | `listen.api: "127.0.0.1:8443"` |
| 3 | Copy [cloudflare/cloudflared.yml](../deploy/proxy/cloudflare/cloudflared.yml); set the tunnel id and hostname | `/etc/cloudflared/config.yml` |
| 4 | Trust `cloudflared`, then restart Shield | `auto_block.trusted_proxies: ["127.0.0.1/32"]` |
| 5 | Allow the clients: they now have public addresses ([allow list](#client-addresses)) | `shield set allow <cidr>` (keep `127.0.0.0/8`), or `shield unset allow all` |
| 6 | Check, publish the name, run as a service | `cloudflared tunnel ingress validate`, `cloudflared tunnel route dns <NAME> llm.example.com`, `sudo cloudflared --config /etc/cloudflared/config.yml service install` |

```yaml
# LLM Shield behind Cloudflare Tunnel (locally managed tunnel).
# Install: /etc/cloudflared/config.yml on the Shield host; check with
# `cloudflared tunnel ingress validate`. No inbound port is opened.
# Clients now have public addresses: check Shield's inbound.ip_allow.
# Guide: docs/DEPLOYMENT.md#cloudflare-tunnel

# Replace with the id and credentials file of your tunnel.
tunnel: 00000000-0000-0000-0000-000000000000
credentials-file: /etc/cloudflared/00000000-0000-0000-0000-000000000000.json

ingress:
  - hostname: llm.example.com
    # Shield's API listener (listen.api). Never the admin listener.
    service: http://127.0.0.1:8443
    originRequest:
      # Shield closes an idle connection after 10 s
      # (inbound.http.header_read_timeout_s): drop it here first.
      keepAliveTimeout: 5s
      # Shield serves HTTPS itself: change http:// to https:// above and
      # remove "#tls " below.
      #tls originServerName: shield.example.net
      #tls caPool: /etc/cloudflared/shield-ca.pem
      # With a Cloudflare Access application on this hostname, cloudflared
      # can also refuse requests that carry no valid Access token:
      # access:
      #   required: true
      #   teamName: your-team-name
      #   audTag: ["your-access-application-aud-tag"]
      # Shield can check the same token itself: auth.cloudflare_access.
  - service: http_status:404
```

### Proxied DNS to a public origin

| Step | What to do | Setting or command |
|---|---|---|
| 1 | Add a proxied DNS record for the public name | Cloudflare dashboard, DNS |
| 2 | Serve HTTPS on a port Cloudflare forwards (443, 8443, ...) | A proxy from this page, or Shield's own `tls` |
| 3 | Set SSL mode Full (strict) and install an Origin CA certificate | `tls.cert`, `tls.key` (only Cloudflare trusts this CA) |
| 4 | Let only Cloudflare in | Firewall to the ranges below, or Authenticated Origin Pulls with your own certificate (`tls.client_ca`, `client_auth: required`) |
| 5 | Trust Cloudflare's ranges, then restart Shield | `auto_block.trusted_proxies`: every range, plus your own proxy if one is in between |
| 6 | Check `inbound.ip_allow`: if it is set, it needs Cloudflare's ranges as well as the clients' networks | [Allow list](#client-addresses) |

The ranges are at <https://www.cloudflare.com/ips-v4> and <https://www.cloudflare.com/ips-v6>. Do not copy them from anywhere else. To refresh, fetch both files on a schedule, compare them with your configuration and firewall, and apply changes (Shield needs a restart for `trusted_proxies`):

```sh
curl -fsS https://www.cloudflare.com/ips-v4; echo; curl -fsS https://www.cloudflare.com/ips-v6
```

Other Cloudflare customers reach your origin from the same ranges, so an address filter proves only that the request came through Cloudflare. Authenticated Origin Pulls with your own certificate proves it came through your zone.

### Cloudflare Access in front

| Step | What to do | Setting or command |
|---|---|---|
| 1 | Create an Access application for the hostname and a service token | Policy action **Service Auth** |
| 2 | Send the token with every request | Headers `CF-Access-Client-Id`, `CF-Access-Client-Secret` |
| 3 | Keep Shield's API keys | `Authorization: Bearer` as before |

```python
client = OpenAI(base_url="https://llm.example.com/v1", api_key=key,
                default_headers={"CF-Access-Client-Id": cf_id, "CF-Access-Client-Secret": cf_secret})
```

Java: `.putHeader(name, value)` on the OpenAI SDK builder, `.customHeaders(Map.of(...))` on LangChain4j.

Shield can verify the `Cf-Access-Jwt-Assertion` header that Access adds to every request it lets through. Then a request that did not pass Access, for example one that reaches the origin directly, is refused even with a valid API key:

```yaml
auth:
  cloudflare_access:
    team_domain: your-team-name.cloudflareaccess.com
    audience: ["<the application's AUD tag>"]   # Access, application, Overview
    # key: sso-users   # optional, see below
```

| | |
|---|---|
| What is checked | RS256 signature with a key from `https://<team_domain>/cdn-cgi/access/certs` (fetched by Shield, cached, fetched again for an unknown key id at most every 30 s), `iss` = `https://<team_domain>`, `aud` contains one of `audience`, `exp` / `nbf` with 30 s of clock skew (`leeway_s`) |
| When it fails | Missing or several headers, a bad signature or claim, an unknown key id, keys that cannot be fetched and none cached: `401`, counted like a wrong key |
| Identity | `email`, or `common_name` (the client id) for a service token. It is the request's user in events and `shield requests` |
| Without `key` (default) | The token is required **in addition** to Shield's own authentication: clients still send `Authorization: Bearer` with a Shield key (or `auth.jwt` token) |
| With `key: <auth.keys id>` | A request with a valid token and no `Authorization` header is served under that key's policy (models, limits, quota, `allowed_ips`), each identity with its own rate-limit bucket. A request that sends `Authorization` is checked as usual |

Shield fetches the keys from `https://<team_domain>` directly (an outbound firewall must allow it). A host that reaches the internet only through an HTTP proxy names it in `auth.key_fetch_proxy` (below). `/healthz` needs no token. Every other path needs it once the section is set, and it is checked before Shield looks at the path: without a valid token, a path Shield serves and one it does not get the same `401`, so a client that did not pass Access cannot tell which paths exist (a probe of an admin path is still recorded as `admin_endpoint_probe`, and earns one block-list strike, not an authentication failure on top). CORS preflights need no token and get the same answer for every path. Set the section only when every client comes through Access. Requiring the token as well as a key is the default because it keeps two independent checks; with `key`, Access alone decides who gets in. With a tunnel, `originRequest.access` can also make `cloudflared` check the token.

```yaml
auth:
  # Only for a host without direct internet access. Used for the Access
  # certs and auth.jwt.jwks_url; nothing else goes through it.
  key_fetch_proxy: "http://proxy.example.com:3128"
  # key_fetch_proxy: "http://${KEY_PROXY_USER}:${KEY_PROXY_PASSWORD}@proxy.example.com:3128"
```

| | |
|---|---|
| Form | `http://host:port` or `https://host:port`, no path; checked when the configuration loads (the value is not repeated in the error) |
| HTTPS key URLs | Tunnelled with `CONNECT`; the key server's certificate is verified as without a proxy |
| `user:password@` | Sent to the proxy only, as `Proxy-Authorization: Basic`. Admin API configuration previews show the proxy's scheme and host only; keep the credentials in the environment (`${VAR}`) |
| Environment | `HTTP_PROXY`, `HTTPS_PROXY` and `NO_PROXY` are not read; without `key_fetch_proxy` the keys are fetched directly |
| Keys it fetches | `auth.jwt.jwks_url`, the `auth.cloudflare_access` certs and `admin.jwt.jwks_url` (administrator single sign-on) |
| Change | Reloads (`shield reload`); the key caches start over. For `admin.jwt` the change applies at restart |

### AI Gateway as Shield's upstream

Shield sends the provider credential itself: `upstream.api_key` as `Authorization: Bearer`. Client keys and client headers are not forwarded; headers a gateway needs come from `upstream.headers`. Cloudflare's REST API takes a plain bearer token, and `cf-aig-gateway-id` picks the gateway (the account's `default` gateway without it):

```yaml
upstream:
  url: "https://api.cloudflare.com/client/v4/accounts/<ACCOUNT_ID>/ai"
  api_key: ${CLOUDFLARE_API_TOKEN}
  headers:
    cf-aig-gateway-id: { value: "<GATEWAY_ID>" }
    # An authenticated gateway on gateway.ai.cloudflare.com takes its token in
    # its own header; keep it out of the file:
    # cf-aig-authorization: { secret: "Bearer ${CF_AIG_TOKEN}" }
```

Each entry has `value` (shown like any setting) or `secret` (written like `upstream.api_key`, usually `${VAR}`; never logged, redacted in the admin API's configuration previews). Hop-by-hop headers, `Host`, `Content-Length`, `Transfer-Encoding` and the headers Shield sets itself (`Authorization`, `Accept`, `Accept-Encoding`, `Content-Type`, `Content-Encoding`, `Expect`, `X-Request-Id`, `X-Shield-*`) are refused when the configuration loads. The headers go with every request Shield proxies to the upstream, with the refusal-integrity probe and with the upstream probe of `shield doctor`; a change takes effect after a restart.

By default Shield appends the client path (`/v1/chat/completions`, `/v1/models`, ...) to `upstream.url`; the REST API above works that way, with model names of the form `@cf/author/model`. The gateway's OpenAI-compatible endpoint `https://gateway.ai.cloudflare.com/v1/<ACCOUNT_ID>/<GATEWAY_ID>/compat` already stands for `/v1` (chat completions are at `.../compat/chat/completions`). For it, `upstream.url_replaces_v1: true` replaces the client path's `/v1` with `upstream.url` instead of appending it:

```yaml
upstream:
  url: "https://gateway.ai.cloudflare.com/v1/<ACCOUNT_ID>/<GATEWAY_ID>/compat"
  url_replaces_v1: true        # /v1/chat/completions -> .../compat/chat/completions
  api_key: ${PROVIDER_API_KEY} # sent as Authorization: Bearer
  headers:
    cf-aig-authorization: { secret: "Bearer ${CF_AIG_TOKEN}" }   # authenticated gateway
```

| | |
|---|---|
| Paths | Only a leading `/v1` segment is replaced (`/v1/models` -> `<url>/models`); every request Shield sends upstream, the integrity probe (`integrity_probe`) and the upstream probe of `shield doctor` follow it |
| Needs | `upstream.flavor: openai` (the default) and an `upstream.url` with a path; refused at load otherwise |
| Change | Restart, like `upstream.url` |
| Default `false` | Existing configurations are unchanged. Shield warns when `upstream.url` ends in `/v1` without it (requests would go to `.../v1/v1/...`) |

The same option fits any OpenAI-compatible base that carries its own prefix, for example a provider-native gateway URL (`.../<GATEWAY_ID>/openai`). Model names on `compat` name the provider. This was not run against Cloudflare: check one request before relying on it, `/v1/models` included. Prompts leave your network.

### Check that it works

| Check | How | Expected |
|---|---|---|
| Health | `curl -i https://llm.example.com/healthz` | `200`, `ok` |
| Streaming | [streaming command](#check-commands) | Text arrives piece by piece |
| Client address | `shield requests --limit 1` | Your address, not the proxy's |
| Body limit | [5 MB request](#check-commands) | Not `413` |
| Admin not exposed | `curl -i https://llm.example.com/admin/status` | `404` (`401` with `auth.cloudflare_access` and no Access token, or with `auth.check_before_routing`) |

### Pitfalls

| Pitfall | What happens | What to do |
|---|---|---|
| Proxy read timeout, 125 s by default | `524` | Streams survive (keepalive every 15 s). A non-streaming answer over 125 s does not: stream it. Native Ollama streams have no keepalive ([checklist o](#common-checklist)): use the `/v1` routes through Cloudflare. Enterprise plans can raise the limit |
| Request body limit of the plan (Free and Pro 100 MB, Business 200 MB) | `413` | Above Shield's 32 MiB, so nothing to do |
| Bot Fight Mode | API clients can be challenged; it cannot be skipped by a WAF rule | Turn it off for the zone |
| WAF managed rules, rate limiting, challenges | Prompts that contain code or SQL are blocked; SDKs cannot solve a challenge | A WAF custom rule with the Skip action for `http.host eq "llm.example.com"`. This removes those protections for the API name; Shield still inspects the requests |
| Cache rules that cache everything | Answers or errors could be cached | No cache rules for `/v1/*` (POST is not cached by default) |
| Compression | None for `text/event-stream` in Cloudflare's list | Add no compression rule for the API name |

## HAProxy

**Use it when** HAProxy already balances your traffic.

| Step | What to do | Setting or command |
|---|---|---|
| 1 | Put the certificate chain and key in one file | `/etc/haproxy/tls/llm.example.com.pem` |
| 2 | Copy [haproxy/haproxy.cfg](../deploy/proxy/haproxy/haproxy.cfg) and set the names | `/etc/haproxy/haproxy.cfg` |
| 3 | Tell Shield about the proxy, then restart Shield | `auto_block.trusted_proxies` |
| 4 | Check and apply | `sudo haproxy -c -f /etc/haproxy/haproxy.cfg && sudo systemctl reload haproxy` |

```haproxy
# LLM Shield behind HAProxy (TLS to clients ends here).
# Install: /etc/haproxy/haproxy.cfg; check with `haproxy -c -f <file>`.
# Guide: docs/DEPLOYMENT.md#haproxy

global
    log stdout format raw local0
    ssl-default-bind-options ssl-min-ver TLSv1.2

defaults
    mode http
    log global
    option httplog
    timeout connect         5s
    timeout http-request    10s
    timeout http-keep-alive 10s
    # Inactivity, not total duration. Streams get a keepalive from Shield
    # every 15 s; a non-streaming answer sends nothing until it is complete.
    # Native Ollama streams (/api/*) get no keepalive: 600 s covers Shield's
    # default upstream limits.
    timeout client          600s
    timeout server          600s

frontend llm
    # The .pem holds the certificate chain followed by its private key.
    bind :443 ssl crt /etc/haproxy/tls/llm.example.com.pem alpn h2,http/1.1
    default_backend shield

backend shield
    # HAProxy appends the client address; HAProxy sets no body size limit.
    option forwardfor
    http-request set-header X-Forwarded-Proto https
    option httpchk
    http-check send meth GET uri /healthz ver HTTP/1.1 hdr Host shield.example.net
    http-check expect status 200
    # Shield's API listener (listen.api). On the same host: 127.0.0.1:8443.
    # Idle connections are purged every 5 s by default (pool-purge-delay);
    # Shield closes them after 10 s.
    server shield1 shield.example.net:8443 check
    # Shield serves HTTPS itself (tls.enabled: true): delete the server line
    # above and remove "#tls " below.
    #tls server shield1 shield.example.net:8443 check ssl verify required ca-file /etc/haproxy/tls/shield-ca.crt sni str(shield.example.net) check-sni shield.example.net
```

| Check | How | Expected |
|---|---|---|
| Configuration | `haproxy -c -f /etc/haproxy/haproxy.cfg` | No errors |
| Health | `curl -i https://llm.example.com/healthz` | `200`, `ok` |
| Streaming | [streaming command](#check-commands) | Text arrives piece by piece |
| Client address | `shield requests --limit 1` | Your address, not the proxy's |
| Body limit | [5 MB request](#check-commands) | Not `413` |
| Admin not exposed | `curl -i https://llm.example.com/admin/status` | `404` |

| Pitfall | What happens |
|---|---|
| `timeout server` / `timeout client` at the usual 30 to 60 s | Long non-streaming answers end in `504` |
| `server ... ssl verify none` | Shield's certificate is not checked |
| Without `option forwardfor` | Every client looks like HAProxy |

## Caddy

**Use it when** you want a proxy with a very short configuration.

| Step | What to do | Setting or command |
|---|---|---|
| 1 | Copy [caddy/Caddyfile](../deploy/proxy/caddy/Caddyfile) and set the names | `/etc/caddy/Caddyfile` |
| 2 | Point `tls` at your certificate (or remove the line for a public certificate) | `tls <cert> <key>` |
| 3 | Tell Shield about the proxy, then restart Shield | `auto_block.trusted_proxies` |
| 4 | Check and apply | `caddy validate --config /etc/caddy/Caddyfile && sudo systemctl reload caddy` |

```caddyfile
# LLM Shield behind Caddy (TLS to clients ends here).
# Install: /etc/caddy/Caddyfile; check with `caddy validate --config <file>`.
# Guide: docs/DEPLOYMENT.md#caddy

llm.example.com {
	# Your own certificate. Without this line Caddy obtains one from a public
	# CA, which needs the name to resolve to this host from the internet.
	tls /etc/caddy/tls/llm.example.com.crt /etc/caddy/tls/llm.example.com.key

	# Images and files travel base64 inside JSON; Shield takes up to
	# inbound.media.max_body_kb (32 MiB).
	request_body {
		max_size 32MiB
	}

	# Caddy sets X-Forwarded-For itself and flushes event streams at once, so
	# no flush_interval is needed. On the same host: http://127.0.0.1:8443.
	reverse_proxy http://shield.example.net:8443 {
		transport http {
			# Shield closes an idle connection after 10 s
			# (inbound.http.header_read_timeout_s): drop it here first.
			keepalive 5s
			# Longest silence from Shield (default: none).
			read_timeout 600s
			# Shield serves HTTPS itself (tls.enabled: true): change http://
			# to https:// above and remove "#tls " below.
			#tls tls_trust_pool file /etc/caddy/tls/shield-ca.crt
		}
	}
}
```

| Check | How | Expected |
|---|---|---|
| Configuration | `caddy validate --config /etc/caddy/Caddyfile` | No errors |
| Health | `curl -i https://llm.example.com/healthz` | `200`, `ok` |
| Streaming | [streaming command](#check-commands) | Text arrives piece by piece |
| Client address | `shield requests --limit 1` | Your address, not the proxy's |
| Body limit | [5 MB request](#check-commands) | Not `413` |
| Admin not exposed | `curl -i https://llm.example.com/admin/status` | `404` |

| Pitfall | What happens |
|---|---|
| Upstream `keepalive` at its default, 2 minutes | `502` when a connection Shield has closed is reused |
| Another proxy or CDN in front without the global `trusted_proxies` option | Caddy replaces `X-Forwarded-For`, and Shield sees that proxy as the client |
| `flush_interval -1` added | Not needed for event streams, and Caddy then keeps the request to Shield running after the client has gone |

## Traefik

**Use it when** Traefik v3 is your edge router.

| Step | What to do | Setting or command |
|---|---|---|
| 1 | Copy [traefik/traefik.yml](../deploy/proxy/traefik/traefik.yml) (static) and [traefik/shield.yml](../deploy/proxy/traefik/shield.yml) (dynamic) | `/etc/traefik/` |
| 2 | Set the names and certificate paths | `Host(...)`, `tls.certificates` |
| 3 | Tell Shield about the proxy, then restart Shield | `auto_block.trusted_proxies` |
| 4 | Restart Traefik and read its log | No errors for the file provider |

```yaml
# LLM Shield behind Traefik v3: static configuration.
# Install: /etc/traefik/traefik.yml (with shield.yml beside it).
# Guide: docs/DEPLOYMENT.md#traefik

entryPoints:
  websecure:
    address: ":443"
    transport:
      respondingTimeouts:
        # Time to read a whole request, uploads included (default 60s).
        readTimeout: 600s
    # Only when another proxy or CDN sits in front of Traefik:
    # forwardedHeaders:
    #   trustedIPs: ["192.0.2.0/24"]

providers:
  file:
    filename: /etc/traefik/shield.yml
```

```yaml
# LLM Shield behind Traefik v3: dynamic configuration (TLS to clients ends
# here). Do not add the buffering middleware: it holds back streamed answers.
# Guide: docs/DEPLOYMENT.md#traefik

http:
  routers:
    llm:
      rule: Host(`llm.example.com`)
      entryPoints: [websecure]
      service: shield
      tls: {}

  services:
    shield:
      loadBalancer:
        servers:
          # Shield's API listener (listen.api). On the same host:
          # http://127.0.0.1:8443. With tls.enabled: true use https://.
          - url: http://shield.example.net:8443
        serversTransport: shield
        healthCheck:
          path: /healthz
          interval: 10s

  serversTransports:
    shield:
      forwardingTimeouts:
        # Shield closes an idle connection after 10 s
        # (inbound.http.header_read_timeout_s): drop it here first.
        idleConnTimeout: 5s
      # Shield serves HTTPS itself: change the url above to https:// and
      # remove "#tls " below.
      #tls serverName: shield.example.net
      #tls rootCAs: [/etc/traefik/tls/shield-ca.crt]

tls:
  certificates:
    - certFile: /etc/traefik/tls/llm.example.com.crt
      keyFile: /etc/traefik/tls/llm.example.com.key
```

| Check | How | Expected |
|---|---|---|
| Configuration | `docker logs <traefik> (or journalctl -u traefik)` | No errors |
| Health | `curl -i https://llm.example.com/healthz` | `200`, `ok` |
| Streaming | [streaming command](#check-commands) | Text arrives piece by piece |
| Client address | `shield requests --limit 1` | Your address, not the proxy's |
| Body limit | [5 MB request](#check-commands) | Not `413` |
| Admin not exposed | `curl -i https://llm.example.com/admin/status` | `404` |

| Pitfall | What happens |
|---|---|
| `respondingTimeouts.readTimeout` at its default, 60 s | A request whose upload takes longer is cut |
| `idleConnTimeout` at its default, 90 s | `502` when a connection Shield has closed is reused |
| The `buffering` middleware on this router | Streamed answers arrive at the end |
| Another proxy or CDN in front without `forwardedHeaders.trustedIPs` | Traefik replaces `X-Forwarded-For`, and Shield sees that proxy as the client |

## Kubernetes (Gateway API)

**Use it when** Shield runs in a cluster. The community `ingress-nginx` controller was retired in March 2026 and gets no more fixes; use a Gateway API implementation.

| Step | What to do | Setting or command |
|---|---|---|
| 1 | Run Shield as a Deployment (label `app: llm-shield`, port 8443, readiness `GET /healthz`) with its config and keys from a Secret | Container image: [install guide](INSTALL.md#2-docker) |
| 2 | Adjust and apply [kubernetes/shield-gateway.yaml](../deploy/proxy/kubernetes/shield-gateway.yaml) | `kubectl apply -f shield-gateway.yaml` |
| 3 | Trust the gateway's pod addresses, then restart Shield | `auto_block.trusted_proxies`: the gateway pods' range |
| 4 | Keep client addresses at the gateway's `LoadBalancer` Service | `externalTrafficPolicy: Local` |
| 5 | Set the body limit and upstream idle timeout in your implementation's own policy | Gateway API has no standard field for either |

```yaml
# LLM Shield behind a Kubernetes Gateway (Gateway API).
# You bring the Gateway (TLS listener for llm.example.com) and the Shield
# Deployment (label app: llm-shield, port 8443, readiness GET /healthz).
# Guide: docs/DEPLOYMENT.md#kubernetes-gateway-api

apiVersion: v1
kind: Service
metadata:
  name: llm-shield
  namespace: llm
spec:
  selector:
    app: llm-shield
  ports:
    # The API listener only. Never add the admin port here.
    - name: api
      port: 8443
      targetPort: 8443
---
apiVersion: gateway.networking.k8s.io/v1
kind: HTTPRoute
metadata:
  name: llm-shield
  namespace: llm
spec:
  parentRefs:
    - name: public
      namespace: gateway
  hostnames:
    - llm.example.com
  rules:
    - backendRefs:
        - name: llm-shield
          port: 8443
      timeouts:
        # "0s" turns the whole-request timeout off: several implementations
        # apply it to the whole streamed answer.
        request: "0s"
---
# Only Shield may reach the model server (needs a CNI that enforces it).
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: llm-server-from-shield-only
  namespace: llm
spec:
  podSelector:
    matchLabels:
      app: llm-server
  policyTypes: [Ingress]
  ingress:
    - from:
        - podSelector:
            matchLabels:
              app: llm-shield
      ports:
        - protocol: TCP
          port: 8000
# Shield serves HTTPS itself (Gateway API 1.4 or later): remove "#tls " below
# and put the CA in the ConfigMap llm-shield-ca (key ca.crt).
#tls ---
#tls apiVersion: gateway.networking.k8s.io/v1
#tls kind: BackendTLSPolicy
#tls metadata:
#tls   name: llm-shield
#tls   namespace: llm
#tls spec:
#tls   targetRefs:
#tls     - group: ""
#tls       kind: Service
#tls       name: llm-shield
#tls   validation:
#tls     caCertificateRefs:
#tls       - group: ""
#tls         kind: ConfigMap
#tls         name: llm-shield-ca
#tls     hostname: shield.example.net
```

| Check | Command | Expected |
|---|---|---|
| Route accepted | `kubectl -n llm describe httproute llm-shield` | `Accepted` and `ResolvedRefs` are `True` |
| Health | `curl -i https://llm.example.com/healthz` | `200`, `ok` |
| Model server closed to others | From another pod, connect to `llm-server:8000` | Refused or timed out |
| Client address | `shield requests --limit 1` in the Shield pod | The client's address |

| Pitfall | What happens |
|---|---|
| A request timeout on the route | Long streams are cut by implementations that time the whole answer |
| CNI without NetworkPolicy support | The policy is accepted and does nothing |
| `externalTrafficPolicy: Cluster` | Shield can see node addresses instead of clients |
| Admin port added to the Service | The admin API becomes reachable in the cluster |

Without TLS in the pod, TLS-01 fails; with `inbound.http.tls_terminated_by_proxy: true` it warns, because the pod listens on every interface (see [above](#tls-between-the-proxy-and-shield)). The manifest was checked against the schemas, not run in a cluster.

## AWS Application Load Balancer

**Use it when** Shield runs on EC2, ECS or EKS behind an ALB. Settings from AWS documents; not run for this page.

| Step | What to do | Setting or command |
|---|---|---|
| 1 | Target group to Shield, port 8443 | HTTPS with Shield's `tls`, or HTTP |
| 2 | Health check | Path `/healthz`, success code 200 |
| 3 | HTTPS listener with your certificate | ACM |
| 4 | Raise the idle timeout (default 60 s) | Load balancer attribute `idle_timeout.timeout_seconds`, e.g. `600` |
| 5 | Keep Shield's idle connections longer than the ALB's | `inbound.http.header_read_timeout_s`, e.g. `605` (restart) |
| 6 | Keep `X-Forwarded-For` appending (the default) and trust the ALB subnets | `auto_block.trusted_proxies`: the subnet ranges; check the [allow list](#client-addresses) for clients of an internet-facing ALB |
| 7 | Security group: only the ALB may reach port 8443 | |

| Check | Command | Expected |
|---|---|---|
| Targets | Target group, Targets tab | `healthy` |
| Health | `curl -i https://llm.example.com/healthz` | `200`, `ok` |
| Client address | `shield requests --limit 1` | The client's address, not `10.x` of the ALB |

| Pitfall | What happens |
|---|---|
| Idle timeout left at 60 s | Non-streaming answers over 60 s get `504` |
| Shield closing idle connections before the ALB (10 s by default) | Sporadic `502` |
| HTTPS target group | The ALB encrypts but does not verify Shield's certificate |

Raising `header_read_timeout_s` also gives a slow client more time to send its headers. That is acceptable only because the security group lets nothing but the ALB connect.
