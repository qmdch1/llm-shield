# Proxy, CDN and client examples

Example configurations for running Shield behind a web server, CDN or load balancer. The steps, checks and pitfalls for each are in [docs/DEPLOYMENT.md](../../docs/DEPLOYMENT.md) (Korean: [docs/ko/deployment-recipes.md](../../docs/ko/deployment-recipes.md)).

| File | Product | Checked (December 2026) |
|---|---|---|
| [nginx/shield.conf](nginx/shield.conf) | nginx | Run with nginx 1.30.9 |
| [apache/shield.conf](apache/shield.conf) | Apache httpd 2.4 | Run with httpd 2.4.72 |
| [haproxy/haproxy.cfg](haproxy/haproxy.cfg) | HAProxy | Run with 3.2.29 |
| [caddy/Caddyfile](caddy/Caddyfile) | Caddy 2 | Run with 2.11.9 |
| [traefik/traefik.yml](traefik/traefik.yml), [traefik/shield.yml](traefik/shield.yml) | Traefik v3 | Run with 3.8.3 |
| [tomcat/setenv.sh](tomcat/setenv.sh) | Java applications on Apache Tomcat (client side) | Run in Tomcat 10.1.63, JDK 21 |
| [cloudflare/cloudflared.yml](cloudflare/cloudflared.yml) | Cloudflare Tunnel | Syntax check with `cloudflared tunnel ingress validate`; no traffic |
| [kubernetes/shield-gateway.yaml](kubernetes/shield-gateway.yaml) | Kubernetes, Gateway API | Schema check; not run in a cluster |

Before using a file:

1. Replace `llm.example.com` (the public name), `shield.example.net:8443` (where the proxy reaches Shield) and the certificate paths.
2. Lines starting with `#tls ` are for a Shield that serves HTTPS itself. Remove the prefix and follow the comment above them.
3. In Shield, list the proxy's address in `auto_block.trusted_proxies` (restart needed):

   ```yaml
   auto_block:
     trusted_proxies: ["192.0.2.10/32"]
   ```

4. If `inbound.ip_allow` is set (generated configs allow private networks only), it must contain both the clients' networks and the proxy's address.
5. Proxy the API listener only, never the admin listener (`listen.admin`).
