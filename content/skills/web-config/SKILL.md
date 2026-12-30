---
name: web-config
description: "Test web deployment configuration, proxies, exposed files, HTTP methods, security headers, cache deception and subdomain takeover. OWASP WSTG Configuration and Deployment Management Testing (WSTG-CONF-01 through 12 in the master numbering; v4.2 RIA crossdomain was dropped, CONF-13 feature flags and CONF-14 cache poisoning are routed elsewhere, see the reference table) — network/platform infra config review, reverse proxy misconfigurations (frontend/backend HTTP header handling disagreements, Nginx alias-directive traversal and merge_slashes/regex-location pitfalls, Caddy matcher-bypass patterns), sensitive file extension and old/backup/unreferenced file discovery, admin interface enumeration, framework debug surfaces and leaked-secret impact (Symfony _fragment, Laravel Ignition, Spring Actuator, Django DEBUG, Werkzeug console) with framework n-day applicability triage (Next.js middleware bypass), web cache deception probing, HTTP method testing (PUT/DELETE/TRACE/CONNECT/PATCH, verb tampering, method override), HSTS, file permissions, subdomain takeover, cloud storage (S3) misconfiguration, Content-Security-Policy review and bypass, path confusion / web cache deception, and other HTTP security header misconfigurations. Use once recon has mapped the target to review how it's configured and deployed, before testing application logic itself."
cwe: [CWE-22, CWE-200, CWE-524, CWE-538, CWE-693]
---

# Web Config — Configuration & Deployment Management Testing

Confirm scope before running anything active — several techniques in the references below (HTTP DELETE, subdomain takeover claiming, file upload via PUT, debug consoles, heap dumps) are destructive, claim external resources or execute code; treat as explicitly called out and gate them. IDs follow the WSTG master checklist pinned in `skill_ref('web-methodology', 'reporting-and-standards')`: CONF-04 admin interfaces, CONF-05 methods, CONF-06 HSTS, CONF-07 file permissions, CONF-08 subdomain takeover, CONF-09 cloud storage, CONF-10 CSP, CONF-11 path confusion, CONF-12 browser security controls (v4.2 numbered several of these one to three higher). CONF-13 (feature-flag bypass) is not covered by a dedicated reference; CONF-14 (web cache poisoning) is `skill_ref('web-injection-http', 'cache-poisoning')`.

## Using the references

| Area | Reference |
|---|---|
| Network/platform (CONF-01/02) + reverse-proxy config. Also open for: Apache with rewrite rules, `<Files>` guards or PHP-FPM; CDN or edge headers (debug switches, response overrides); a load balancer that does the sign-in or an IP allow-list | `references/infra-proxy.md` |
| `.bak`, `.old` or archive names (CONF-03), `/admin` and other management paths (CONF-04), file permissions (CONF-07) | `references/files-admin.md` |
| A directory listing where a page was expected | `skill_ref('web-error-handling', 'surfaces-fuzzing')` |
| A framework debug page, or a leaked secret to turn into code execution or forgery: probe table, Symfony `_fragment`/`APP_SECRET`, Laravel Ignition/`APP_KEY`, Spring Boot `/actuator` | `references/framework-debug-php-java.md` |
| Werkzeug console, Django `DEBUG` page or `SECRET_KEY`; a framework version whose n-days to triage (Next.js middleware, React Server Components) | `references/framework-debug-python-ndays.md` |
| `Allow` listing `PUT` or `DELETE`, a method override accepted (CONF-05), HSTS (CONF-06) or other security headers missing (CONF-12) | `references/methods-headers.md` |
| A CNAME whose target answers `NoSuchBucket` or "not found" (subdomain takeover, CONF-08), an S3, Azure or GCS storage URL (CONF-09) | `references/takeover-cloud.md` |
| Next.js (`/_next/static/`, `__NEXT_DATA__`, `x-nextjs-*`, `Next-Action`): build manifest routes, source maps, Server Actions, over-fetch, Edge/Node divergence, preview mode, image optimizer SSRF/cache, NextAuth, cache boundaries | `references/framework-nextjs-blackbox.md` |
| CSP (CONF-10), path-confusion/web-cache-deception probing with victim/attacker proof (CONF-11): the origin's delimiters, then what the cache normalizes | `references/csp-cache.md` |
| WordPress, Drupal, Joomla, Magento: fingerprint, version, advisory handoff to the cve helper, misconfig classes, harmless proofs (the order for every product), scanner syntax | `references/known-products-cms-commerce.md` |
| Confluence, Jira, GitLab, SharePoint on-prem, Sitecore | `references/known-products-collab-enterprise.md` |
| Struts, Jenkins, Liferay, Grafana, Tomcat/AJP; evidence and cleanup for every product | `references/known-products-java-infra.md` |

## Next steps

Findings here (admin interfaces, exposed backups, weak headers) feed directly into `web-auth`/`web-authz` (once an admin interface or bypass is found) and `web-client-side` (CSP gaps enable the XSS/clickjacking chains tested there). `web-methodology` covers the overall WSTG framework and report structure.

- An ERP, service desk, SSO, database-manager, file-transfer, remote-support or mail-gateway product (`/OA_HTML/`, `/navpage.do`, `/cas/login`, `/realms/`, port 8069) → `skill_ref('external-methodology', 'product-front-doors')`.
