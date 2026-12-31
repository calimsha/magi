# The runners' way out: Squid with squid.conf, run as the image's own unprivileged user. It holds no key and mounts nothing.
# The image is pinned by digest; `magi runtime pins` names how to bump it.
FROM ubuntu/squid:7.2-26.04_stable@sha256:65ccfec8d159c3b2b2403aa9bb9ff8c011755c4d4a27049e7c56ffda5c9a5c65
COPY squid.conf /etc/squid/squid.conf
COPY --chmod=0755 start.sh /start.sh
ENTRYPOINT ["/start.sh"]
