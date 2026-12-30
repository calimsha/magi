# The runners' way out: Squid with squid.conf, run as the image's own unprivileged user. It holds no key and mounts nothing.
# The image is pinned by digest; `magi runtime pins` names how to bump it.
FROM ubuntu/squid:7.2-26.04_stable@sha256:804e006966ccaf619cc08a95f1a87a4baad89bf653c0b4737311d3d33e25b6e3
COPY squid.conf /etc/squid/squid.conf
COPY --chmod=0755 start.sh /start.sh
ENTRYPOINT ["/start.sh"]
