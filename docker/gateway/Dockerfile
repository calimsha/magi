# The gateway a pod stands behind: its only way out, by the rules magi-core writes. The keeper is its first process and
# starts the rest. Debian's testing suite, for Squid 7; the base image is pinned by digest (`magi runtime pins` names
# how to bump it).
FROM debian:forky-slim@sha256:bb5ddb306e3f22778718ecf5a431d5238d01301ff307429a3f0ca9f3fbd0015c
# procps: wg-quick reads a sysctl with it.
RUN apt-get update && apt-get install -y --no-install-recommends \
      nftables dnsmasq-base squid-openssl openvpn wireguard-tools conntrack iproute2 openssl procps python3 \
 && rm -rf /var/lib/apt/lists/*
# The CA's directory is root's and what is made in it is readable by Squid's group (the CA is made at the container's
# first start); that of the certificates made under it is Squid's.
RUN install -d -m 2750 -g proxy /var/lib/gw && install -d -o proxy -g proxy /var/spool/gw \
 && setpriv --reuid=proxy --regid=proxy --clear-groups \
      /usr/lib/squid/security_file_certgen -c -s /var/spool/gw/certs -M 16MB
COPY --chmod=0755 keeper.py helper.py recorder.py squid.conf /opt/gw/
ENV PYTHONUNBUFFERED=1
ENTRYPOINT ["python3", "-I", "/opt/gw/keeper.py"]
