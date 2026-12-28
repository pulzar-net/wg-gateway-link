FROM python:3.12-slim

# wireguard-tools, iproute2, jq and nftables are for the hub sidecar, which
# runs this same image (wireguard/hub.sh); the app container never uses them.
RUN apt-get update \
    && apt-get install -y --no-install-recommends wireguard-tools iproute2 jq nftables \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY pyproject.toml README.md LICENSE ./
COPY src ./src
RUN pip install --no-cache-dir . \
    && rm -rf /app/src /app/build \
    && useradd --create-home --uid 10004 gwlink
COPY netguard.sh ./netguard.sh
COPY wireguard ./wireguard
RUN chmod 0755 /app/netguard.sh /app/wireguard/*.sh

USER gwlink
EXPOSE 5200
CMD ["uvicorn", "wg_gateway_link.app:app", "--host", "0.0.0.0", "--port", "5200", "--ws", "wsproto", "--no-access-log"]
