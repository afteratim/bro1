FROM debian:bookworm-slim

ENV DEBIAN_FRONTEND=noninteractive \
    PYTHONUNBUFFERED=1 \
    PORT=10000 \
    COOKIE_SECURE=1 \
    CHROMIUM_NO_SANDBOX=1

RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates chromium chromium-sandbox xvfb x11vnc openbox novnc xdotool xclip \
    python3 python3-aiohttp tini fonts-liberation fonts-noto-core xfonts-base \
    && test -f /usr/share/novnc/core/rfb.js && command -v Xvfb && command -v x11vnc \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --gid 10001 browser \
    && useradd --uid 10001 --gid 10001 --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin browser \
    && mkdir -p /tmp/.X11-unix && chmod 1777 /tmp/.X11-unix

WORKDIR /app
COPY app.py index.html /app/
RUN chmod 755 /app && chmod 644 /app/app.py /app/index.html

EXPOSE 10000
ENTRYPOINT ["/usr/bin/tini", "--"]
CMD ["/usr/bin/python3", "/app/app.py"]
