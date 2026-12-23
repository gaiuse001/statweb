FROM python:3.12-slim

ENV PYTHONUNBUFFERED=1 \
    STATWEB_PORT=8787 \
    STATWEB_DATA_DIR=/data

# iproute2 提供 ip 命令读取网卡地址；pciutils 用于识别 GPU 型号
RUN apt-get update \
    && apt-get install -y --no-install-recommends iproute2 pciutils \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --uid 10001 --shell /usr/sbin/nologin statweb \
    && mkdir -p /data \
    && chown statweb:statweb /data

WORKDIR /app
# COPY 会保留宿主机文件的权限位，源文件可能是 600；
# 显式 chown + chmod，保证非 root 用户可以读取
COPY server.py app.html ./
RUN chown 10001:10001 server.py app.html \
    && chmod 0644 server.py app.html

USER statweb
VOLUME ["/data"]
EXPOSE 8787

HEALTHCHECK --interval=30s --timeout=3s --start-period=10s --retries=3 \
    CMD python3 -c "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8787/healthz', timeout=2).status == 200 else 1)"

CMD ["python3", "server.py"]
