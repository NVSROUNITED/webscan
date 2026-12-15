# Image complète : WebScan + nmap + testssl.sh + nuclei
FROM ubuntu:24.04
RUN apt-get update && apt-get install -y --no-install-recommends \
      python3 python3-venv nmap git bsdmainutils dnsutils procps openssl ca-certificates curl unzip \
    && rm -rf /var/lib/apt/lists/*
RUN git clone --depth 1 https://github.com/testssl/testssl.sh.git /opt/testssl \
    && ln -s /opt/testssl/testssl.sh /usr/local/bin/testssl.sh
# Dernière version de nuclei (résolue via la redirection GitHub « releases/latest »)
RUN ARCH=$(dpkg --print-architecture) \
    && TAG=$(curl -fsSLI -o /dev/null -w '%{url_effective}' https://github.com/projectdiscovery/nuclei/releases/latest | sed 's#.*/tag/v##') \
    && NUCLEI_VERSION=$TAG \
    && curl -fsSL -o /tmp/nuclei.zip "https://github.com/projectdiscovery/nuclei/releases/download/v${NUCLEI_VERSION}/nuclei_${NUCLEI_VERSION}_linux_${ARCH}.zip" \
    && unzip /tmp/nuclei.zip nuclei -d /usr/local/bin && rm /tmp/nuclei.zip
WORKDIR /app
COPY . /app
RUN python3 -m venv /opt/venv && /opt/venv/bin/pip install --no-cache-dir /app
ENV PATH="/opt/venv/bin:$PATH"
WORKDIR /reports
ENTRYPOINT ["webscan"]
CMD ["--help"]
