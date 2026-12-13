# Lab "victim" host: a real Wazuh agent on Debian. Not for production use.
FROM debian:12-slim
ARG WAZUH_VERSION=4.12.0-1
RUN apt-get update && apt-get install -y --no-install-recommends curl gnupg ca-certificates iptables procps cron \
 && curl -fsSL https://packages.wazuh.com/key/GPG-KEY-WAZUH | gpg --dearmor -o /usr/share/keyrings/wazuh.gpg \
 && echo "deb [signed-by=/usr/share/keyrings/wazuh.gpg] https://packages.wazuh.com/4.x/apt/ stable main" > /etc/apt/sources.list.d/wazuh.list \
 && apt-get update && WAZUH_MANAGER=wazuh-manager apt-get install -y wazuh-agent=${WAZUH_VERSION} \
 && rm -rf /var/lib/apt/lists/*
COPY start.sh /start.sh
COPY secops-isolate secops-release /var/ossec/active-response/bin/
RUN chmod 750 /start.sh /var/ossec/active-response/bin/secops-* && chown root:wazuh /var/ossec/active-response/bin/secops-*
CMD ["/start.sh"]
