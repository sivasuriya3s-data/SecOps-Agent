#!/bin/sh
# Watch /etc/cron.d and /opt/lab in realtime so file changes alert within seconds.
sed -i 's#<directories>/etc,/usr/bin,/usr/sbin</directories>#<directories realtime="yes">/etc/cron.d,/opt/lab</directories>#' /var/ossec/etc/ossec.conf
mkdir -p /opt/lab
cron
# The agent restarts itself after its first config sync, and a restart inside a container can leave
# it stopped, so supervise it.
while true; do
  pgrep -x wazuh-agentd >/dev/null || /var/ossec/bin/wazuh-control start >/dev/null 2>&1
  sleep 5
done
