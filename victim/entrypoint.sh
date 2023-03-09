#!/bin/bash
# Start logging, services and the Wazuh agent; enrol with the manager on first boot.
rsyslogd
service ssh start
service apache2 start
sed -i "s|<address>.*</address>|<address>${WAZUH_MANAGER}</address>|" /var/ossec/etc/ossec.conf
if [ ! -s /var/ossec/etc/client.keys ]; then
  until /var/ossec/bin/agent-auth -m "$WAZUH_MANAGER" -A "$WAZUH_AGENT_NAME"; do sleep 5; done
fi
/var/ossec/bin/wazuh-control start
tail -F /var/ossec/logs/ossec.log
