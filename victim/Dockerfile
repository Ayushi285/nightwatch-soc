# web01: Ubuntu server with SSH, Apache + a deliberately vulnerable PHP app, and the Wazuh agent.
FROM ubuntu:24.04
ARG WAZUH_VERSION=4.9.2-1
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      openssh-server apache2 php libapache2-mod-php php-sqlite3 sqlite3 rsyslog sudo curl gnupg ca-certificates lsb-release procps \
    && curl -s https://packages.wazuh.com/key/GPG-KEY-WAZUH | gpg --dearmor -o /usr/share/keyrings/wazuh.gpg \
    && echo "deb [signed-by=/usr/share/keyrings/wazuh.gpg] https://packages.wazuh.com/4.x/apt/ stable main" > /etc/apt/sources.list.d/wazuh.list \
    && apt-get update && WAZUH_MANAGER=placeholder apt-get install -y wazuh-agent=${WAZUH_VERSION} \
    && rm -rf /var/lib/apt/lists/*
# Lab users: weak password on purpose (brute force target), and a normal admin
RUN useradd -m -s /bin/bash deploy && echo 'deploy:summer2024' | chpasswd && usermod -aG sudo deploy \
 && useradd -m -s /bin/bash alice && echo "alice:$(head -c 16 /dev/urandom | base64)" | chpasswd \
 && mkdir -p /run/sshd && sed -i 's/^#\?PasswordAuthentication.*/PasswordAuthentication yes/' /etc/ssh/sshd_config
COPY app/ /var/www/html/
COPY ossec.conf /var/ossec/etc/ossec.conf
COPY entrypoint.sh /entrypoint.sh
RUN rm -f /var/www/html/index.html && chmod +x /entrypoint.sh && /var/www/html/init_db.sh
EXPOSE 22 80
ENTRYPOINT ["/entrypoint.sh"]
