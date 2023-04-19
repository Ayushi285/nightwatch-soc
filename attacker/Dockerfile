FROM kalilinux/kali-rolling
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      nmap hydra nikto sqlmap curl sshpass openssh-client dnsutils netcat-openbsd iputils-ping \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /attacks
CMD ["sleep", "infinity"]
