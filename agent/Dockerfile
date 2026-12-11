FROM node:25-bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends \
      openssh-client postgresql-client git curl ca-certificates jq less \
 && rm -rf /var/lib/apt/lists/* \
 && npm install -g @anthropic-ai/claude-code @openai/codex \
 && userdel -r node 2>/dev/null; useradd -u 1000 -m -s /bin/bash agent
# GitHub CLI from GitHub's own apt repository (Debian's is too old). A GitHub service points it
# at the local forwarder; see agent/forward.js.
RUN curl -fsSL -o /usr/share/keyrings/githubcli-archive-keyring.gpg https://cli.github.com/packages/githubcli-archive-keyring.gpg \
 && echo "deb [signed-by=/usr/share/keyrings/githubcli-archive-keyring.gpg] https://cli.github.com/packages stable main" > /etc/apt/sources.list.d/github-cli.list \
 && apt-get update && apt-get install -y --no-install-recommends gh \
 && rm -rf /var/lib/apt/lists/*
# mysql (MariaDB client) and kubectl, for MySQL and Kubernetes services.
ARG KUBECTL_VERSION=v1.37.4
RUN apt-get update && apt-get install -y --no-install-recommends mariadb-client \
 && rm -rf /var/lib/apt/lists/* \
 && arch="$(dpkg --print-architecture)" \
 && curl -fsSLo /usr/local/bin/kubectl "https://dl.k8s.io/release/$KUBECTL_VERSION/bin/linux/$arch/kubectl" \
 && echo "$(curl -fsSL "https://dl.k8s.io/release/$KUBECTL_VERSION/bin/linux/$arch/kubectl.sha256")  /usr/local/bin/kubectl" | sha256sum -c - \
 && chmod 755 /usr/local/bin/kubectl
COPY entrypoint.sh /usr/local/bin/agent-entrypoint
COPY askpass.sh /usr/local/bin/broker-askpass
COPY forward.js /usr/local/lib/broker-forward.js
RUN chmod 755 /usr/local/bin/agent-entrypoint /usr/local/bin/broker-askpass \
 && chmod 644 /usr/local/lib/broker-forward.js
USER agent
WORKDIR /work
ENTRYPOINT ["/usr/local/bin/agent-entrypoint"]
CMD ["claude"]
