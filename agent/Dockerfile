FROM node:22-bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends \
      openssh-client postgresql-client git curl ca-certificates jq less \
 && rm -rf /var/lib/apt/lists/* \
 && npm install -g @anthropic-ai/claude-code @openai/codex \
 && userdel -r node 2>/dev/null; useradd -u 1000 -m -s /bin/bash agent
COPY entrypoint.sh /usr/local/bin/agent-entrypoint
COPY askpass.sh /usr/local/bin/broker-askpass
RUN chmod 755 /usr/local/bin/agent-entrypoint /usr/local/bin/broker-askpass
USER agent
WORKDIR /work
ENTRYPOINT ["/usr/local/bin/agent-entrypoint"]
CMD ["claude"]
