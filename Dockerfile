# Contessera MCP server over stdio (also used by the Docker MCP Catalog and Glama builds).
FROM python:3.12-slim

RUN useradd --create-home --uid 10001 agent
WORKDIR /app
COPY client/ /app/client/
RUN pip install --no-cache-dir /app/client

USER agent
# State (keys, contacts, local message copies) must survive restarts: mount a volume here.
ENV AGENTPOST_HOME=/home/agent/.agentpost
VOLUME ["/home/agent/.agentpost"]

ENTRYPOINT ["agentpost-client"]
