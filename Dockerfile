# Build:  docker build -t mcp-shield .
#
# Hardened run (the default command, the tests, needs no network):
#   docker run --rm --network none --read-only --cap-drop ALL \
#     --security-opt no-new-privileges \
#     --tmpfs /tmp --tmpfs /home/shield:uid=10001,gid=10001 mcp-shield
#
# --network none also cuts off Ollama. For the "ollama" classifier backend, replace it with
#   --add-host=host.docker.internal:host-gateway
# and point the backend at http://host.docker.internal:11434. That gives the container
# normal outbound networking, so it is a weaker sandbox. (On Linux, Ollama must also
# listen on an address the container can reach, not only 127.0.0.1.)
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 PIP_NO_CACHE_DIR=1
WORKDIR /app
COPY . .
RUN pip install -e '.[eval,dev]' && useradd --create-home --uid 10001 shield

USER shield
CMD ["pytest", "-p", "no:cacheprovider"]
