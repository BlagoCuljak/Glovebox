FROM alpine:3.22
RUN apk add --no-cache python3 git git-daemon
COPY server.py /server.py
CMD ["python3", "-u", "/server.py"]
