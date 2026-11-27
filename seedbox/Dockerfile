FROM alpine:3.19

RUN apk add --no-cache bash curl jq python3 tzdata

COPY entrypoint.sh send_mail.py couch.sh /seed/
RUN chmod +x /seed/entrypoint.sh /seed/couch.sh

ENTRYPOINT ["/bin/sh", "/seed/entrypoint.sh"]
