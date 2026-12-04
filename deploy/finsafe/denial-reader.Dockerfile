# Static denial reader. The binary is produced by the Linux musl release
# asset and placed next to this file before `docker compose build`.
# It is not committed. The image contains that one binary and nothing else.
FROM scratch
COPY finsafe-denial-reader /finsafe-denial-reader
ENTRYPOINT ["/finsafe-denial-reader"]
