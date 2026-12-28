FROM debian:12-slim AS guest
RUN apt-get update && apt-get install -y --no-install-recommends \
      busybox-static cpio kmod python3 \
    && mkdir /kernel && cd /kernel \
    && apt-get download "$(apt-cache depends linux-image-arm64 | sed -n 's/^  Depends: \(linux-image-[^ ]*\)$/\1/p')" \
    && dpkg-deb --extract ./linux-image-*.deb . && rm ./linux-image-*.deb \
    && rm -rf /var/lib/apt/lists/*
COPY make-initramfs.sh init /build/
COPY ledger.py managed_file.py power_case.py /guest/opt/access-lab/
RUN sh /build/make-initramfs.sh

FROM debian:12-slim
RUN apt-get update && apt-get install -y --no-install-recommends \
      e2fsprogs python3 qemu-system-arm \
    && rm -rf /var/lib/apt/lists/*
COPY --from=guest /out/ /vm/
COPY run.py /vm/run.py
USER 65534:65534
ENTRYPOINT ["python3", "-I", "-B", "-u", "/vm/run.py"]
