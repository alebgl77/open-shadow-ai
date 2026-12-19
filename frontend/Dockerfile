FROM node:22.23.3-alpine3.24@sha256:0a7108bf6c7bf5de370ffb1a3ed6be93d405b43ff159f681a8d18c0e2bc2e402 AS builder
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci
COPY . .
RUN npm run build
# Fetch signed native packages separately. Verify them offline using the final image's trusted keys.
FROM nginx/nginx-unprivileged:1.30.9-alpine3.24-slim@sha256:2f4941bde3c236817a85477f838e0a327cca4f221a20d01bcd49d5b34153636f AS frontend-security-packages
USER 0
RUN set -eu; mkdir /packages; arch="$(apk --print-arch)"; \
    case "$arch" in \
      x86_64) musl=e142255d0fa397f14318996bc10378093dcc069dc3dd1b6818c8f28a789c21da; utils=47263d05842c5e12d01e0369e5b5bea51733323501c00ca21968a5102de137ca; zlib=7b05bc778b8b25cd880835b40114182bd4d1581717504d0129c810c0a14291cb; crypto=4d83ddbbfb98473a7a203abcef0388a1ded210d9e08d9605cc3efb1f5904c817; ssl=f854b75592662f5cf4057386deda2af70b88cf24c688ab516c45bb08039534a4 ;; \
      aarch64) musl=2e17864102278d9049c3a56f1bceed9e8cf287065617e579325123443daed8a5; utils=bb460bdc009e88989bd5adca8a7c8298c339cba99da11c6196c818e042fbaf49; zlib=d3e30d012a3445222b0b4a28f1d4d97ce67387f8b48561921111696da174f0de; crypto=98038bb712e8e3e9c89e892760c509c4ae2f48a8052d5a5d10973b69c0379ee2; ssl=48f49e5943321632c10d331fe6b27e4e5340df1573f5ee3a42fbe37b63311dc4 ;; \
      *) exit 1 ;; \
    esac; \
    wget -O /packages/musl.apk https://dl-cdn.alpinelinux.org/alpine/v3.24/main/$arch/musl-1.2.6-r3.apk; \
    wget -O /packages/musl-utils.apk https://dl-cdn.alpinelinux.org/alpine/v3.24/main/$arch/musl-utils-1.2.6-r3.apk; \
    wget -O /packages/zlib.apk https://dl-cdn.alpinelinux.org/alpine/v3.24/main/$arch/zlib-1.4-r0.apk; \
    wget -O /packages/libcrypto3.apk https://dl-cdn.alpinelinux.org/alpine/v3.24/main/$arch/libcrypto3-3.5.10-r0.apk; \
    wget -O /packages/libssl3.apk https://dl-cdn.alpinelinux.org/alpine/v3.24/main/$arch/libssl3-3.5.10-r0.apk; \
    printf '%s\n' "$musl  /packages/musl.apk" "$utils  /packages/musl-utils.apk" "$zlib  /packages/zlib.apk" "$crypto  /packages/libcrypto3.apk" "$ssl  /packages/libssl3.apk" | sha256sum -c -

FROM golang:1.27.5-alpine3.24@sha256:73ccbb50bd7aee45389a12248d61e76f144a841429551fd6208201b535b09868 AS busybox
COPY maintenance/busybox/.gitattributes maintenance/busybox/README.md maintenance/busybox/archive-paths.txt maintenance/busybox/build.sh maintenance/busybox/inputs.lock maintenance/busybox/install.sh maintenance/busybox/package-paths.txt maintenance/busybox/sources.sha256 /busybox-helper/
RUN printf '%s\n' 'a79691a93b46e49ce460c26ef22afcc03d6eca1e63bf2edbc20e96159510f6c9  /busybox-helper/.gitattributes' '92fb07ed077960a05d72184912c962d5adcc64043b5b551a1d74125fe5318d94  /busybox-helper/README.md' '22636e3f39a71532673330e74562f8b8eec6c990b9d55b9684418d0bcfbaf43d  /busybox-helper/archive-paths.txt' 'bff1a779c16ddf8c8709b294400a11264f27368e80bb165ce74aaaa20d0c2247  /busybox-helper/build.sh' 'c223dcd567f440db5191ed56f3f9d8bbd518400a87083cad145e309aec3d6f05  /busybox-helper/inputs.lock' '26606ffc0a3c4ebde39aa2fef2bafcb899fe297c8e0f8d232cb5939a6c7cd6b2  /busybox-helper/install.sh' 'b7a3a284b1d059daeff498a0ad48ffeda3bf3454ad5288662718aa7782d67bee  /busybox-helper/package-paths.txt' '2efe1753f2856e427cdf2e15a6035ceade8a4cbe7206d62088ecaf9f9f00ff24  /busybox-helper/sources.sha256' | sha256sum -c - \
    && sh /busybox-helper/build.sh fetch
RUN --network=none --mount=type=tmpfs,target=/root/.abuild \
    timeout 900 sh /busybox-helper/build.sh build /out

FROM nginx/nginx-unprivileged:1.30.9-alpine3.24-slim@sha256:2f4941bde3c236817a85477f838e0a327cca4f221a20d01bcd49d5b34153636f
USER 0
RUN --mount=type=bind,from=frontend-security-packages,source=/packages,target=/packages,ro \
    --mount=type=bind,from=busybox,source=/out,target=/busybox,ro \
    --mount=type=bind,from=busybox,source=/busybox-helper,target=/busybox-helper,ro \
    apk add --no-network /packages/musl.apk /packages/musl-utils.apk /packages/zlib.apk /packages/libcrypto3.apk /packages/libssl3.apk \
    && apk info -e 'musl=1.2.6-r3' 'musl-utils=1.2.6-r3' 'zlib=1.4-r0' 'libcrypto3=3.5.10-r0' 'libssl3=3.5.10-r0' \
    && sh /busybox-helper/install.sh install /busybox \
    && ldd /usr/sbin/nginx && nginx -v
LABEL io.shadai.maintenance.busybox="1.37.0-r35" \
      io.shadai.maintenance.busybox.source="amd64=alpine-publisher,arm64=project-rebuild;aports=6886ccb041fe43c9cf0f1a76ad3d9a1f2a24785c"
COPY --from=builder /app/dist /usr/share/nginx/html
COPY nginx.conf /etc/nginx/conf.d/default.conf
EXPOSE 8080
USER 101
CMD ["nginx", "-g", "daemon off;"]
