FROM node:22.23.3-alpine3.24@sha256:0a7108bf6c7bf5de370ffb1a3ed6be93d405b43ff159f681a8d18c0e2bc2e402 AS builder
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci
COPY . .
RUN npm run build
# Fetch signed native packages separately. Verify them offline using the final image's trusted keys.
FROM nginx/nginx-unprivileged:1.30.9-alpine3.24-slim@sha256:169b069632fc542f6cee7a4bc7df2c50c27364faa26df14a0fbff44ea2092607 AS frontend-security-packages
USER 0
RUN set -eu; mkdir /packages; arch="$(apk --print-arch)"; \
    case "$arch" in \
      x86_64) musl=e142255d0fa397f14318996bc10378093dcc069dc3dd1b6818c8f28a789c21da; utils=47263d05842c5e12d01e0369e5b5bea51733323501c00ca21968a5102de137ca; zlib=7b05bc778b8b25cd880835b40114182bd4d1581717504d0129c810c0a14291cb; crypto=4d83ddbbfb98473a7a203abcef0388a1ded210d9e08d9605cc3efb1f5904c817; ssl=f854b75592662f5cf4057386deda2af70b88cf24c688ab516c45bb08039534a4; busybox=5aa726009dd00e4b0f07cc78b8ed7310c02dd628e2cc093cd8d2af577538b88b; busybox_binsh=d07c503fd58968b3246c37a03084f053e58aaa81e7317a89983e603e93c30b8b; ssl_client=4e3079af6bfb7ff406283fca446100744543defdbae4baa61b1787028e4d7739 ;; \
      aarch64) musl=2e17864102278d9049c3a56f1bceed9e8cf287065617e579325123443daed8a5; utils=bb460bdc009e88989bd5adca8a7c8298c339cba99da11c6196c818e042fbaf49; zlib=d3e30d012a3445222b0b4a28f1d4d97ce67387f8b48561921111696da174f0de; crypto=98038bb712e8e3e9c89e892760c509c4ae2f48a8052d5a5d10973b69c0379ee2; ssl=48f49e5943321632c10d331fe6b27e4e5340df1573f5ee3a42fbe37b63311dc4; busybox=eaeb4010d202044699cf0d58dcf4359bc05091d30cc32f1697daa984a7ec1d00; busybox_binsh=532756e34e7416f67a49a95823a37930657edb122b59c43f4c30488558ad52c5; ssl_client=35ae2327d35ec12592ee3e46718dbcb42cac665ec16a1b0b430c331cd4628a97 ;; \
      *) exit 1 ;; \
    esac; \
    wget -O /packages/musl.apk https://dl-cdn.alpinelinux.org/alpine/v3.24/main/$arch/musl-1.2.6-r3.apk; \
    wget -O /packages/musl-utils.apk https://dl-cdn.alpinelinux.org/alpine/v3.24/main/$arch/musl-utils-1.2.6-r3.apk; \
    wget -O /packages/zlib.apk https://dl-cdn.alpinelinux.org/alpine/v3.24/main/$arch/zlib-1.4-r0.apk; \
    wget -O /packages/libcrypto3.apk https://dl-cdn.alpinelinux.org/alpine/v3.24/main/$arch/libcrypto3-3.5.10-r0.apk; \
    wget -O /packages/libssl3.apk https://dl-cdn.alpinelinux.org/alpine/v3.24/main/$arch/libssl3-3.5.10-r0.apk; \
    wget -O /packages/busybox.apk https://dl-cdn.alpinelinux.org/alpine/v3.24/main/$arch/busybox-1.37.0-r32.apk; \
    wget -O /packages/busybox-binsh.apk https://dl-cdn.alpinelinux.org/alpine/v3.24/main/$arch/busybox-binsh-1.37.0-r32.apk; \
    wget -O /packages/ssl_client.apk https://dl-cdn.alpinelinux.org/alpine/v3.24/main/$arch/ssl_client-1.37.0-r32.apk; \
    printf '%s\n' "$musl  /packages/musl.apk" "$utils  /packages/musl-utils.apk" "$zlib  /packages/zlib.apk" "$crypto  /packages/libcrypto3.apk" "$ssl  /packages/libssl3.apk" "$busybox  /packages/busybox.apk" "$busybox_binsh  /packages/busybox-binsh.apk" "$ssl_client  /packages/ssl_client.apk" | sha256sum -c -

FROM nginx/nginx-unprivileged:1.30.9-alpine3.24-slim@sha256:169b069632fc542f6cee7a4bc7df2c50c27364faa26df14a0fbff44ea2092607
USER 0
RUN --mount=type=bind,from=frontend-security-packages,source=/packages,target=/packages,ro \
    apk add --no-network /packages/musl.apk /packages/musl-utils.apk /packages/zlib.apk /packages/libcrypto3.apk /packages/libssl3.apk /packages/busybox.apk /packages/busybox-binsh.apk /packages/ssl_client.apk \
    && apk info -e 'musl=1.2.6-r3' 'musl-utils=1.2.6-r3' 'zlib=1.4-r0' 'libcrypto3=3.5.10-r0' 'libssl3=3.5.10-r0' 'busybox=1.37.0-r32' 'busybox-binsh=1.37.0-r32' 'ssl_client=1.37.0-r32' \
    && ldd /usr/sbin/nginx && nginx -v
COPY --from=builder /app/dist /usr/share/nginx/html
COPY nginx.conf /etc/nginx/conf.d/default.conf
EXPOSE 8080
USER 101
CMD ["nginx", "-g", "daemon off;"]
