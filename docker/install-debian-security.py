"""Install the reviewed Trixie security packages without invoking vulnerable APT."""

from hashlib import sha256
from pathlib import Path
from subprocess import check_output, run
from tempfile import TemporaryDirectory
from urllib.request import urlopen

ARCHIVE = "https://security.debian.org/debian-security/pool/updates/main"
# DSA-6549-1, DSA-6607-1, DSA-6613-1, DSA-6657-1, DSA-6682-1, DSA-6693-1 and DSA-6714-1.
# Verify all bytes before invoking dpkg.
# Digests and sizes come from the signed trixie-security indexes for each architecture.
PACKAGES = (
    ("g/glibc/libc6_2.41-12+deb13u6", {
        "amd64": ("e9bb3497fa0def62266ef6300d07ce830ef52d52922352723417d3719ef87f0e", 2852508),
        "arm64": ("ebcfd639bfc151e63d4826ea573aebc2a1cda2e0558b544fe712ea0fbd58ac30", 2480848),
    }),
    ("g/glibc/libc-bin_2.41-12+deb13u6", {
        "amd64": ("dd40c7d860e114b554160c0c2834b91dd2d8f01d0ed20c7c429621aee15dd3b0", 640492),
        "arm64": ("4974b72a1dbe563e3331c9072a670707773bd4c416cb06d3aad7c1962703e468", 553024),
    }),
    ("libz/libzstd/libzstd1_1.5.7+dfsg-1+deb13u1", {
        "amd64": ("23a6f8a774d5dceda5f759b4ecdcdd652dfbefbf8271912e6a7ab0ee3250dc75", 304140),
        "arm64": ("ab5ad90f986b315bfa12be50f438aa3453e32da3b29540844d2d847800d2ce08", 266336),
    }),
    ("x/xz-utils/liblzma5_5.8.1-1+deb13u2", {
        "amd64": ("b38acab30f295bf1066a6632e31cbd0a1980f2924b38040cda131d5dea5384ec", 309696),
        "arm64": ("88f3aa499dc30edf01b9209ab40f11e37edfbecef971f84f4721de1874ed4827", 302984),
    }),
    ("z/zlib/zlib1g_1.3.dfsg+really1.3.1-1+deb13u1", {
        "amd64": ("8c27c342230503b73dfde629642c3b352e87b554e06d60cf58772f236a305ceb", 88720),
        "arm64": ("0e41b3d7ad8ad7fcd36dd4d61ca91a70018478fc4af652e044f4be770784ddff", 85028),
    }),
    ("o/openssl/openssl-provider-legacy_3.5.10-1~deb13u1", {
        "amd64": ("15c713d20c7a6793d71cd1fc701410d4dd263ca4dd993361387dce1d48bb0bda", 325656),
        "arm64": ("2ed2256deb20080a662c1e503c2b6000f21b11d9930c59dc93ce9b379fc76e2f", 323256),
    }),
    ("o/openssl/libssl3t64_3.5.10-1~deb13u1", {
        "amd64": ("0637cf06d62cb22ef7b285b2e9b43a2ad6c27efcd6cc477e4b17115ded573031", 2472404),
        "arm64": ("4b4eaf64e5c5eccbbd561f30620f4e37e66b32de0cde5f90c7c44f5c2a42fc56", 2781672),
    }),
    ("o/openssl/openssl_3.5.10-1~deb13u1", {
        "amd64": ("e525d011b6f9911b831260b9204e421c0fc1c3bf007b0070d4928ee7f7f4b890", 1524276),
        "arm64": ("d7ea0b39752015615fe84e30db6dd724da8d0a27a506b75f3aa83814d84cf6d4", 1488836),
    }),
    ("s/shadow/login.defs_4.17.5-0+deb13u1_all", {
        "amd64": ("3fb067d6e9491eb88024ed12f2356394c1ae60e6da50291830ec9bccb28bd798", 186252),
        "arm64": ("3fb067d6e9491eb88024ed12f2356394c1ae60e6da50291830ec9bccb28bd798", 186252),
    }),
    ("s/shadow/passwd_4.17.5-0+deb13u1", {
        "amd64": ("35deae8ce611c865bc9fc88120d9e4eaa93e001324a1db8403adfec280ce693b", 1227048),
        "arm64": ("d3155608228bd2a3d671cab10854cf2e0ad610695098dab78724cf794499af97", 1205352),
    }),
    ("a/apt/libapt-pkg7.0_3.0.4", {
        "amd64": ("577eb8f489de419290102364892dbd13ca256297b61f96d61b114fd4ac18be41", 1113872),
        "arm64": ("39e4d074bc4f2081666a3625561a430fedb0c85b1a6a657c02760383232304bd", 978204),
    }),
    ("a/apt/apt_3.0.4", {
        "amd64": ("15c2030e0fb46580af4f1b4cc303f4bd26da781b004e99763bc9eff7cf8e19b8", 1453228),
        "arm64": ("9a3ee57117d1d8e086e2d8917cd3e85e8f76da25dd18a898085759668dc5c71f", 1362704),
    }),
)


def main() -> None:
    arch = check_output(["dpkg", "--print-architecture"], text=True).strip()
    if arch not in ("amd64", "arm64"):
        raise SystemExit(f"Unsupported Debian security package architecture: {arch}")
    with TemporaryDirectory(prefix="shadai-debian-security-") as directory:
        packages = []
        for package, pins in PACKAGES:
            digest, size = pins[arch]
            name = f"{package}.deb" if package.endswith("_all") else f"{package}_{arch}.deb"
            with urlopen(f"{ARCHIVE}/{name}", timeout=45) as response:
                data = response.read(size + 1)
            if len(data) != size or sha256(data).hexdigest() != digest:
                raise SystemExit(f"Debian security package verification failed: {name}")
            path = Path(directory) / Path(name).name
            path.write_bytes(data)
            packages.append(path)
        # APT pre-depends on the matching configured libapt package.
        for package in packages:
            run(["dpkg", "--install", package], check=True)


if __name__ == "__main__":
    main()
