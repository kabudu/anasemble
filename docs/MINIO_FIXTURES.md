# Local MinIO fixtures

Use the upstream MinIO server RELEASE.2025-10-15T17-29-55Z and client
RELEASE.2025-08-13T08-35-41Z as isolated local test tools only. The old
registry images were unavailable. Build from the commits below with Go
1.25.5 (macOS arm64), Docker Engine 29 and Buildx 0.39.0. Do not publish
these AGPL tools with Anasemble. Keep Go checksum verification enabled.

Run in a new empty scratch directory using Bash:

```bash
set -eu
build_fixture() {
  name=$1
  revision=$2
  checksum=$3
  expected=$4
  git clone --depth 1 --branch "$5" "https://github.com/minio/$name.git" "$name"
  test "$(git -C "$name" rev-parse HEAD)" = "$revision"
  mkdir "image-$name"
  (
    cd "$name"
    GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go build -mod=readonly -trimpath \
      -buildvcs=false -ldflags='-s -w -buildid=' -o "../image-$name/$name" .
  )
  (
    cd "image-$name"
    echo "$checksum  $name" | shasum -a 256 -c -
    printf 'FROM scratch\nCOPY --chmod=0755 %s /%s\nENV HOME=/root\nENTRYPOINT ["/%s"]\n' \
      "$name" "$name" "$name" > Dockerfile
    docker buildx build --platform linux/arm64 --provenance=false --sbom=false --build-arg SOURCE_DATE_EPOCH=0 --output type=docker,rewrite-timestamp=true .
    docker image inspect "$expected"
  )
}
build_fixture minio 9e49d5e7a648f00e26f2246f4dc28e6b07f8c84a \
  f87b4c7aee7d833074a30402bfa7620d3776f83a356abc83e8317083d4adc84e \
  sha256:0eec97a3413d615371f5f85216cb5bf862bb959fe4fa2d3e143fc04518df3956 \
  RELEASE.2025-10-15T17-29-55Z
build_fixture mc 7394ce0dd2a80935aded936b09fa12cbb3cb8096 \
  43f817bf8f5ac1a89726004d9fdc52014858282e232ff77bbc4cd68e6a18563c \
  sha256:d93e06522b2cf21ac267bbe8a9c0220f7508d9caa20637e4de6e0a469d2dbc14 \
  RELEASE.2025-08-13T08-35-41Z
```

The CI preflight and both recovery tests use immutable image IDs. Stop on
a digest mismatch; do not substitute tags. These are local development
builds, so the version banner is not a release attestation.
