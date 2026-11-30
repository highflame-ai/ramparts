#!/usr/bin/env bash
set -euo pipefail

VERSION=""

usage() {
  echo "Usage: $0 -v <version>"
  echo "Example: $0 -v v1.2.3"
}

while getopts ":v:h" opt; do
  case "$opt" in
    v)
      VERSION="$OPTARG"
      ;;
    h)
      usage
      exit 0
      ;;
    :)
      echo "Error: Option -$OPTARG requires an argument." >&2
      usage >&2
      exit 1
      ;;
    \?)
      echo "Error: Invalid option -$OPTARG" >&2
      usage >&2
      exit 1
      ;;
  esac
done

if [[ -z "$VERSION" ]]; then
  echo "Error: Version is required." >&2
  usage >&2
  exit 1
fi

# Remove an optional leading v (v1.2.3 -> 1.2.3).
VERSION="${VERSION#v}"

# Validate the semantic version.
if [[ ! "$VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?(\+[0-9A-Za-z.-]+)?$ ]]; then
  echo "Error: Invalid semantic version: $VERSION" >&2
  exit 1
fi

echo "Releasing version: $VERSION"

# Update and validate Cargo.toml files.
for f in Cargo.toml common/Cargo.toml; do
  if [[ ! -f "$f" ]]; then
    echo "Error: Expected $f to exist; aborting release." >&2
    exit 1
  fi

  sed -i.bak "s|^version = \".*\"|version = \"$VERSION\"|" "$f"
  rm -f "$f.bak"

  actual="$(grep -m1 '^version = ' "$f" | cut -d'"' -f2)"

  if [[ "$actual" != "$VERSION" ]]; then
    echo "Error: $f version did not update to $VERSION (got: $actual)" >&2
    exit 1
  fi

  echo "Stamped $f -> $actual"
done

# The root crate's pin on ramparts-common is what `cargo publish` writes into
# the published manifest, so it has to match the new version too.
sed -i.bak "/^ramparts-common = /s|version = \"[^\"]*\"|version = \"$VERSION\"|" Cargo.toml
rm -f Cargo.toml.bak
pin="$(grep -m1 '^ramparts-common = ' Cargo.toml | sed 's/.*version = "\([^"]*\)".*/\1/')"
if [[ "$pin" != "$VERSION" ]]; then
  echo "Error: ramparts-common dependency did not update to $VERSION (got: $pin)" >&2
  exit 1
fi
echo "Stamped ramparts-common dependency -> $pin"

# Cargo.lock records both workspace crates' versions.
sed -i.bak \
  -e "/^name = \"ramparts\"$/{n;s/^version = \".*\"/version = \"$VERSION\"/;}" \
  -e "/^name = \"ramparts-common\"$/{n;s/^version = \".*\"/version = \"$VERSION\"/;}" \
  Cargo.lock
rm -f Cargo.lock.bak
for crate in ramparts ramparts-common; do
  locked="$(grep -A1 "^name = \"$crate\"$" Cargo.lock | sed -n 's/^version = "\(.*\)"/\1/p')"
  if [[ "$locked" != "$VERSION" ]]; then
    echo "Error: Cargo.lock $crate did not update to $VERSION (got: $locked)" >&2
    exit 1
  fi
  echo "Stamped Cargo.lock $crate -> $locked"
done

echo "All files updated to version $VERSION"
