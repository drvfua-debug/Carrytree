#!/usr/bin/env bash
set -euo pipefail

version='0.19.1'
asset="restic_${version}_linux_amd64.bz2"
release_url="https://github.com/restic/restic/releases/download/v${version}"
project_root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
tool_dir="${1:-${project_root}/.tools}"
target="${tool_dir}/restic-${version}"

case "$(uname -s)-$(uname -m)" in
  Linux-x86_64) ;;
  *) printf '%s\n' 'This installer supports Linux x86_64 only.' >&2; exit 2 ;;
esac

if [[ -e "${target}" || -L "${target}" ]]; then
  printf '%s\n' 'Refusing to replace an existing restic target.' >&2
  exit 2
fi

mkdir -p -- "${tool_dir}"
chmod 700 -- "${tool_dir}"
temp_dir="$(mktemp -d "${tool_dir}/.restic-${version}.XXXXXX")"
trap 'rm -rf -- "${temp_dir}"' EXIT

curl --fail --silent --show-error --location --proto '=https' --tlsv1.2 \
  "${release_url}/${asset}" --output "${temp_dir}/${asset}"
curl --fail --silent --show-error --location --proto '=https' --tlsv1.2 \
  "${release_url}/SHA256SUMS" --output "${temp_dir}/SHA256SUMS"

expected="$(awk -v wanted="${asset}" '$2 == wanted { print $1; exit }' "${temp_dir}/SHA256SUMS")"
if [[ ! "${expected}" =~ ^[[:xdigit:]]{64}$ ]]; then
  printf '%s\n' 'Official restic checksum entry is missing or invalid.' >&2
  exit 3
fi
actual="$(sha256sum "${temp_dir}/${asset}" | awk '{ print $1 }')"
if [[ "${actual}" != "${expected}" ]]; then
  printf '%s\n' 'restic release archive checksum verification failed.' >&2
  exit 3
fi

bzip2 --decompress --stdout -- "${temp_dir}/${asset}" > "${temp_dir}/restic"
chmod 700 -- "${temp_dir}/restic"
if ! "${temp_dir}/restic" version | grep -Eq "^restic ${version} "; then
  printf '%s\n' 'restic version output did not match the pinned release.' >&2
  exit 3
fi
if ! ln -- "${temp_dir}/restic" "${target}"; then
  printf '%s\n' 'Could not install the verified restic binary.' >&2
  exit 4
fi
if ! "${target}" version | grep -Eq "^restic ${version} "; then
  printf '%s\n' 'Installed restic version did not match the pinned release.' >&2
  exit 4
fi
printf 'Installed verified restic %s at %s\n' "${version}" "${target}"
