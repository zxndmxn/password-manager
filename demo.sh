#!/usr/bin/env bash
set -euo pipefail
cd -- "$(dirname -- "$0")"

if command -v cargo >/dev/null 2>&1; then
    cargo build --release --locked
else
    "$HOME/.cargo/bin/cargo" build --release --locked
fi

demo_dir=$(mktemp -d "${TMPDIR:-/tmp}/password-manager-demo.XXXXXXXX")
trap 'rm -rf -- "$demo_dir"' EXIT
export PASSWORD_MANAGER_DIR="$demo_dir"
pm=./target/release/password-manager

printf '%s\n' 'Use demo-only inputs. Try “fake demo master 42” twice, label “demo”, and password “fake entry 42”.'
"$pm" add
printf '\n%s\n' 'List the label. Use the same demo master passphrase.'
"$pm" list
printf '\n%s\n' 'Update label “demo”. Try “fake entry updated 42” as the replacement.'
"$pm" update
printf '\n%s\n' 'Copy label “demo”. Paste into an unsaved text field while the command is running.'
"$pm" get
printf '\n%s\n' 'Change the master passphrase. Try “fake demo master 43” twice as the new value.'
"$pm" change-master
printf '\n%s\n' 'Remove label “demo” using the new demo master passphrase.'
"$pm" rm
printf '\n%s\n' 'Generate a 24-character password and copy it for up to 30 seconds.'
"$pm" generate
