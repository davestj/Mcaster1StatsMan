#!/bin/bash
# Changes the version everywhere it appears. Do this for every build with changes.
#   scripts/version-bump.sh patch     0.1.0-beta -> 0.1.1-beta   (fixes)
#   scripts/version-bump.sh minor     0.1.0-beta -> 0.2.0-beta   (new features)
#   scripts/version-bump.sh major     0.1.0-beta -> 1.0.0-beta
#   scripts/version-bump.sh 1.0.0     exactly this
set -euo pipefail
cd "$(dirname "$0")/.."
export PATH="/opt/homebrew/opt/rustup/bin:$HOME/.cargo/bin:$PATH"

old=$(cat VERSION.txt)
suffix=""; [[ "$old" == *-* ]] && suffix="-${old#*-}"
IFS=. read -r major minor patch <<< "${old%%-*}"
case "${1:-}" in
    patch) new="$major.$minor.$((patch + 1))$suffix" ;;
    minor) new="$major.$((minor + 1)).0$suffix" ;;
    major) new="$((major + 1)).0.0$suffix" ;;
    [0-9]*.[0-9]*.[0-9]*) new="$1" ;;
    *) sed -n '2,7s/^# *//p' "$0"; exit 1 ;;
esac

# Badges write "-" as "--".
OLD="$old" NEW="$new" perl -pi -e '
    my ($o, $n) = ($ENV{OLD}, $ENV{NEW});
    if ($ARGV eq "Cargo.toml") { s/^version = "\Q$o\E"/version = "$n"/ }
    elsif ($ARGV eq "VERSION.txt") { s/\Q$o\E/$n/ }
    else {
        s/Current Version \(\Q$o\E\)/Current Version ($n)/;
        s/-/--/g for $o, $n;
        s/version-\Q$o\E-/version-$n-/;
    }' VERSION.txt Cargo.toml README.md
cargo update --quiet --workspace --offline   # refreshes Cargo.lock, only for our own crates

for file in VERSION.txt Cargo.toml Cargo.lock README.md; do
    grep -qF -e "$new" -e "${new//-/--}" "$file" || { echo "$file was not updated"; exit 1; }
done
echo "$old -> $new"
