#!/bin/sh
# Run after go mod download, in the same module cache as the static build.
set -eu
go mod verify >&2
printf 'Go standard library %s\n' "$(go env GOVERSION)"
cat "$(go env GOROOT)/LICENSE"
modules=$(awk '$1 == "require" && $3 ~ /^v[0-9]/ {print $2}
               $2 ~ /^v[0-9]/ {print $1}' go.mod)
test -n "$modules"
for module in $modules; do
    dir=$(go list -m -f '{{.Dir}}' "$module")
    version=$(go list -m -f '{{.Version}}' "$module")
    test -d "$dir" && test -n "$version" || exit 1
    license=
    for file in "$dir"/LICENSE* "$dir"/LICENCE* "$dir"/COPYING* "$dir"/NOTICE*; do
        test -f "$file" || continue
        case "${file##*/}" in
            NOTICE*) ;;
            *) grep -Eiq 'permission|redistribution|apache license' "$file" || exit 1
               license=yes ;;
        esac
        printf '\n%s %s / %s\n\n' "$module" "$version" "${file##*/}"
        cat "$file"
    done
    if test -z "$license"; then echo "No license for $module" >&2; exit 1; fi
done
