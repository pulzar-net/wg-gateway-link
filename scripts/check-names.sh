#!/bin/sh
# Fails when any name in DENYLIST (newline- or comma-separated, matched as
# whole words, case ignored) appears in a tracked file or path. Prints the
# files, never the names.
set -eu

if [ -z "${DENYLIST:-}" ]; then
    echo "check-names: DENYLIST is not set (repository variable)" >&2
    exit 1
fi

found=0
list="$(printf '%s\n' "${DENYLIST}" | tr ',' '\n' | sed 's/^ *//; s/ *$//' | grep -v '^$' || true)"
old_ifs="${IFS}"
IFS='
'
for name in ${list}; do
    files="$(git ls-files -z | xargs -0 grep -l -i -w -F -e "${name}" -- 2>/dev/null || true)"
    paths="$(git ls-files | grep -i -w -F -e "${name}" || true)"
    if [ -n "${files}${paths}" ]; then
        found=1
        printf 'a denied name appears in:\n%s\n%s\n' "${files}" "${paths}" | sed '/^$/d'
    fi
done
IFS="${old_ifs}"

[ "${found}" = 0 ] && echo "check-names: clean ($(printf '%s\n' "${list}" | wc -l | tr -d ' ') names)"
exit "${found}"
