#!/bin/sh
# A mount table entry and stat can both succeed when macOS blocks readdir.
# Check every root as the SSH user. Don't print names or write test files.
set -eu
export LC_ALL=C

access_denied=77
status=0

for target do
	# ls can report a denial on stderr even when it exits successfully.
	if detail=$(/bin/ls -f "$target" 2>&1 >/dev/null) && [ -z "$detail" ]; then
		continue
	fi

	printf '%s\n' "${detail:-Cannot list $target}" >&2

	case "$detail" in
		*'Operation not permitted'*) status=$access_denied ;;
		*) [ "$status" = "$access_denied" ] || status=1 ;;
	esac
done

exit "$status"
