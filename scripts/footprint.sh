#!/usr/bin/env bash
# Measures how much the fork changes the files of upstream quic-go: every changed line in such a file
# is a possible conflict in the next sync. See docs/MAINTAINING.md.
#
# Usage: scripts/footprint.sh [--check | --update] [<rev>]
#
#   --check   fail if a file has more hunks or more deleted lines than in scripts/footprint.baseline,
#             or if a changed upstream file is missing from it
#   --update  rewrite scripts/footprint.baseline
#   <rev>     measure this revision; without it, the work tree is measured (tracked files only)
#
# The base is the commit in scripts/upstream-base: upstream quic-go with the module path rewritten.
# Test files are reported, but not enforced. Generated mocks are not counted.
set -euo pipefail
export LC_ALL=C

die() {
	echo "footprint: $*" >&2
	exit 2
}

mode=report
rev=
for arg in "$@"; do
	case $arg in
	--check) mode=check ;;
	--update) mode=update ;;
	-*) die "unknown option $arg" ;;
	*) rev=$arg ;;
	esac
done

cd "$(dirname "$0")/.."
baseline=scripts/footprint.baseline
base=$(tr -d '[:space:]' <scripts/upstream-base)
git rev-parse -q --verify "$base^{commit}" >/dev/null ||
	die "commit $base (scripts/upstream-base) not found, fetch the full history"

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

# One line per .go file that differs from the base: kind, hunks, added lines, deleted lines, path.
# The path comes last, since it can contain spaces.
# The diff options are fixed, so that the user's configuration can't change the numbers.
# shellcheck disable=SC2086 # an empty $rev must not become an argument
git -c core.quotePath=false diff -U0 --inter-hunk-context=0 --diff-algorithm=myers --indent-heuristic \
	--no-renames --no-ext-diff --no-textconv --no-color --src-prefix=a/ --dst-prefix=b/ \
	"$base" ${rev:+"$rev"} -- '*.go' >"$tmp/diff"
awk '
	# The rest of the "diff --git" line is "a/<path> b/<path>", and without renames the paths are the same.
	# git quotes a path that contains special characters.
	function name(s) {
		s = substr(s, 1, (length(s) - 1) / 2)
		sub(/^"?a\//, "", s)
		sub(/"$/, "", s)
		return s
	}
	function flush(kind) {
		if (path == "" || path ~ /^internal\/mocks\// || path ~ /(^|\/)mock_[^\/]*_test\.go$/) return
		kind = path ~ /_test\.go$/ ? "test" : "code"
		if (new) kind = "new" kind
		print kind, hunks + 0, added + 0, deleted + 0, path
	}
	/^diff --git / { flush(); path = name(substr($0, 12)); hunks = added = deleted = new = body = 0; next }
	!body && /^new file mode / { new = 1 }
	/^@@/ { hunks++; body = 1; next }
	body && /^\+/ { added++ }
	body && /^-/ { deleted++ }
	END { flush() }
' "$tmp/diff" >"$tmp/files"

# table <kind> <title>
table() {
	echo "$2"
	printf '%6s %7s %7s  %s\n' hunks added deleted file
	awk -v kind="$1" '$1 == kind' "$tmp/files" | sort -k2,2nr -k5 |
		awk '{ h += $2; a += $3; d += $4; printf "%6d %7d %7d  ", $2, $3, $4; sub(/^[^ ]+ [^ ]+ [^ ]+ [^ ]+ /, ""); print }
			END { printf "%6d %7d %7d  total, %d files\n", h, a, d, NR }'
	echo
}

table code "Changed upstream files"
table test "Changed upstream test files (not enforced)"
awk '$1 == "newcode" { n++; lines += $3 } END { printf "Fork-only non-test Go files: %d, %d lines\n", n, lines }' "$tmp/files"

awk 'sub(/^code /, "")' "$tmp/files" | sort -k4 >"$tmp/current"

case $mode in
update)
	{
		echo "# hunks, added lines, deleted lines, path. Written by scripts/footprint.sh --update."
		cat "$tmp/current"
	} >"$baseline"
	echo "wrote $baseline"
	;;
check)
	[ -f "$baseline" ] || die "$baseline not found"
	tr -d '\r' <"$baseline" >"$tmp/baseline"
	echo
	awk '
		/^#/ { next }
		{ path = $0; sub(/^[^ ]+ [^ ]+ [^ ]+ /, "", path) }
		FILENAME == ARGV[1] { hunks[path] = $1; deleted[path] = $3; next }
		{ seen[path] = 1 }
		!(path in hunks) { printf "FAIL %s: changed upstream file is not in the baseline (%d hunks, %d deleted lines)\n", path, $1, $3; failed = 1; next }
		$1 > hunks[path] { printf "FAIL %s: %d hunks, baseline %d\n", path, $1, hunks[path]; failed = 1 }
		$3 > deleted[path] { printf "FAIL %s: %d deleted lines, baseline %d\n", path, $3, deleted[path]; failed = 1 }
		$1 < hunks[path] || $3 < deleted[path] { lower = 1 }
		END {
			for (f in hunks) if (!(f in seen)) lower = 1
			if (failed) exit 1
			print "footprint check passed"
			if (lower) print "The footprint is lower than the baseline: run scripts/footprint.sh --update and commit the result."
		}
	' "$tmp/baseline" "$tmp/current"
	;;
esac
