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
# The diff options are fixed, so that the user's configuration can't change the numbers.
# shellcheck disable=SC2086 # an empty $rev must not become an argument
git -c core.quotePath=false diff -U0 --inter-hunk-context=0 --diff-algorithm=myers --indent-heuristic \
	--no-renames --no-ext-diff --no-textconv --no-color --src-prefix=a/ --dst-prefix=b/ \
	"$base" ${rev:+"$rev"} -- '*.go' >"$tmp/diff"
awk '
	function flush(kind) {
		if (path == "" || path ~ /^internal\/mocks\// || path ~ /(^|\/)mock_[^\/]*_test\.go$/) return
		kind = path ~ /_test\.go$/ ? "test" : "code"
		if (new) kind = "new" kind
		print kind, hunks + 0, added + 0, deleted + 0, path
	}
	/^diff --git / { flush(); path = substr($4, 3); hunks = added = deleted = new = body = 0; next }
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
	awk -v kind="$1" '$1 == kind' "$tmp/files" | sort -k2,2nr -k5,5 |
		awk '{ printf "%6d %7d %7d  %s\n", $2, $3, $4, $5; h += $2; a += $3; d += $4 }
			END { printf "%6d %7d %7d  total, %d files\n", h, a, d, NR }'
	echo
}

table code "Changed upstream files"
table test "Changed upstream test files (not enforced)"
awk '$1 == "newcode" { n++; lines += $3 } END { printf "Fork-only non-test Go files: %d, %d lines\n", n, lines }' "$tmp/files"

awk '$1 == "code" { print $2, $3, $4, $5 }' "$tmp/files" | sort -k4,4 >"$tmp/current"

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
		FILENAME == ARGV[1] { if (!/^#/) { hunks[$4] = $1; deleted[$4] = $3 }; next }
		{ seen[$4] = 1 }
		!($4 in hunks) { printf "FAIL %s: changed upstream file is not in the baseline (%d hunks, %d deleted lines)\n", $4, $1, $3; failed = 1; next }
		$1 > hunks[$4] { printf "FAIL %s: %d hunks, baseline %d\n", $4, $1, hunks[$4]; failed = 1 }
		$3 > deleted[$4] { printf "FAIL %s: %d deleted lines, baseline %d\n", $4, $3, deleted[$4]; failed = 1 }
		$1 < hunks[$4] || $3 < deleted[$4] { lower = 1 }
		END {
			for (f in hunks) if (!(f in seen)) lower = 1
			if (failed) exit 1
			print "footprint check passed"
			if (lower) print "The footprint is lower than the baseline: run scripts/footprint.sh --update and commit the result."
		}
	' "$tmp/baseline" "$tmp/current"
	;;
esac
