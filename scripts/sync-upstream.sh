#!/usr/bin/env bash
# Merges an upstream quic-go commit into the current branch. See docs/MAINTAINING.md.
#
# Usage: scripts/sync-upstream.sh <upstream ref or commit>, e.g. upstream/master or a release tag
#
# The script rewrites the module path in the last merged upstream commit and in the new one, and merges the
# second rewritten tree into HEAD, using the first one as the merge base. Both are rewritten by the same rules,
# so that a change of the rules never shows up as a difference. The merge is left in the index and the work tree,
# with MERGE_HEAD set, for "git commit" to create the merge commit. Nothing is pushed, and the only remote that
# is fetched from is "upstream".
set -euo pipefail
export LC_ALL=C

upstream_module=github.com/quic-go/quic-go
fork_module=github.com/AeonDave/mp-quic-go

die() {
	echo "sync-upstream: $*" >&2
	exit 1
}

# The trees are built from the bytes stored in the repository, without line ending conversion. Commands that
# touch the work tree of the user are plain git: there, the user's core.autocrlf applies, or git would
# consider a CRLF checkout to be modified.
g() {
	command git -c core.autocrlf=false -c core.eol=lf -c core.safecrlf=false -c core.quotePath=false "$@"
}

# is_upstream <commit> says if the commit has quic-go's module path.
is_upstream() {
	g cat-file blob "$1:go.mod" 2>/dev/null | tr -d '\r' | grep -x "module $upstream_module" >/dev/null
}

# resolve <ref> prints the upstream commit, fetching it from the upstream remote if necessary.
resolve() {
	local ref=$1 commit
	if g remote get-url upstream >/dev/null 2>&1; then
		case $ref in
		upstream/*) g fetch -q --no-tags upstream >&2 || die "fetching from upstream failed" ;;
		esac
	fi
	commit=$(g rev-parse -q --verify "$ref^{commit}") || commit=
	if [ -z "$commit" ] || ! is_upstream "$commit"; then
		# This module has tags of its own, so quic-go's tags are not fetched into refs/tags.
		g remote get-url upstream >/dev/null 2>&1 && g fetch -q --no-tags upstream "$ref" >&2 &&
			commit=$(g rev-parse -q --verify 'FETCH_HEAD^{commit}') ||
			die "upstream commit $ref not found. Add the remote: git remote add upstream https://$upstream_module"
	fi
	is_upstream "$commit" || die "$ref is not a quic-go commit (go.mod doesn't declare $upstream_module)"
	echo "$commit"
}

# rewrite <commit> prints the tree of the commit with the module path rewritten.
# Links (https://github.com/quic-go/quic-go/...) are kept, and so is integrationtests/upstream,
# which tests against the real quic-go.
rewrite() (
	set -euo pipefail # command substitutions don't inherit -e
	dir=$(mktemp -d "$tmp/tree.XXXXXX")
	export GIT_INDEX_FILE="$dir.index"
	g read-tree "$1"
	g --work-tree="$dir" checkout-index -a -f
	cd "$dir"
	w() { g --git-dir="$gitdir" --work-tree=. "$@"; }
	paths=('*.go' go.mod .golangci.yml ':(exclude)integrationtests/upstream')
	w grep -z -l -I -F "$upstream_module" -- "${paths[@]}" >"$dir.files" || [ $? -eq 1 ]
	xargs -0 -r perl -pi -e 's{(?<!://)github\.com/quic-go/quic-go(?![\w-])}{github.com/AeonDave/mp-quic-go}g' <"$dir.files"
	# The name of the root package (quic) differs from the last element of the new import path.
	w grep -z -l -E "^[[:space:]]*(import[[:space:]]+)?\"$fork_module\"\r?$" -- '*.go' >"$dir.root" || [ $? -eq 1 ]
	xargs -0 -r perl -pi -e 's{^(\s*(?:import\s+)?)"github\.com/AeonDave/mp-quic-go"(\r?)$}{$1quic "github.com/AeonDave/mp-quic-go"$2}' <"$dir.root"
	# The new import paths sort differently.
	perl -0 -ne 'print if /\.go\0$/' "$dir.files" | xargs -0 -r gofmt -w
	w add -u
	w write-tree
)

main() {
	[ $# -eq 1 ] || die "usage: scripts/sync-upstream.sh <upstream ref or commit>"
	local ref=$1
	cd "$(dirname "$0")/.."
	for tool in perl gofmt; do
		command -v "$tool" >/dev/null || die "$tool not found"
	done
	echo 'package p' | gofmt >/dev/null || die "gofmt doesn't work"
	gitdir=$(g rev-parse --absolute-git-dir)

	# The user's configuration decides what is dirty. This also refreshes the index.
	[ -z "$(git status --porcelain)" ] || die "the work tree is not clean"
	! g rev-parse -q --verify MERGE_HEAD >/dev/null || die "a merge is in progress"

	local mechanical old new
	mechanical=$(tr -d '[:space:]' <scripts/upstream-base)
	old=$(tr -d '[:space:]' <scripts/upstream-commit)
	mechanical=$(g rev-parse -q --verify "$mechanical^{commit}") || die "the commit in scripts/upstream-base was not found"
	old=$(g rev-parse -q --verify "$old^{commit}") || die "the commit in scripts/upstream-commit was not found"
	[ "$(g rev-parse "$mechanical^")" = "$old" ] ||
		die "scripts/upstream-base is not the mechanical commit on top of scripts/upstream-commit"

	new=$(resolve "$ref")
	if [ "$new" != "$old" ]; then
		! g merge-base --is-ancestor "$new" "$old" || die "$ref is older than the merged upstream commit $old"
		g merge-base --is-ancestor "$old" "$new" ||
			echo "warning: $ref doesn't contain $old. Changes that are only in the latter are reverted by the merge."
	fi

	local name
	case $ref in
	v[0-9]*) name=$ref ;;
	*) name=$(g rev-parse --short=8 "$new") ;;
	esac

	tmp=$(mktemp -d)
	trap 'rm -rf "$tmp"' EXIT
	local base_tree new_tree base_commit theirs
	base_tree=$(rewrite "$old")
	new_tree=$(rewrite "$new")
	[ "$base_tree" = "$(g rev-parse "$mechanical^{tree}")" ] ||
		echo "note: the rewrite rules (or gofmt) changed since $(g rev-parse --short=8 "$mechanical"). This doesn't affect the merge."
	base_commit=$(g commit-tree "$base_tree" -p "$old" -m "merge base: rewrite of $old")
	theirs=$(g commit-tree "$new_tree" -p "$new" -m "rewrite module path to $fork_module (quic-go $name)")

	local status=0
	g -c merge.conflictStyle=zdiff3 merge-tree --write-tree --merge-base="$base_commit" HEAD "$theirs" >"$tmp/merge" || status=$?
	[ "$status" -le 1 ] || die "git merge-tree failed (git 2.40 or later is required)"
	local tree
	tree=$(head -n 1 "$tmp/merge")

	if [ "$new" = "$old" ] && [ "$tree" = "$(g rev-parse 'HEAD^{tree}')" ]; then
		echo "Already up to date with $ref: nothing changed."
		return
	fi

	# The conflicted files, as "<mode> <object> <stage><TAB><path>", end at the first empty line.
	# The messages of git follow. The ones about merged files and conflicts inside a file only repeat the list.
	awk 'NR > 1 { if ($0 == "") exit; print }' "$tmp/merge" >"$tmp/stages"
	awk 'messages && !/^Auto-merging / && !/: Merge conflict in /; $0 == "" { messages = 1 }' "$tmp/merge" >"$tmp/messages"
	cut -f2 "$tmp/stages" | sort -u >"$tmp/conflicts"

	git read-tree -m -u HEAD "$tree"
	# Replace the merged entries of the conflicted files by their stages, so that "git commit" refuses to run
	# until they are resolved. This is plain git too: g would mark the files that were just written with CRLF line
	# endings as modified, and "git merge --abort" would refuse to reset them.
	{
		awk '{ print "0 0000000000000000000000000000000000000000\t" $0 }' "$tmp/conflicts"
		cat "$tmp/stages"
	} | git update-index --index-info

	g rev-parse --short=12 "$theirs" >scripts/upstream-base
	g rev-parse --short=12 "$new" >scripts/upstream-commit
	git add scripts/upstream-base scripts/upstream-commit

	echo "$theirs" >"$(g rev-parse --git-path MERGE_HEAD)"
	echo no-ff >"$(g rev-parse --git-path MERGE_MODE)"
	echo "merge quic-go $name" >"$(g rev-parse --git-path MERGE_MSG)"

	echo
	if [ -s "$tmp/conflicts" ]; then
		echo "Conflicted files:"
		sed 's/^/  /' "$tmp/conflicts"
	fi
	if [ "$status" -eq 0 ]; then
		echo "No conflicts."
	elif [ -s "$tmp/messages" ]; then
		echo "Messages of git. \"git commit\" doesn't stop for a conflict that is only listed here:"
		sed 's/^/  /' "$tmp/messages"
	fi
	cat <<EOF

The merge of quic-go $name is in the index and the work tree. Remaining steps:
  1. Resolve the conflicts, and "git add" the files ("git merge --abort" gives up).
  2. Look for module paths that the rules don't rewrite, e.g. in workflows:
       git diff --cached -U0 | grep -E '^\+.*github\.com/quic-go/quic-go'
  3. Run the checks listed in docs/MAINTAINING.md.
  4. scripts/footprint.sh --check, then --update once the differences are reviewed.
  5. Update the upstream base in README.md and CHANGELOG.md, and the table in docs/MAINTAINING.md. The mechanical
     commit is $(g rev-parse --short=8 "$theirs").
  6. "git add" these files, and "git commit" (describe how the conflicts were resolved).
EOF
}

main "$@"
