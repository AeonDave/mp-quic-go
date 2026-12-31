#!/usr/bin/env bash
# Tests footprint.sh and sync-upstream.sh in a small repository created for the test.
#
# Usage: scripts/test.sh
set -euo pipefail
export LC_ALL=C

scripts=$(cd "$(dirname "$0")" && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

# The configuration of the user must not change the result.
export GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL="$tmp/gitconfig"
git config --global user.name test
git config --global user.email test@example.com
git config --global init.defaultBranch master
git config --global core.autocrlf false

failed=0
fail() {
	echo "FAIL $test: $*"
	failed=1
}

commit() {
	git add -A
	git commit -q -m "$1"
}

# go_file <path> <package> writes a Go file with 9 constants, whose names contain the path.
go_file() {
	local i id
	id=$(tr -c 'a-zA-Z0-9\n' _ <<<"$1")
	mkdir -p "$(dirname "$1")"
	{
		printf 'package %s\n\n' "$2"
		for i in 1 2 3 4 5 6 7 8 9; do echo "const $id$i = $i"; done
	} >"$1"
}

# change <path> <n>... changes the values of these constants, one hunk each.
change() {
	local path=$1 i
	shift
	for i; do
		sed "s/$i = .*/$i = 100/" "$path" >"$tmp/changed"
		cat "$tmp/changed" >"$path"
	done
}

# The branch "master" is a fork that merged the commit "base". The other branches are later upstream commits.
create_repo() {
	git init -q "$tmp/template"
	cd "$tmp/template"
	printf 'module github.com/quic-go/quic-go\n\ngo 1.27\n' >go.mod
	local f
	for f in 'a z' 'c z' conflict clean{1..20}; do go_file "$f.go" quic; done
	go_file internal/qerr/one.go qerr
	go_file internal/qerr/two.go qerr
	commit base
	git tag base

	git checkout -q -b clean
	for f in {1..20}; do change "clean$f.go" 5; done
	commit clean

	git checkout -q -b space
	mkdir sub
	printf 'package sub\n\nimport (\n\t"%s"\n\t"%s"\n)\n' github.com/quic-go/quic-go \
		github.com/quic-go/quic-go/internal/qerr >'sub/new file.go'
	commit space

	git checkout -q -b conflict clean
	sed 's/5 = .*/5 = 200/' conflict.go >"$tmp/changed"
	cat "$tmp/changed" >conflict.go
	commit conflict

	# The files of a directory move to two others, so git can't tell where files added by the fork belong.
	git checkout -q -b split
	mkdir internal/first internal/second
	git mv internal/qerr/one.go internal/first/one.go
	git mv internal/qerr/two.go internal/second/two.go
	commit split

	git checkout -q -b split-only clean
	mkdir internal/first internal/second
	git mv internal/qerr/one.go internal/first/one.go
	git mv internal/qerr/two.go internal/second/two.go
	commit split-only

	git checkout -q --detach base
	printf 'module github.com/AeonDave/mp-quic-go\n\ngo 1.27\n' >go.mod
	commit mechanical
	git checkout -q -B master
	mkdir scripts
	cp "$scripts/footprint.sh" "$scripts/sync-upstream.sh" scripts
	git rev-parse HEAD >scripts/upstream-base
	git rev-parse base >scripts/upstream-commit
	go_file internal/qerr/fork.go qerr
	change conflict.go 5
	change 'a z.go' 2
	change 'c z.go' 2 4 6
	commit fork
	bash scripts/footprint.sh --update >/dev/null
	commit baseline
}

# start <name> begins a test in a copy of the repository.
start() {
	test=$1
	rm -rf "$tmp/repo"
	cp -R "$tmp/template" "$tmp/repo"
	cd "$tmp/repo"
}

sync() {
	bash scripts/sync-upstream.sh "$(git rev-parse "$1")" >"$tmp/out" 2>&1 || {
		fail "sync-upstream.sh failed"
		cat "$tmp/out"
	}
}

has() { grep -F -- "$1" "$tmp/out" >/dev/null || fail "the output doesn't contain: $1"; }
hasnt() { ! grep -F -- "$1" "$tmp/out" >/dev/null || fail "the output contains: $1"; }

create_repo

start "footprint: paths with spaces"
grep -x '1 1 1 a z.go' scripts/footprint.baseline >/dev/null || fail "a z.go is not in the baseline"
grep -x '3 3 3 c z.go' scripts/footprint.baseline >/dev/null || fail "c z.go is not in the baseline"
bash scripts/footprint.sh --check >"$tmp/out" || fail "--check fails on the baseline"
has '     1       1       1  a z.go'
change 'a z.go' 2 5 8
if bash scripts/footprint.sh --check >"$tmp/out"; then fail "--check passes with more hunks"; fi
has 'FAIL a z.go: 3 hunks, baseline 1'
hasnt 'FAIL c z.go'
git checkout -q -- 'a z.go'
change 'clean1.go' 5
if bash scripts/footprint.sh --check >"$tmp/out"; then fail "--check passes with a file that is not in the baseline"; fi
has 'FAIL clean1.go: changed upstream file is not in the baseline'

start "sync: no conflicts, a path with a space"
sync space
has 'No conflicts.'
git show ':sub/new file.go' >"$tmp/new" || fail "the new file is not in the index"
printf 'package sub\n\nimport (\n\tquic "%s"\n\t"%s"\n)\n' github.com/AeonDave/mp-quic-go \
	github.com/AeonDave/mp-quic-go/internal/qerr >"$tmp/want"
diff "$tmp/want" "$tmp/new" || fail "wrong rewrite"
git commit -q -m merge || fail "git commit failed"
[ "$(git rev-parse HEAD^2^)" = "$(git rev-parse space)" ] || fail "wrong parents"

start "sync: conflict"
sync conflict
hasnt 'No conflicts.'
has '  conflict.go'
if git commit -q -m merge >/dev/null 2>&1; then fail "git commit accepts unresolved conflicts"; fi

start "sync: conflict that leaves no unmerged file"
sync split-only
hasnt 'No conflicts.'
has 'CONFLICT (directory rename split)'

start "sync: both kinds of conflicts"
sync split
has '  conflict.go'
has 'CONFLICT (directory rename split)'

start "sync: already merged"
sync base
has 'nothing changed'
[ -z "$(git status --porcelain)" ] || fail "the work tree changed"

for autocrlf in true false; do
	start "sync: git merge --abort with core.autocrlf=$autocrlf"
	git config core.autocrlf $autocrlf
	sync conflict
	# No other git command may run before: git status refreshes the index, and hides stale entries.
	git merge --abort || fail "git merge --abort failed"
	[ -z "$(git status --porcelain)" ] || fail "the work tree is not clean"
done

[ $failed -eq 0 ] || exit 1
echo "all tests passed"
