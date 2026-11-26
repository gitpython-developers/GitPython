#!/usr/bin/env bash
set -eu
export GIT_AUTHOR_NAME='GitPython Tests' GIT_AUTHOR_EMAIL='tests@example.invalid'
export GIT_COMMITTER_NAME="$GIT_AUTHOR_NAME" GIT_COMMITTER_EMAIL="$GIT_AUTHOR_EMAIL"
export GIT_AUTHOR_DATE='2001-01-01T00:00:00 +0000'
export GIT_COMMITTER_DATE="$GIT_AUTHOR_DATE"
git init -q -b master repo
cd repo
git commit --allow-empty -qm 'Initial commit'
oid=$(git rev-parse HEAD)
for index in 0 1 2 3 4 5 6 7 8 9 10 11; do
    name=$(printf 'module%02d' "$index")
    git update-index --add --cacheinfo "160000,$oid,$name"
    printf '[submodule "%s"]\npath = %s\nurl = ../%s\n' "$name" "$name" "$name" >>.gitmodules
done
git add .gitmodules
git commit -qm 'Add submodules'
