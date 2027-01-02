#!/usr/bin/env bash
set -eu
git init -q --initial-branch=main repo
cd repo
# Write the commits as raw objects so their headers can keep bytes that are not
# UTF-8 without an `encoding` header, as found in imported histories.
blob=$(printf 'caf\351\nplain\n' | git hash-object -w --stdin)
tree=$(printf '100644 blob %s\tfile.txt\0' "$blob" | git mktree -z)
commit() {
    # shellcheck disable=SC2059 # The arguments contain octal escapes.
    oid=$(printf "tree $tree\nauthor $2 <a@example.com> 1 +0000\ncommitter $3 <c@example.com> 2 +0000\n${5-}\n$4\n" |
        git hash-object -t commit -w --stdin)
    git update-ref "refs/heads/$1" "$oid"
}
commit main 'A' 'C' 'subject'
commit author 'Andr\351' 'C' 'subject'
commit committer 'A' 'Ren\351' 'subject'
commit summary 'A' 'C' 'caf\351'
# Names that Git can convert, as their encoding is known.
commit utf8 'Andr\303\251' 'Ren\303\251' 'caf\303\251'
commit declared 'Andr\351' 'Ren\351' 'caf\351' 'encoding ISO-8859-1\n'
