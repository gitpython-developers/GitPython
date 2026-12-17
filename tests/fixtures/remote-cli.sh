#!/usr/bin/env bash
set -eu

git init --initial-branch=main --object-format="${2:-sha1}" --ref-format="${3:-files}" source
git -C source commit --allow-empty -m first
case "$1" in
    push-tab-source)
        git clone --bare source receiver
        git -C source remote add origin ../receiver
        blob=$(printf 'draft\n' | git -C source hash-object -w --stdin)
        tree=$(printf '100644 blob %s\tguide\t[draft].txt\0' "$blob" | git -C source mktree -z)
        commit=$(git -C source commit-tree "$tree" -p HEAD -m draft)
        git -C source update-ref refs/heads/main "$commit"
        ;;
    push-mirror)
        git clone --bare source mirror
        git -C source commit --allow-empty -m second
        git clone source clone
        git -C clone remote set-url origin ../source
        git -C clone remote add mirror ../mirror
        git -C clone fetch mirror
        git -C clone config branch.main.pushRemote mirror
        git -C clone config remote.mirror.mirror true
        git -C clone config push.default upstream
        ;;
    fetch)
        git clone source clone
        git -C clone remote set-url origin ../source
        git -C source commit --allow-empty -m second
        ;;
    tag-named-like-branch)
        git clone source clone
        git -C clone remote set-url origin ../source
        git -C source commit --allow-empty -m second
        git -C source tag refs/heads/main
        ;;
    abbreviated-tag-source)
        git clone source clone
        git -C clone remote set-url origin ../source
        git -C clone tag refs/archive/v1
        git -C source commit --allow-empty -m second
        git -C source tag v1
        ;;
    notes-and-tag-wildcards)
        git clone source clone
        git -C clone remote set-url origin ../source
        git -C clone config --unset-all remote.origin.fetch
        git -C clone config --add remote.origin.fetch '+refs/notes/*:refs/notes/*'
        git -C clone config --add remote.origin.fetch '+refs/tags/*:refs/tags/*'
        git -C source notes add -m 'a note'
        initial_notes=$(git -C source rev-parse refs/notes/commits)
        git -C source notes append -m 'more notes'
        git -C source update-ref refs/fixture/updated-notes refs/notes/commits
        git -C source update-ref refs/notes/commits "$initial_notes"
        ;;
    prefetch)
        git -C source branch second
        git clone source clone
        git -C clone remote set-url origin ../source
        git -C clone fetch --prefetch
        ;;
    quoted)
        git init --initial-branch=main parent
        ;;
    remote-helper)
        git clone source clone
        git -C clone remote add helper nope::unreachable
        ;;
    remote-helper-stderr)
        git clone source clone
        git -C clone remote add helper stderr-fixture::unused
        mkdir bin
        cat >bin/git-remote-stderr-fixture <<'EOF'
#!/bin/sh
printf '%s\n' 'Counting objects: 2, done.' 'warning: 1 line adds whitespace errors.' >&2
printf '\treport: 2026.txt\n' >&2
exit 1
EOF
        chmod +x bin/git-remote-stderr-fixture
        ;;
    fetch-rejected)
        git -C source branch other
        git clone source clone
        git -C clone remote set-url origin ../source
        git -C clone config remote.origin.fetch 'refs/heads/*:refs/remotes/origin/*'
        git -C source commit --amend --allow-empty -m rewritten
        ;;
    pull-untracked)
        git clone source clone
        git -C clone remote set-url origin ../source
        printf 'source\n' >source/new.txt
        git -C source add new.txt
        git -C source commit -m 'add new.txt'
        printf 'local\n' >clone/new.txt
        ;;
esac
