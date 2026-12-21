#!/usr/bin/env bash
set -eu
scenario=$1
git init -q --object-format="$2" --ref-format="$3" repo
cd repo
export GIT_AUTHOR_NAME='Commit Author' GIT_AUTHOR_EMAIL=author@example.invalid
export GIT_COMMITTER_NAME='First Committer' GIT_COMMITTER_EMAIL=first@example.invalid
export GIT_AUTHOR_DATE='1000000000 +0000' GIT_COMMITTER_DATE='1000000001 +0130'
git commit -qm initial --allow-empty
case "$scenario" in
reference_transactions_and_discovery)
    git worktree add -q --detach ../linked HEAD
    ;;
tag_creation_requires_signing_opt_in)
    printf '#!/bin/sh\ntouch signed\nexit 1\n' > signer
    chmod +x signer
    git config gpg.program ./signer
    git config tag.gpgSign true
    ;;
reflog_ignores_log_show_signature)
    # With log.showSignature, Git prints the verifier's output before signed entries.
    header=gpgsig
    if [ "$2" = sha256 ]; then
        header=gpgsig-sha256
    fi
    printf '#!/bin/sh\necho "gpg: verification output" >&2\nexit 1\n' > verifier
    chmod +x verifier
    signed=$(printf '%s\n' \
        "tree $(git rev-parse 'HEAD^{tree}')" \
        "parent $(git rev-parse HEAD)" \
        "author $GIT_AUTHOR_NAME <$GIT_AUTHOR_EMAIL> $GIT_AUTHOR_DATE" \
        "committer $GIT_COMMITTER_NAME <$GIT_COMMITTER_EMAIL> $GIT_COMMITTER_DATE" \
        "$header -----BEGIN PGP SIGNATURE-----" \
        ' ' \
        ' c2lnbmF0dXJl' \
        ' -----END PGP SIGNATURE-----' \
        '' \
        signed | git hash-object -t commit -w --stdin)
    git update-ref -m signed HEAD "$signed"
    git config gpg.program ./verifier
    git config log.showSignature true
    ;;
esac
