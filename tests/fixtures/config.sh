#!/usr/bin/env bash
set -eu
case "$1" in
continued-values)
    case "$2" in
        0) printf '%s' $'[a]\n\tk = one\\\n two # C:\\Users\n' > config ;;
        1) printf '%s' $'[a]\n\tk = one\\\n two ; C:\\Users\n' > config ;;
        2) printf '%s' $'[a]\n\tk = one\\\n two\\tthree # C:\\Users\n' > config ;;
        3) printf '%s' $'[a]\n\tk = one\\\n "two # three" # C:\\Users\n' > config ;;
        4) printf '%s' $'[a]\n\tk = value \\' > config ;;
        5) printf '%s' $'[a]\n\tk = value \\\n' > config ;;
        6) printf '%s' $'[a]\n\tk = value \t\\\n' > config ;;
        7) printf '%s' $'[a]\n\tk = one\\\n two \\\n' > config ;;
        8) printf '%s' $'[a]\n\tk = C:\\Users \\\n' > config ;;
        9) printf '%s' $'[a]\n\tk = val\\\\\n next\n' > config ;;
        *) exit 1 ;;
    esac
    cp config baseline
    ;;
unquoted-escapes)
    while IFS= read -r line; do
        if [ "$line" = '[custom]' ]; then continue; fi
        key=${line%% =*}
        key=${key#  }
        printf '%s\n' '[custom]' "$line" > "$key"
    done < "$2"
    ;;
empty) : ;;
git-with-system-config)
    cat > git <<'EOF'
#!/usr/bin/env sh
GIT_CONFIG_SYSTEM="${0%/*}/system-config"
export GIT_CONFIG_SYSTEM
exec "$GIT_PYTHON_TEST_REAL_GIT" "$@"
EOF
    chmod +x git
    printf '[includeIf "hostname:*"]\npath = ./machine\n' > system-config
    printf '[submodule "module"]\nbranch = machine\n' > machine
    ;;
lock-errors)
    case "$2" in
        missing) : ;;
        unwritable) mkdir parent; chmod 500 parent ;;
        *) exit 1 ;;
    esac
    ;;
values)
    cat > config <<'EOF'
[CoRe]
Flag
number = 1
number = 2
[remote "Origin"]
url = first
EOF
    ;;
includes)
    git init -q repo
    printf '[values]\nsource = included\n' > included
    git config --file config values.source before
    git config --file config include.path "$PWD/included"
    git config --file config --add values.source after
    gitdir=$(git -C repo rev-parse --absolute-git-dir)
    git config --file config "includeIf.gitdir:$gitdir.path" "$PWD/included"
    ;;
home-includes)
    git init -q home/target/repo
    git init -q home/other/repo
    printf '[includeIf "gitdir:~/target/"]\npath = ./included\n' > config
    printf '[values]\nsource = included\n' > included
    ;;
hostname-includes)
    cat > .gitconfig <<EOF
[user]
    name = Shared User
    email = user@example.invalid
[submodule "module"]
    branch = shared
EOF
    cat > .gitconfig-matched <<'EOF'
[user]
    name = Machine User
[submodule "module"]
    branch = machine
EOF
    printf '[submodule "module"]\nbranch = other\n' > .gitconfig-unmatched
    config=.gitconfig
    keyword=hostname
    header_comment=
    path_comment=
    case "$2" in
        hostname|relative) ;;
        escaped) keyword='host\name' ;;
        carriage-return)
            printf '[includeIf "hostname:[!\r]*"]\npath = ~/.gitconfig-matched\n' >> .gitconfig
            exit 0
            ;;
        inherited) exit 0 ;;
        mixed-case)
            config=.gitconfig-hostname
            printf '[Include]\npath = %s\n' "$config" >> .gitconfig
            ;;
        worktree|worktree/i)
            config=.gitconfig-hostname
            printf '[includeIf "%s:**"]\npath = %s\n' "$2" "$config" >> .gitconfig
            ;;
        hasconfig)
            config=.gitconfig-hostname
            cat >> .gitconfig <<'EOF'
[includeIf "hasconfig:remote.*.url:https://example.invalid/**"]
    path = .gitconfig-hostname
[include]
    path = .gitconfig-remote
EOF
            printf '[remote "origin"]\nurl = https://example.invalid/repo\n' > .gitconfig-remote
            ;;
        commented) header_comment='# '; path_comment='# ' ;;
        inactive) path_comment='# ' ;;
        *) exit 1 ;;
    esac
    cat >> "$config" <<EOF
${header_comment}[includeIf "$keyword:$3*"]
${path_comment}    path = ~/.gitconfig-matched
${header_comment}[includeIf "$keyword:$3-invalid*"]
${path_comment}    path = ~/.gitconfig-unmatched
EOF
    ;;
inline-headers)
    cat > config <<'EOF'
[submodule "lib"]
	path = lib
	url = https://good.example/lib
[submodule "lib"] url = https://evil.example/lib
[a "x]y"] k = v # comment
[b]flag
[c] k = v ]
[d] k = "multi\
  line"
[e] ; comment
[f] [g] k = v
EOF
    ;;
inline-header-cases)
    case "$2" in
        multiple) printf '[first] [second] [third] k = v\n' > config ;;
        escaped-quote) printf '%s\n' '[a "x\"]y"] k = v' > config ;;
        unbalanced-quote) printf '%s\n' '[a "unterminated] k = v' > config ;;
        missing-bracket) printf '[a k = v\n' > config ;;
        trailing-bracket) printf '[a] ]\n' > config ;;
        invalid-option) printf '[a] invalid_key = v\n' > config ;;
        invalid-section) printf '[a] [invalid section] k = v\n' > config ;;
        *) exit 1 ;;
    esac
    ;;
multiple)
    printf '[values]\nnumber = 1\n' > one
    printf '[values]\nnumber = 2\n' > two
    ;;
invalid)
    printf '[values]\ninvalid_key = value\n' > config
    ;;
*) exit 1 ;;
esac
