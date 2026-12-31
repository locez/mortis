# Bash completion for mortis (source or place in ~/.local/share/bash-completion/completions/mortis)
_mortis() {
    local cur prev
    cur="${COMP_WORDS[COMP_CWORD]}"
    prev=""
    if (( COMP_CWORD > 0 )); then
        prev="${COMP_WORDS[COMP_CWORD-1]}"
    fi

    if [[ "$prev" == "=" ]] && (( COMP_CWORD >= 2 )); then
        case "${COMP_WORDS[COMP_CWORD-2]}" in
            --config-root|--root|--distdir|--pkgdir)
                COMPREPLY=( $(compgen -d -- "$cur") )
                return 0
                ;;
            --plan|--dump-snapshot)
                COMPREPLY=( $(compgen -f -- "$cur") )
                return 0
                ;;
        esac
    fi
    case "$prev" in
        --config-root|--root|--distdir|--pkgdir)
            COMPREPLY=( $(compgen -d -- "$cur") )
            return 0
            ;;
        --plan|--dump-snapshot)
            COMPREPLY=( $(compgen -f -- "$cur") )
            return 0
            ;;
    esac
    case "$cur" in
        --config-root=*|--root=*|--distdir=*|--pkgdir=*)
            local pfx="${cur%%=*}="
            local val="${cur#*=}"
            COMPREPLY=( $(compgen -d -P "$pfx" -- "$val") )
            return 0
            ;;
        --plan=*|--dump-snapshot=*)
            local pfx="${cur%%=*}="
            local val="${cur#*=}"
            COMPREPLY=( $(compgen -f -P "$pfx" -- "$val") )
            return 0
            ;;
    esac
    if (( COMP_CWORD >= 2 )) && [[ ( "${COMP_WORDS[1]}" == "belongs" || "${COMP_WORDS[1]}" == "replay" ) && "$cur" != -* && "$prev" != "--color" && "$prev" != "=" ]]; then
        COMPREPLY=( $(compgen -f -- "$cur") )
        return 0
    fi

    local -a words=() raw_matches=() prefix_matches=() bare_pkg_matches=()
    words=( "${COMP_WORDS[@]:0:COMP_CWORD+1}" )
    local line pkg item existing dup
    COMPREPLY=()
    while IFS= read -r line; do
        [[ -z "$line" ]] && continue
        raw_matches+=( "$line" )
        if [[ -z "$cur" || "$line" == "$cur"* ]]; then
            prefix_matches+=( "$line" )
        elif [[ "$cur" != */* && "$cur" != -* && "$cur" != @* && "$line" == */* && "$line" != */ ]]; then
            pkg="${line#*/}"
            if [[ "$pkg" == "$cur"* ]]; then
                bare_pkg_matches+=( "$pkg" )
            fi
        fi
    done < <(mortis __complete bash "${words[@]}" 2>/dev/null)

    if (( ${#prefix_matches[@]} > 0 )); then
        COMPREPLY=( "${prefix_matches[@]}" )
    else
        for item in "${bare_pkg_matches[@]}"; do
            dup=0
            for existing in "${COMPREPLY[@]}"; do
                if [[ "$existing" == "$item" ]]; then
                    dup=1
                    break
                fi
            done
            if (( ! dup )); then
                COMPREPLY+=( "$item" )
            fi
        done
        if (( ${#COMPREPLY[@]} == 0 && ${#raw_matches[@]} == 1 )); then
            COMPREPLY=( "${raw_matches[0]}" )
        fi
    fi

    local has_prefix=0
    for item in "${COMPREPLY[@]}"; do
        if [[ "$item" == */ || "$item" == *= ]]; then
            has_prefix=1
            break
        fi
    done
    if (( has_prefix )); then
        compopt -o nospace 2>/dev/null
    fi
    return 0
}

complete -F _mortis mortis
