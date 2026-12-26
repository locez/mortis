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
            --plan)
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
        --plan)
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
        --plan=*)
            local pfx="${cur%%=*}="
            local val="${cur#*=}"
            COMPREPLY=( $(compgen -f -P "$pfx" -- "$val") )
            return 0
            ;;
    esac
    if (( COMP_CWORD >= 2 )) && [[ "${COMP_WORDS[1]}" == "belongs" && "$cur" != -* && "$prev" != "--color" && "$prev" != "=" ]]; then
        COMPREPLY=( $(compgen -f -- "$cur") )
        return 0
    fi

    local -a words
    words=( "${COMP_WORDS[@]:0:COMP_CWORD+1}" )
    local line
    COMPREPLY=()
    local has_prefix=0
    while IFS= read -r line; do
        [[ -z "$line" ]] && continue
        COMPREPLY+=( "$line" )
        if [[ "$line" == */ || "$line" == *= ]]; then
            has_prefix=1
        fi
    done < <(mortis __complete bash "${words[@]}" 2>/dev/null)
    if (( has_prefix )); then
        compopt -o nospace 2>/dev/null
    fi
    return 0
}

complete -F _mortis mortis
