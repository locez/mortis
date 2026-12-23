#compdef mortis
# Zsh completion for mortis (place as _mortis in a directory on $fpath)

_mortis() {
    local prev="${words[CURRENT-1]}"
    local cur="${words[CURRENT]}"

    case "$prev" in
        --config-root|--root|--distdir|--pkgdir)
            _files -/
            return
            ;;
        --plan)
            _files
            return
            ;;
    esac
    case "$cur" in
        --config-root=*|--root=*|--distdir=*|--pkgdir=*)
            compset -P '*='
            _files -/
            return
            ;;
        --plan=*)
            compset -P '*='
            _files
            return
            ;;
    esac

    local -a normal nospace
    local val desc entry
    while IFS=$'\t' read -r val desc; do
        [[ -z "$val" ]] && continue
        if [[ -n "$desc" ]]; then
            entry="${val//:/\\:}:${desc}"
        else
            entry="${val//:/\\:}"
        fi
        if [[ "$val" == */ || "$val" == *= ]]; then
            nospace+=("$entry")
        else
            normal+=("$entry")
        fi
    done < <(mortis __complete zsh "${words[@]:0:$CURRENT}" 2>/dev/null)

    if (( ${#nospace} > 0 )); then
        _describe -t mortis-prefix 'mortis' nospace -S ''
    fi
    if (( ${#normal} > 0 )); then
        _describe -t mortis 'mortis' normal
    fi
}

if [[ "${funcstack[1]}" == "_mortis" ]]; then
    _mortis "$@"
else
    compdef _mortis mortis
fi
