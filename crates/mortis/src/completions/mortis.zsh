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
        --plan|--dump-snapshot)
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
        --plan=*|--dump-snapshot=*)
            compset -P '*='
            _files
            return
            ;;
    esac
    if (( CURRENT >= 3 )) && [[ ( "${words[2]}" == "belongs" || "${words[2]}" == "replay" ) && "$cur" != -* && "$prev" != "--color" && "$prev" != "=" ]]; then
        _files
        return
    fi

    local -a normal_vals normal_disp nospace_vals nospace_disp
    local val desc disp
    while IFS=$'\t' read -r val desc; do
        [[ -z "$val" ]] && continue
        if [[ -n "$desc" ]]; then
            disp="${val} -- ${desc}"
        else
            disp="${val}"
        fi
        if [[ "$val" == */ || "$val" == *= ]]; then
            nospace_vals+=("$val")
            nospace_disp+=("$disp")
        else
            normal_vals+=("$val")
            normal_disp+=("$disp")
        fi
    done < <(mortis __complete zsh "${words[@]:0:$CURRENT}" 2>/dev/null)

    if (( ${#nospace_vals} > 0 )); then
        compadd -U -Q -V mortis-prefix -S '' -d nospace_disp -a nospace_vals
    fi
    if (( ${#normal_vals} > 0 )); then
        compadd -U -Q -V mortis -d normal_disp -a normal_vals
    fi
}

if [[ "${funcstack[1]}" == "_mortis" ]]; then
    _mortis "$@"
else
    compdef _mortis mortis
fi
