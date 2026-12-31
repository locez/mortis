# Fish completion for mortis (install to ~/.config/fish/completions/mortis.fish)
function __mortis_needs_path
    set -l tokens (commandline -opc)
    set -l cur (commandline -ct)
    if string match -qr '^--(config-root|root|distdir|pkgdir|plan|dump-snapshot)=' -- "$cur"
        return 0
    end
    if test (count $tokens) -ge 2
        switch $tokens[-1]
            case --config-root --root --distdir --pkgdir --plan --dump-snapshot
                return 0
        end
        if test "$tokens[2]" = belongs; and not string match -qr '^-' -- "$cur"
            if test "$tokens[-1]" != --color
                return 0
            end
        end
        if test "$tokens[2]" = replay; and not string match -qr '^-' -- "$cur"
            if test "$tokens[-1]" != --color
                return 0
            end
        end
    end
    return 1
end

function __mortis_complete
    set -l tokens (commandline -opc)
    set -l cur (commandline -ct)
    mortis __complete fish $tokens "$cur" 2>/dev/null
end

complete -c mortis -e
complete -c mortis -n 'not __mortis_needs_path' -f -k -a '(__mortis_complete)'
complete -c mortis -n '__mortis_needs_path' -k -a '(__mortis_complete)'
