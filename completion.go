package main

import (
	"fmt"
	"io"
	"strings"
)

func WriteCompletionScript(w io.Writer, shell string) error {
	switch strings.ToLower(strings.TrimSpace(shell)) {
	case "bash":
		_, err := io.WriteString(w, bashCompletionScript)
		return err
	case "zsh":
		_, err := io.WriteString(w, zshCompletionScript)
		return err
	case "fish":
		_, err := io.WriteString(w, fishCompletionScript)
		return err
	case "powershell", "pwsh", "ps1":
		_, err := io.WriteString(w, pwshCompletionScript)
		return err
	default:
		return fmt.Errorf("unsupported shell %q (supported: bash, zsh, fish, powershell)", shell)
	}
}

const bashCompletionScript = `_s5probe_completions() {
    local cur prev words cword
    if declare -F _init_completion >/dev/null 2>&1; then
        _init_completion -n : || return
    else
        cur="${COMP_WORDS[COMP_CWORD]}"
        prev="${COMP_WORDS[COMP_CWORD-1]}"
    fi

    case "$prev" in
        -m|--mode)
            COMPREPLY=( $(compgen -W "auto local public" -- "$cur") )
            return 0
            ;;
        --completion)
            COMPREPLY=( $(compgen -W "bash zsh fish powershell" -- "$cur") )
            return 0
            ;;
        -t|--timeout)
            COMPREPLY=( $(compgen -W "1s 2s 3s 5s 10s" -- "$cur") )
            return 0
            ;;
        -P|--port)
            COMPREPLY=( $(compgen -W "10033 1080" -- "$cur") )
            return 0
            ;;
        -u|--user|--self-v4|--self-v6|--self-fqdn|--pub-v4|--pub-v6|--pub-fqdn)
            return 0
            ;;
    esac

    if [[ "$cur" == -* ]]; then
        local opts="-u --user -t --timeout -P --port -p --parallel -s --sequential -m --mode --self-v4 --self-v6 --self-fqdn --pub-v4 --pub-v6 --pub-fqdn -j --json -q --quiet -v --verbose -V --version --usage --completion -h --help"
        COMPREPLY=( $(compgen -W "$opts" -- "$cur") )
        return 0
    fi

    local targets="127.0.0.1:1080 localhost:1080 socks5://127.0.0.1:1080 socks5h://127.0.0.1:1080"
    COMPREPLY=( $(compgen -W "$targets" -- "$cur") )
}

complete -F _s5probe_completions s5probe s5probe.exe
`

const zshCompletionScript = `#compdef s5probe s5probe.exe

_s5probe() {
    _arguments -s -S \
        '(-u --user)'{-u,--user}'[credentials for RFC 1929 auth]:user_pass:' \
        '(-t --timeout)'{-t,--timeout}'[per-operation network timeout]:duration:(1s 2s 3s 5s 10s)' \
        '(-P --port)'{-P,--port}'[preferred local base port]:port:(10033 1080)' \
        '(-p --parallel)'{-p,--parallel}'[execute 3x3 matrix concurrently]' \
        '(-s --sequential)'{-s,--sequential}'[execute 3x3 matrix sequentially]' \
        '(-m --mode)'{-m,--mode}'[probe strategy]:mode:(auto local public)' \
        '--self-v4[override local IPv4 address]:ipv4:' \
        '--self-v6[override local IPv6 address]:ipv6:' \
        '--self-fqdn[override local FQDN]:domain:_hosts' \
        '--pub-v4[public IPv4 endpoint]:ipv4:(1.1.1.1 8.8.8.8)' \
        '--pub-v6[public IPv6 endpoint]:ipv6:(2606\:4700\:\:6810\:84e5 2606\:4700\:4700\:\:1111)' \
        '--pub-fqdn[public FQDN endpoint]:domain:(cp.cloudflare.com connectivitycheck.gstatic.com)' \
        '(-j --json)'{-j,--json}'[output report as JSON]' \
        '(-q --quiet)'{-q,--quiet}'[suppress normal output]' \
        '(-v --verbose)'{-v,--verbose}'[display probe mechanism and bound endpoints]' \
        '(-V --version)'{-V,--version}'[output version information]' \
        '--usage[give a short usage message]' \
        '--completion[generate shell completion script]:shell:(bash zsh fish powershell)' \
        '(-h --help)'{-h,--help}'[display help and exit]' \
        '*:proxy target:(127.0.0.1\:1080 localhost\:1080 socks5\://127.0.0.1\:1080 socks5h\://127.0.0.1\:1080)'
}

compdef _s5probe s5probe s5probe.exe
`

const fishCompletionScript = `complete -c s5probe -f
complete -c s5probe -s u -l user -r -d "Credentials for RFC 1929 auth (USER:PASS)"
complete -c s5probe -s t -l timeout -r -a "1s 2s 3s 5s 10s" -d "Per-operation network timeout"
complete -c s5probe -s P -l port -r -a "10033 1080" -d "Preferred local base port"
complete -c s5probe -s p -l parallel -d "Execute 3x3 probe matrix concurrently"
complete -c s5probe -s s -l sequential -d "Execute 3x3 probe matrix sequentially"
complete -c s5probe -s m -l mode -r -a "auto local public" -d "Probe strategy"
complete -c s5probe -l self-v4 -r -d "Override local IPv4 address"
complete -c s5probe -l self-v6 -r -d "Override local IPv6 address"
complete -c s5probe -l self-fqdn -r -d "Override local FQDN"
complete -c s5probe -l pub-v4 -r -a "1.1.1.1 8.8.8.8" -d "Public IPv4 endpoint"
complete -c s5probe -l pub-v6 -r -a "2606:4700::6810:84e5 2606:4700:4700::1111" -d "Public IPv6 endpoint"
complete -c s5probe -l pub-fqdn -r -a "cp.cloudflare.com connectivitycheck.gstatic.com" -d "Public FQDN endpoint"
complete -c s5probe -s j -l json -d "Output report as JSON"
complete -c s5probe -s q -l quiet -d "Suppress normal output"
complete -c s5probe -s v -l verbose -d "Display probe mechanism and bound endpoints"
complete -c s5probe -s V -l version -d "Output version information"
complete -c s5probe -l usage -d "Give a short usage message"
complete -c s5probe -l completion -r -a "bash zsh fish powershell" -d "Generate shell completion script"
complete -c s5probe -s h -l help -d "Display help and exit"
complete -c s5probe -n "not __fish_seen_subcommand_from --" -a "127.0.0.1:1080 localhost:1080 socks5://127.0.0.1:1080 socks5h://127.0.0.1:1080" -d "SOCKS5 target"
`

const pwshCompletionScript = `Register-ArgumentCompleter -Native -CommandName @('s5probe', 's5probe.exe') -ScriptBlock {
    param($wordToComplete, $commandAst, $cursorPosition)

    $elements = $commandAst.CommandElements
    $prev = $null
    if ($elements.Count -ge 2) {
        $lastElem = $elements[$elements.Count - 1].Extent.Text
        if ($lastElem -eq $wordToComplete -and $elements.Count -ge 2) {
            $prev = $elements[$elements.Count - 2].Extent.Text
        } else {
            $prev = $lastElem
        }
    }

    switch ($prev) {
        { $_ -in '-m', '--mode' } {
            @('auto', 'local', 'public') | Where-Object { $_ -like "$wordToComplete*" } | ForEach-Object {
                [System.Management.Automation.CompletionResult]::new($_, $_, 'ParameterValue', $_)
            }
            return
        }
        '--completion' {
            @('bash', 'zsh', 'fish', 'powershell') | Where-Object { $_ -like "$wordToComplete*" } | ForEach-Object {
                [System.Management.Automation.CompletionResult]::new($_, $_, 'ParameterValue', $_)
            }
            return
        }
        { $_ -in '-t', '--timeout' } {
            @('1s', '2s', '3s', '5s', '10s') | Where-Object { $_ -like "$wordToComplete*" } | ForEach-Object {
                [System.Management.Automation.CompletionResult]::new($_, $_, 'ParameterValue', $_)
            }
            return
        }
        { $_ -in '-P', '--port' } {
            @('10033', '1080') | Where-Object { $_ -like "$wordToComplete*" } | ForEach-Object {
                [System.Management.Automation.CompletionResult]::new($_, $_, 'ParameterValue', $_)
            }
            return
        }
    }

    $flags = @(
        @{ Flag = '-u';           Tip = 'Credentials for RFC 1929 auth (USER:PASS)' }
        @{ Flag = '--user';       Tip = 'Credentials for RFC 1929 auth (USER:PASS)' }
        @{ Flag = '-t';           Tip = 'Per-operation network timeout (default 3s)' }
        @{ Flag = '--timeout';    Tip = 'Per-operation network timeout (default 3s)' }
        @{ Flag = '-P';           Tip = 'Preferred local base port (e.g. 10033)' }
        @{ Flag = '--port';       Tip = 'Preferred local base port (e.g. 10033)' }
        @{ Flag = '-p';           Tip = 'Execute 3x3 probe matrix concurrently (default)' }
        @{ Flag = '--parallel';   Tip = 'Execute 3x3 probe matrix concurrently (default)' }
        @{ Flag = '-s';           Tip = 'Execute 3x3 probe matrix sequentially' }
        @{ Flag = '--sequential'; Tip = 'Execute 3x3 probe matrix sequentially' }
        @{ Flag = '-m';           Tip = 'Probe strategy: auto, local, public' }
        @{ Flag = '--mode';       Tip = 'Probe strategy: auto, local, public' }
        @{ Flag = '--self-v4';    Tip = 'Override local IPv4 address for self-probing' }
        @{ Flag = '--self-v6';    Tip = 'Override local IPv6 address for self-probing' }
        @{ Flag = '--self-fqdn';  Tip = 'Override local FQDN for self-probing' }
        @{ Flag = '--pub-v4';     Tip = 'Public IPv4 endpoint for fallback' }
        @{ Flag = '--pub-v6';     Tip = 'Public IPv6 endpoint for fallback' }
        @{ Flag = '--pub-fqdn';   Tip = 'Public FQDN endpoint for fallback' }
        @{ Flag = '-j';           Tip = 'Output report as JSON' }
        @{ Flag = '--json';       Tip = 'Output report as JSON' }
        @{ Flag = '-q';           Tip = 'Suppress normal output' }
        @{ Flag = '--quiet';      Tip = 'Suppress normal output' }
        @{ Flag = '-v';           Tip = 'Display probe mechanism and bound endpoints' }
        @{ Flag = '--verbose';    Tip = 'Display probe mechanism and bound endpoints' }
        @{ Flag = '-V';           Tip = 'Output version information and exit' }
        @{ Flag = '--version';    Tip = 'Output version information and exit' }
        @{ Flag = '--usage';      Tip = 'Give a short usage message' }
        @{ Flag = '--completion'; Tip = 'Generate completion script (bash, zsh, fish, powershell)' }
        @{ Flag = '-h';           Tip = 'Display help and exit' }
        @{ Flag = '--help';       Tip = 'Display help and exit' }
    )

    if ($wordToComplete.StartsWith('-')) {
        $flags | Where-Object { $_.Flag -like "$wordToComplete*" } | ForEach-Object {
            [System.Management.Automation.CompletionResult]::new($_.Flag, $_.Flag, 'ParameterName', $_.Tip)
        }
        return
    }

    $targets = @('127.0.0.1:1080', 'localhost:1080', 'socks5://127.0.0.1:1080', 'socks5h://127.0.0.1:1080')
    $targets | Where-Object { $_ -like "$wordToComplete*" } | ForEach-Object {
        [System.Management.Automation.CompletionResult]::new($_, $_, 'ParameterValue', $_)
    }
}
`
