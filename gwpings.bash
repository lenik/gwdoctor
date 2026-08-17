# bash completion for gwpings

_gwpings()
{
	local cur prev words cword
	_init_completion || return

	case "$prev" in
		-p|--political-index|-i|--inappropriative-index|-n|--num-task|-j|--jobs|-w|--timeout|-U|--user-agent)
			return
			;;
		-l|--line)
			return
			;;
		-L|--list)
			_filedir lst
			return
			;;
	esac

	if [[ $cur == -* ]]; then
		COMPREPLY=($(compgen -W '-p --political-index -i --inappropriative-index -l --line -L --list -H --http-get -U --user-agent -n --num-task -j --jobs -w --timeout -t --tui -g --gui -c --stdout --json -h --help --version' -- "$cur"))
		return
	fi

	_filedir lst
}

complete -F _gwpings gwpings
