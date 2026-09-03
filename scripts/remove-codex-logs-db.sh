#!/usr/bin/env bash

set -uo pipefail

function die {
    # args
    local -r message="${1:-}"
    local -ri code="${2:-1}"

    # code
    echo "FATAL: ${message}"
    exit "$code"
} 1>&2

function usage {
    echo 'Usage: remove-codex-logs-db.sh [--check | --delete]'
    echo
    echo 'Without arguments or with --check, only verify whether deletion is safe.'
    echo 'With --delete, delete only logs_2.sqlite{,-wal,-shm} after the checks pass.'
}

function assert_not_open {
    # args
    local -a files=( "$@" )

    # vars
    local open_files

    # code
    # assert: no target database file is held by a running process
    if open_files=$( lsof -w "${files[@]}" 2>&1 ); then
        echo "$open_files" 1>&2
        die 'Codex log database is still open. Exit every Codex TUI, run codex app-server daemon stop, then retry.'
    fi
}

function main {
    # args
    local -r mode="${1:---check}"

    # flags
    local -i check_only=0

    # arrays
    local -a targets existing_targets

    # vars
    local configured_codex_dir codex_dir target
    local -i total_bytes=0 target_bytes=0

    # code
    case "$mode" in
        --check)
            check_only=1
            ;;
        --delete)
            ;;
        --help|-h)
            usage
            return 0
            ;;
        *)
            usage 1>&2
            die "Unknown argument: $mode" 2
            ;;
    esac

    # assert: no extra arguments can broaden deletion scope
    (( $# <= 1 )) || die 'Only one optional argument is accepted' 2

    command -v lsof &> /dev/null || die 'lsof is required'
    command -v realpath &> /dev/null || die 'realpath is required'

    configured_codex_dir="${CODEX_HOME:-${HOME:?HOME is not set}/.codex}"
    codex_dir=$( realpath --canonicalize-existing -- "$configured_codex_dir" ) \
        || die "Codex home does not exist: $configured_codex_dir"

    # assert: resolved Codex home is a writable directory
    [[ -d "$codex_dir" && -w "$codex_dir" ]] \
        || die "Codex home is not a writable directory: $codex_dir"

    targets=(
        "$codex_dir/logs_2.sqlite"
        "$codex_dir/logs_2.sqlite-wal"
        "$codex_dir/logs_2.sqlite-shm"
    )

    for target in "${targets[@]}"; do
        if [[ ! -e "$target" && ! -L "$target" ]]; then
            echo "Absent: $target"
            continue
        fi

        # assert: target is a regular owned file, never a symlink
        [[ ! -L "$target" && -f "$target" && -O "$target" ]] \
            || die "Refusing unexpected target type or ownership: $target"

        target_bytes=$( stat --format='%s' -- "$target" ) \
            || die "Cannot read target size: $target"
        (( total_bytes += target_bytes ))
        existing_targets+=( "$target" )
        echo "Candidate: $target (${target_bytes} bytes)"
    done

    if (( ${#existing_targets[@]} == 0 )); then
        echo 'Nothing to remove.'
        return 0
    fi

    assert_not_open "${existing_targets[@]}"
    echo "Safety check passed: ${#existing_targets[@]} files, ${total_bytes} bytes, no open handles."

    if (( check_only )); then
        echo 'Check-only mode: no files removed.'
        return 0
    fi

    # assert: no process opened a target between inspection and deletion
    assert_not_open "${existing_targets[@]}"

    rm -- "${existing_targets[@]}" || die 'Failed to remove Codex diagnostic database files'

    for target in "${existing_targets[@]}"; do
        # assert: every exact target path is gone
        [[ ! -e "$target" && ! -L "$target" ]] || die "Target still exists: $target"
    done

    sync --file-system "$codex_dir" || die "Failed to sync directory filesystem: $codex_dir"
    echo "Removed ${#existing_targets[@]} files totaling ${total_bytes} bytes."
    echo 'Codex will create a new empty diagnostic log database on its next start.'
}

main "$@"
