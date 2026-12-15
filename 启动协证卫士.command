#!/bin/zsh
cd -- "${0:A:h}"
exec python3 -X utf8 "$PWD/scripts/launch.py" --data-dir "$PWD/.data" "$@"
