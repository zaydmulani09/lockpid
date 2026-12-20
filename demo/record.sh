#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/.."
root=$PWD
cast=$root/docs/demo.cast
cols=100
rows=41
port=8000

command -v lockpid >/dev/null || { echo "put lockpid on PATH first"; exit 1; }
mkdir -p ~/notes docs
rm -f ~/notes/log.txt "$cast"

t() { tmux -L lockpid-demo "$@"; }
t kill-server 2>/dev/null || true
tmux -L lockpid-outer kill-server 2>/dev/null || true

t -f /dev/null new-session -d -s demo -x $cols -y $rows -c "$root" "bash --norc --noprofile"
t set -g status off
t set -g pane-border-status top
t set -g pane-border-format " #{pane_title} "
t split-window -v -t demo -l 21 -c "$root" "bash --norc --noprofile"
t split-window -v -t demo.0 -l 6 -c "$root" "bash --norc --noprofile"
t select-pane -t demo.0 -T "app.py: posts to a local server and appends to ~/notes/log.txt"
t select-pane -t demo.1 -T "server.py"
t select-pane -t demo.2 -T "shell"
for p in 0 1 2; do
  t send-keys -t demo.$p "export PS1='\$ '; clear" Enter
done
sleep 0.5

type_in() {
  local pane=$1 text=$2
  for ((i = 0; i < ${#text}; i++)); do
    t send-keys -t "$pane" -l "${text:i:1}"
    sleep 0.035
  done
  sleep 0.3
  t send-keys -t "$pane" Enter
}

t send-keys -t demo.1 "python3 demo/server.py $port" Enter
sleep 0.5

tmux -L lockpid-outer -f /dev/null new-session -d -x $cols -y $rows \
  "asciinema rec --overwrite -q -c 'env TMUX= tmux -L lockpid-demo attach -t demo' '$cast'"
sleep 1

type_in demo.0 "python3 demo/app.py"
sleep 4
type_in demo.2 "pgrep -f demo/app.py"
sleep 1.5
pid=$(pgrep -f demo/app.py | head -1)
type_in demo.2 "lockpid $pid --no-net --read-only ~/notes"
sleep 7
type_in demo.2 "tail -n 2 ~/notes/log.txt"
sleep 1
type_in demo.2 "ps -o pid,stat,etime,cmd -p $pid"
sleep 4

t kill-server
sleep 1
tmux -L lockpid-outer kill-server 2>/dev/null || true
python3 - "$cast" <<'PY'
import json, sys
path = sys.argv[1]
lines = open(path).read().splitlines()
while len(lines) > 1 and ("exited]" in lines[-1] or "1049l" in lines[-1]):
    lines.pop()
open(path, "w").write("\n".join(lines) + "\n")
PY
agg -q --font-size 15 --theme monokai --last-frame-duration 4 "$cast" docs/demo.gif
ffmpeg -y -loglevel error -i docs/demo.gif -movflags faststart -pix_fmt yuv420p \
  -vf "scale=trunc(iw/2)*2:trunc(ih/2)*2" docs/demo.mp4
echo "wrote docs/demo.cast docs/demo.gif docs/demo.mp4"
