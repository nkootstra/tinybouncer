#!/bin/sh
# Runs `swift test --skip-build` and fails it after LIMIT seconds (default 600) instead of letting a
# hung test hold CI until the job is cancelled. Before killing the run it records where it is stuck:
# on macOS a `sample` of each test runner, elsewhere the process list. The record goes to stderr
# and stays in .build/test-hang/.
set -u

limit=${1:-600}
record=.build/test-hang
rm -rf "$record"

swift test --skip-build &
run=$!

descendants() {
  for child in $(pgrep -P "$1"); do
    echo "$child"
    descendants "$child"
  done
}

# A background job of a script ignores SIGINT, so stopping the script must stop the run itself.
stop_run() {
  for pid in $(descendants "$run") "$run"; do kill -9 "$pid" 2>/dev/null; done
  wait "$run" 2>/dev/null
}
trap 'stop_run; exit 130' INT TERM HUP

waited=0
while kill -0 "$run" 2>/dev/null; do
  if [ "$waited" -ge "$limit" ]; then
    mkdir -p "$record"
    processes=$(descendants "$run")
    ps -o pid,ppid,etime,command -p "$(echo "$run" $processes | tr ' ' ',')" > "$record/processes.txt"
    for pid in $processes; do
      case $(ps -o command= -p "$pid") in
        *swiftpm-testing-helper* | *swiftpm-xctest-helper* | *.xctest*) ;;
        *) continue ;;
      esac
      if command -v sample > /dev/null; then
        # sample has itself stalled on a hung process under load, so it gets a minute.
        sample "$pid" 5 -file "$record/sample-$pid.txt" > /dev/null 2>&1 &
        sampler=$!
        tries=0
        while kill -0 "$sampler" 2>/dev/null && [ "$tries" -lt 60 ]; do
          sleep 1
          tries=$((tries + 1))
        done
        kill -9 "$sampler" 2>/dev/null
      fi
    done
    stop_run
    {
      echo "error: swift test ran longer than $limit seconds and was stopped."
      cat "$record"/*.txt
    } >&2
    exit 124
  fi
  sleep 1
  waited=$((waited + 1))
done
wait "$run"
