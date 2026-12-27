# What each scanner's container runs, as `sh -c <this file> scan <command>`.
# The contract is spec/scanner-v1.md.

# A log full of secrets makes some scanners write hundreds of MiB and use
# gigabytes of memory. Capped, that scan fails alone. Uncapped, the kubelet
# evicts the pod or kills the container, and logbook then misses deliveries.
# 16 MiB is the longest answer logbook reads. The memory is halved because
# TruffleHog runs as two processes.
ulimit -f 32768
ulimit -d "$((MEMORY_KIB / 2))"

trap 'exit 0' TERM
while :; do
  for log in /spool/*.log; do
    id=${log##*/} id=${id%.log}
    answer=/results/$id
    [ -e "$log" ] && [ ! -e "$answer.sarif" ] && [ ! -e "$answer.failed" ] || continue
    if [ -e "$answer.tmp" ]; then
      # This container died while it read that log: do not try again.
      rc=killed
    else
      # KILL, since TruffleHog answers TERM with success and part of its
      # findings. In the background, so that a stop does not wait for the scan.
      timeout -s KILL "$SCAN_TIMEOUT" "$@" "$log" >"$answer.tmp" 2>/dev/null &
      wait $!
      rc=$?
    fi
    case " $OK_EXIT_CODES " in
    *" $rc "*) end=sarif ;;
    *)
      end=failed
      echo "scan $id failed: $rc" >&2
      # 137 is the KILL of the time limit. logbook tells it from a crash.
      if [ "$rc" = 137 ]; then echo timeout; fi >"$answer.tmp"
      ;;
    esac
    # Once logbook took the log back, nobody reads the answer.
    if [ -e "$log" ]; then mv "$answer.tmp" "$answer.$end"; else rm -f "$answer.tmp"; fi
  done
  sleep 0.2
done
