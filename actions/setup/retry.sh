#!/usr/bin/env bash
# Retries a Go module fetch that can fail on transient proxy or network errors.
set -euo pipefail

max_attempts=5
delay=5
attempt=1
until "$@"; do
  status=$?
  if [ "$attempt" -ge "$max_attempts" ]; then
    exit "$status"
  fi
  echo "$* failed (attempt $attempt/$max_attempts); retrying in ${delay}s..." >&2
  sleep "$delay"
  attempt=$((attempt + 1))
  delay=$((delay * 2))
done
