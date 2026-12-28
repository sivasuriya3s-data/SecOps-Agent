#!/bin/bash
# "loop": back up now, then daily, and whenever the Platform page asks (/ops/request).
# "once": one backup. Files are written whole or not at all, and each is checked by reading it back.
set -uo pipefail
status() { # what the Platform page shows
  {
    printf '{"last_error":"%s","files":[' "$1"
    ls -1t /backups/*-secops.dump 2>/dev/null | head -30 | while read -r f; do
      k="${f%-secops.dump}-keycloak.dump"
      printf '%s{"name":"%s","bytes":%s}' "${sep:-}" "$(basename "$f" -secops.dump)" "$(($(stat -c %s "$f") + $(stat -c %s "$k" 2>/dev/null || echo 0)))"
      sep=,
    done
    printf ']}'
  } > /ops/status.json.part && chmod 644 /ops/status.json.part && mv /ops/status.json.part /ops/status.json
}
once() {
  local stamp f
  stamp=$(date -u +%Y%m%dT%H%M%SZ)
  for db in secops keycloak; do
    f=/backups/$stamp-$db.dump
    if ! pg_dump -Fc "$db" -f "$f.part" || ! pg_restore -l "$f.part" >/dev/null; then
      echo "BACKUP FAILED: $db $stamp" >&2; rm -f "$f.part"; status "Backup of $db failed at $stamp"; return 1
    fi
    chmod 600 "$f.part"; mv "$f.part" "$f"
  done
  find /backups \( -name '*.dump' -o -name '*.safety' \) -mtime "+${KEEP_DAYS:-14}" -delete
  status ""
  echo "BACKUP OK: $stamp"
}
case "${1:-loop}" in
  once) once ;;
  loop)
    chmod 777 /ops # the control service runs as another user and leaves its request here
    next=0
    while true; do
      if [ -e /ops/request ] || [ "$(date +%s)" -ge "$next" ]; then
        if once; then next=$(($(date +%s) + 86400)); else next=$(($(date +%s) + 600)); fi
        rm -f /ops/request
      fi
      sleep 5
    done ;;
esac
