#!/usr/bin/env bash
# check-my-box.sh - my triage notes from one box that got popped: RedTail /
# XorDDoS / MoneroOcean. Writeup: lukesteuber.com/writing/redtail-compromise
# Read-only; run as root for the checks that need it. Looks for the tells from
# that one incident, nothing cleverer. CC0, Luke Steuber.

set -u
hits=0
# Known-bad hashes from iocs.txt.
known_hashes="59c29436755b0778e968d49feeae20ed65f5fa5e35f9f7965b8ed93420db91e5
74d31cac40d98ee64df2a0c29ceb229d12ac5fa699c2ee512fc69360f0cf68c5
9b7754d6b7067e511dce1bd9d3e16f5eac2fd3f16098ae9e4f29b59831d739cd
71a260ff9983861a20cd82ab3c11786062cecccc259dd655d6e5ec8c662bd93b
fe06ffa4ef7b99653a7affe15c27f0687cb21320e5651ec76cc90f2aadd83ce0
5a98b6905571d0b5d8e4ff06877601006c3c84e01e86596405d4b5217b67af9d"

say()  { printf '\n=== %s ===\n' "$1"; }
flag() { printf '  [!] %s\n' "$1"; hits=$((hits+1)); }
ok()   { printf '  [ok] %s\n' "$1"; }
notes=0
warn() { printf '  [?] %s\n' "$1"; notes=$((notes+1)); }

confirm_hash() {
  command -v sha256sum >/dev/null 2>&1 || return 0
  # Hash from stdin: sha256sum escapes odd file names, which would hide a match.
  local h; h=$({ sha256sum < "$1"; } 2>/dev/null | awk '{print $1}')
  [ -n "$h" ] || return 0
  if printf '%s\n' "$known_hashes" | grep -qi "^$h$"; then
    flag "  ^ sha256 matches a known incident sample ($h)"
  fi
}

say "1. SSH exposure (the usual front door)"
eff=$(sshd -T 2>/dev/null || /usr/sbin/sshd -T 2>/dev/null)
if [ -z "$eff" ]; then
  warn "could not read effective sshd config (run as root: sudo $0). SSH checks skipped."
else
  if printf '%s\n' "$eff" | grep -qi '^passwordauthentication yes'; then
    flag "PasswordAuthentication is on (brute-forceable)"
  else ok "password auth disabled"; fi
  # With UsePAM, keyboard-interactive still takes passwords when PasswordAuthentication
  # is off. (OpenSSH before 8.7 also needs ChallengeResponseAuthentication yes.)
  if printf '%s\n' "$eff" | grep -qi '^kbdinteractiveauthentication yes' &&
     printf '%s\n' "$eff" | grep -qi '^usepam yes' &&
     ! printf '%s\n' "$eff" | grep -qi '^challengeresponseauthentication no'; then
    flag "KbdInteractiveAuthentication + UsePAM: passwords still work through PAM"
  fi
  if printf '%s\n' "$eff" | grep -qi '^permitrootlogin yes'; then
    flag "PermitRootLogin yes (root can log in with a password)"
  elif printf '%s\n' "$eff" | grep -qiE '^permitrootlogin (without-password|prohibit-password|forced-commands-only)'; then
    warn "root SSH login allowed with keys only (Debian/Ubuntu default; fine if you meant it)"
  else ok "root SSH login not enabled"; fi
fi

say "2. TCP-wrapper lockout (how the attacker kept SSH to themselves)"
for f in /etc/hosts.allow /etc/hosts.deny; do
  if [ -s "$f" ] && grep -Eiq '^[^#]*sshd' "$f" 2>/dev/null; then
    flag "$f has an sshd rule: $(grep -Ei '^[^#]*sshd' "$f" | tr '\n' ' ')"
  else ok "$f has no surprise sshd rule"; fi
done

say "3. Hidden files at the filesystem root (RedTail drop pattern)"
found=$(find / -maxdepth 1 -name '.*' ! -name '.' ! -name '..' \
          ! -name '.dockerenv' ! -name '.autorelabel' \( -type f -o -type l -o -type d \) 2>/dev/null)
if [ -n "$found" ]; then
  flag "hidden entries at /: $(echo "$found" | tr '\n' ' ')"
  while IFS= read -r hf; do [ -n "$hf" ] && [ -f "$hf" ] && confirm_hash "$hf"; done < <(printf '%s\n' "$found")
else ok "none (ignoring the benign .dockerenv/.autorelabel)"; fi
# RedTail's fallback drop spots when / isn't writable.
tmpx=$(find /tmp /var/tmp /dev/shm -maxdepth 1 -name '.*' -type f -perm -100 2>/dev/null)
if [ -n "$tmpx" ]; then
  flag "hidden executables in /tmp, /var/tmp or /dev/shm: $(echo "$tmpx" | tr '\n' ' ')"
  while IFS= read -r hf; do [ -n "$hf" ] && confirm_hash "$hf"; done < <(printf '%s\n' "$tmpx")
else ok "no hidden executables in /tmp, /var/tmp, /dev/shm"; fi

say "4. Process disguises"
# root php-fpm master is normal; match a root 'pool' worker by argv (comm is truncated).
# RedTail has also been seen as 'postgres: ...', and real postgres refuses to run as root.
# [p]hp-fpm bracket trick so this grep can't match its own command line under sudo.
# shellcheck disable=SC2009
if ps -eo user=,args= 2>/dev/null | grep -Eq '^root[[:space:]]+(.*[p]hp-fpm: pool|[p]ostgres: )'; then
  flag "a ROOT-owned 'php-fpm: pool' or 'postgres:' process exists (real ones run as www-data / postgres)"
else ok "no root-owned php-fpm pool or postgres impostor"; fi
# Kernel threads have an empty cmdline and no exe link. A bracketed name with a
# binary behind it is userland in a kernel-thread costume, whatever its arguments.
kfake=""
for pd in /proc/[0-9]*; do
  exe=$(readlink "$pd/exe" 2>/dev/null) || continue
  arg0=""
  IFS= read -r -d '' arg0 2>/dev/null < "$pd/cmdline" || true
  case $arg0 in '['*) kfake="$kfake ${pd#/proc/}:${arg0}=>${exe}";; esac
done
if [ -n "$kfake" ]; then
  flag "bracketed 'kernel thread' names backed by a real binary (pid:name=>exe):$kfake"
else ok "no fake kernel threads in /proc (needs root to see other users' processes)"; fi
# need comm and args together; pgrep can't do that.
# shellcheck disable=SC2009
if ps -eo comm=,args= 2>/dev/null | grep -E '\[kworker' | grep -qiE 'stratum|moneroocean|xmrig|--coin|\.stream'; then
  flag "a process masquerading as [kworker] has miner arguments"
else ok "no kworker-masked miner (see check 9 for the socket tell)"; fi

say "5. Known persistence artifacts"
p5=0
for p in /etc/cron.hourly/gcc.sh /etc/cron.hourly/gcc4.sh \
         /lib/libudev.so /lib/libudev.so.6 /usr/lib/libudev.so \
         /usr/bin/mziqfzmynp /etc/init.d/mziqfzmynp \
         /usr/bin/zjkuqmfgib /etc/init.d/zjkuqmfgib \
         /etc/systemd/system/systemd-resolvd.service \
         /etc/systemd/system/systemd-resolvd-watchdog.service \
         /etc/systemd/system/systemd-resolvd-watchdog.timer \
         /etc/cron.d/systemd-resolvd \
         /usr/lib/systemd/systemd-resolver; do
  if [ -e "$p" ]; then flag "present: $p"; p5=1; confirm_hash "$p"; fi
done
[ "$p5" -eq 0 ] && ok "none of the named artifacts present"
# XorDDoS also runs gcc.sh from /etc/crontab every three minutes.
if grep -Eq '^[^#]*/etc/cron\.hourly/gcc[0-9]*\.sh' /etc/crontab 2>/dev/null; then
  flag "/etc/crontab runs /etc/cron.hourly/gcc*.sh (XorDDoS)"
fi
# The two names above are random per infection. The family's pattern is ten
# lowercase letters, with the same name in /etc/init.d and /usr/bin or /bin.
for s in /etc/init.d/*; do
  n=${s##*/}
  case $n in *[!a-z]*) continue;; esac
  [ "${#n}" -eq 10 ] || continue
  for b in "/usr/bin/$n" "/bin/$n"; do
    if [ -e "$b" ]; then
      warn "init script with a 10-letter twin binary, XorDDoS-style: $s + $b"
      confirm_hash "$s"; confirm_hash "$b"; break
    fi
  done
done
# Malware sometimes sets +i (or +a) on its cron files to resist deletion.
imm=$(lsattr /etc/cron.hourly/* /etc/cron.d/* 2>/dev/null | awk '$1 ~ /[ia]/{print}')
[ -n "$imm" ] && flag "immutable/append-only cron files: $imm"

say "6. Miner config strings in the usual spots"
# Exclude shell history (your own IR commands land here) and security-tool rule
# dirs (nuclei/yara templates are full of miner strings by design), plus this
# repo's own files by name. (Excluding the script's directory instead would skip
# all of /root when it is run from there.)
m6=$(grep -rslI \
       --exclude='*_history' \
       --exclude-dir=nuclei-templates --exclude-dir=yara --exclude-dir=.git \
       --exclude=iocs.txt --exclude=check-my-box.sh --exclude=README.md \
       -e 'moneroocean' -e 'stratum+tcp' -e '--coin=monero' -e 'gulf.moneroocean.stream' \
       /etc /root 2>/dev/null)
if [ -n "$m6" ]; then
  flag "miner strings under /etc or /root - could be real, could be more of your own notes; eyeball them:"
  printf '%s\n' "$m6" | sed 's/^/        /'
else ok "no miner strings in /etc or /root (history, scanner rules, and repo excluded; binaries not scanned)"; fi

say "7. Hidden files run at boot, on a schedule, or at login (RedTail reinstall)"
# RedTail adds '@reboot <hidden copy>' to the crontab of whichever user ran it; the
# copy is a dot-file at / here, in /tmp, /var/tmp or /dev/shm elsewhere. Any word
# on the line counts, including 'sh -c "/tmp/.x"' and '/tmp/.x;curl ...'.
# [!] a dot-name directly under /, /tmp, /var/tmp or /dev/shm.
# [?] any other word or path component starting with a dot. Often benign; review it.
strong_re='(^|[^[:alnum:]_.~})*])(/tmp|/var/tmp|/dev/shm)?/\.[^./[:space:]]'
# shellcheck disable=SC2016
broad_re='(^|[[:space:]/"'"'"'=;&|(`])\.[^./[:space:]]'
n7=0
scan_hidden() { # scan_hidden <all|strong> <line filter ERE> <label> <text>
  local s b
  s=$(printf '%s\n' "$4" | grep -vE '^[[:space:]]*#' | grep -E "$2" | grep -E "$strong_re")
  if [ -n "$s" ]; then
    flag "$3 runs a hidden file:"; printf '%s\n' "$s" | sed 's/^/        /'; n7=1; return 0
  fi
  [ "$1" = all ] || return 0
  b=$(printf '%s\n' "$4" | grep -vE '^[[:space:]]*#' | grep -E "$2" | grep -E "$broad_re")
  if [ -n "$b" ]; then
    warn "$3 runs or reads a dot-path (often benign; review):"; printf '%s\n' "$b" | sed 's/^/        /'; n7=1
  fi
}
scan_files() { # scan_files <all|strong> <line filter ERE> <file>...
  local mode=$1 filt=$2 f; shift 2
  while IFS= read -r f; do
    [ -f "$f" ] && [ -r "$f" ] || continue
    scan_hidden "$mode" "$filt" "$f" "$(cat "$f" 2>/dev/null)"
  done < <(grep -lE "$strong_re|$broad_re" "$@" 2>/dev/null)
}
# As root the spool covers every user's crontab; otherwise read your own.
[ "${EUID:-0}" -ne 0 ] && scan_hidden all . "your crontab" "$(crontab -l 2>/dev/null)"
scan_files all . /var/spool/cron/crontabs/* /var/spool/cron/* /etc/crontab /etc/cron.d/*
scan_files all . /etc/rc.local /etc/rc.d/rc.local
units=(/etc/systemd/system/*.service /etc/systemd/system/*/*.conf /run/systemd/system/*.service
       /usr/lib/systemd/system/*.service /root/.config/systemd/user/*.service
       /home/*/.config/systemd/user/*.service)
[ /lib/systemd/system -ef /usr/lib/systemd/system ] || units+=(/lib/systemd/system/*.service)
scan_files all '^[[:space:]]*Exec[A-Za-z]*=' "${units[@]}"
# Login scripts source other dotfiles all the time, so only the [!] pattern counts there.
scan_files strong . /etc/profile /etc/profile.d/* /etc/bash.bashrc /etc/environment \
  /root/.bashrc /root/.profile /root/.bash_profile /.profile /.bashrc \
  /home/*/.bashrc /home/*/.profile /home/*/.bash_profile
[ "$n7" -eq 0 ] && ok "no hidden files in crontabs, rc.local, systemd Exec lines or login scripts"

say "8. LD_PRELOAD rootkit (/etc/ld.so.preload)"
if [ -s /etc/ld.so.preload ]; then
  flag "/etc/ld.so.preload is present and non-empty: $(tr '\n' ' ' </etc/ld.so.preload)"
else ok "no ld.so.preload"; fi

say "9. Network: live connections to the incident's C2 / mining infrastructure"
if command -v ss >/dev/null 2>&1; then
  conns=$(ss -tnp 2>/dev/null || ss -tn 2>/dev/null)
  n9=0
  # Whole-address matches only, so 145.148.10.68 doesn't trip 45.148.10.68.
  for ioc in 130.12.180.51 45.148.10.68 91.142.79.135; do
    printf '%s\n' "$conns" | grep -qE "(^|[^0-9.])${ioc//./\\.}[]:]" && { flag "active connection involving $ioc"; n9=1; }
  done
  printf '%s\n' "$conns" | grep -qE ':10256([[:space:]]|$)' && { flag "active connection on port 10256 (the MoneroOcean pool port used here)"; n9=1; }
  # Real kworkers are kernel threads with no sockets; one owning a TCP socket is a miner.
  printf '%s\n' "$conns" | grep -qi 'kworker' && { flag "a process named [kworker] owns a TCP socket (kernel threads never do)"; n9=1; }
  [ "$n9" -eq 0 ] && ok "no connections to the named C2 IPs, pool port, or kworker-owned sockets"
else warn "ss not available; skipped network check"; fi

say "10. Passwordless / duplicate root (DirtyFrag empties root's passwd field)"
if awk -F: '$3==0 && $1!="root"{print $1}' /etc/passwd | grep -q .; then
  flag "a non-root account has UID 0: $(awk -F: '$3==0 && $1!="root"{print $1}' /etc/passwd | tr '\n' ' ')"
else ok "root is the only UID 0"; fi
# DirtyFrag empties root's passwd field; on shadow systems check /etc/shadow too.
# It writes through the page cache, not the disk, so after a reboot or a cache
# drop this check comes back clean even on a box it was used on.
if grep -q '^root::' /etc/passwd; then flag "root has an EMPTY password field in /etc/passwd"; else ok "root passwd field intact"; fi
if [ -r /etc/shadow ]; then
  if grep -q '^root::' /etc/shadow; then flag "root has an EMPTY password in /etc/shadow"; else ok "root shadow entry intact"; fi
else warn "/etc/shadow not readable (run as root to check it too)"; fi
dfm=$(awk '$1=="esp4" || $1=="esp6" || $1=="rxrpc" {printf "%s ", $1}' /proc/modules 2>/dev/null)
[ -n "$dfm" ] && warn "modules DirtyFrag needs are loaded: ${dfm}(fine on a patched kernel; otherwise see the DirtyFrag advisory's mitigation)"

say "11. authorized_keys mtime vs. last logins (re-planted keys)"
# /.ssh is where this attacker put their own key (a home directory of /).
for k in /root/.ssh/authorized_keys /root/.ssh/authorized_keys2 /.ssh/authorized_keys /home/*/.ssh/authorized_keys /home/*/.ssh/authorized_keys2; do
  [ -e "$k" ] && printf '  %s  modified: %s\n' "$k" "$(stat -c %y "$k" 2>/dev/null || stat -f %Sm "$k" 2>/dev/null)"
done
# RedTail's setup script locks its key in with chattr +ia.
kattr=$(lsattr /root/.ssh/authorized_keys* /.ssh/authorized_keys* /home/*/.ssh/authorized_keys* 2>/dev/null | awk '$1 ~ /[ia]/{print}')
[ -n "$kattr" ] && flag "immutable/append-only authorized_keys: $kattr"
if command -v last >/dev/null 2>&1; then
  printf '  recent logins (compare against the key times above):\n'
  last -i 2>/dev/null | head -5 | sed 's/^/    /'
fi

printf '\n----------------------------------------\n'
if [ "$hits" -eq 0 ]; then
  printf 'No hits on the named indicators. Reassuring, not conclusive.\n'
else
  printf '%d flag(s). Eyeball each before you trust it: your own IR history and scanner\nrules trip check 6, and check 4 catches transients. A real hit while an intruder\nstill has access means cleaning will not hold until you cut that access first.\n' "$hits"
fi
if [ "$notes" -gt 0 ]; then printf '%d [?] item(s) above are judgment calls. Read them too.\n' "$notes"; fi
