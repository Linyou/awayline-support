#!/bin/sh
# Awayline pairing: connect this computer to Awayline on your phone.
#
#   curl -fsSL https://linyou.github.io/awayline-support/pair.sh | sh
#
# What it does, all of it on this computer:
#   1. Checks that the SSH server answers, and reads its host keys.
#   2. Makes a one-time ed25519 key and authorises it in
#      ~/.ssh/authorized_keys for at most 10 minutes. That key can do one
#      thing: hand a single new public key to the small installer below. It
#      gets no shell, no forwarding and no other command.
#   3. Shows a QR code for Awayline to scan. The phone checks the host key,
#      makes its own key, sends the public half, and the installer swaps the
#      one-time key for it.
#   4. Takes the one-time key out again: when the phone is done, when the time
#      is up, or when this script stops.
#
# Nothing is sent anywhere but your terminal. Nothing is downloaded.
#
# The code in the QR (the app reads the same format, PairingPayload.swift):
#
#   awayline-pair:1:<base64url of JSON, no padding>
#
#   {"h":["100.64.0.7","192.168.1.20","studio.local"],  addresses, best first
#    "p":22,                                            SSH port
#    "u":"me",                                          user
#    "k":"<base64url, 32 bytes>",                       the one-time key's seed
#    "f":["<base64 SHA-256>", ...],                     host-key fingerprints,
#                                                       as ssh-keygen -l prints
#                                                       them, without "SHA256:"
#    "n":"studio"}                                      a name, optional
#
# Options:
#   --port N      the SSH server's port, when it isn't 22
#   --host ADDR   an address to try first (a DNS name, a tunnel); repeatable
#   --code        print the code as text to paste, instead of a QR code
#   --revoke ID   remove the phone key a pairing added (the ID it printed)

# One function, called on the last line: a download cut off half way runs
# nothing at all.
main() {
    set -u
    umask 077
    LC_ALL=C
    export LC_ALL
    PATH="$PATH:/usr/bin:/bin:/usr/sbin:/sbin:/usr/local/bin:/opt/homebrew/bin"

    port=${AWAYLINE_PAIR_PORT:-}
    extra_hosts=
    show_code=no
    revoke=
    skip_check=no
    while [ $# -gt 0 ]; do
        case "$1" in
            --port) [ $# -ge 2 ] || die "--port needs a number."; port=$2; shift 2 ;;
            --host) [ $# -ge 2 ] || die "--host needs an address."; extra_hosts="$extra_hosts $2"; shift 2 ;;
            --code) show_code=yes; shift ;;
            --revoke) [ $# -ge 2 ] || die "--revoke needs the ID a pairing printed."; revoke=$2; shift 2 ;;
            --skip-check) skip_check=yes; shift ;;
            -h|--help) sed -n '2,36p' "$0" 2>/dev/null | sed 's/^# \{0,1\}//'; exit 0 ;;
            *) die "Unknown option: $1" ;;
        esac
    done

    for tool in ssh ssh-keygen ssh-keyscan awk sed tr od dd date mktemp id; do
        command -v "$tool" >/dev/null 2>&1 || die "This needs '$tool', which isn't installed."
    done
    command -v base64 >/dev/null 2>&1 || command -v openssl >/dev/null 2>&1 \
        || die "This needs 'base64' or 'openssl', and neither is installed."

    ssh_dir="$HOME/.ssh"
    ak=${AWAYLINE_PAIR_AUTHORIZED_KEYS:-$ssh_dir/authorized_keys}
    ak_dir=$(dirname "$ak")

    if [ -n "$revoke" ]; then
        revoke_key "$revoke"
        exit 0
    fi

    # At most ten minutes, whatever the environment says.
    seconds=${AWAYLINE_PAIR_SECONDS:-600}
    case "$seconds" in ''|*[!0-9]*) seconds=600 ;; esac
    [ "$seconds" -le 600 ] && [ "$seconds" -ge 1 ] || seconds=600

    user=$(id -un) || die "Couldn't find your user name."
    case "$user" in
        ''|*[!A-Za-z0-9._-]*) die "Your user name has characters a pairing code can't carry. Set the machine up by hand in Awayline instead." ;;
    esac
    [ ${#user} -le 64 ] || die "Your user name is too long for a pairing code."

    if [ -z "$port" ]; then
        port=$(awk 'tolower($1) == "port" && $2 ~ /^[0-9]+$/ { print $2; exit }' /etc/ssh/sshd_config 2>/dev/null)
        [ -n "$port" ] || port=22
    fi
    case "$port" in ''|*[!0-9]*) die "The port must be a number from 1 to 65535." ;; esac
    [ "$port" -ge 1 ] && [ "$port" -le 65535 ] || die "The port must be a number from 1 to 65535."

    # Paths go into authorized_keys inside a quoted command="…": anything but
    # plain characters there could end the quotes.
    case "$ak" in
        /*) ;;
        *) die "authorized_keys must be an absolute path." ;;
    esac
    case "$ak" in
        *[!A-Za-z0-9/._-]*) die "Your home folder's path has characters this script can't quote safely. Set the machine up by hand in Awayline instead." ;;
    esac

    mkdir -p "$ak_dir" || die "Couldn't create $ak_dir."
    [ "$ak_dir" = "$ssh_dir" ] && chmod 700 "$ssh_dir" 2>/dev/null

    # Folders a killed pairing left behind: nothing uses one after its ten
    # minutes.
    find "$ak_dir" -maxdepth 1 -type d -name 'awayline-pair.*' -mmin +15 -exec rm -rf {} + 2>/dev/null

    work=$(mktemp -d "$ak_dir/awayline-pair.XXXXXXXX") || die "Couldn't create a folder in $ak_dir."
    helper="$work/install"
    authorised=no
    trap cleanup EXIT
    trap 'exit 130' INT
    trap 'exit 143' TERM HUP

    say "Awayline pairing"
    say ""

    check_sshd
    read_version
    make_key
    write_helper
    authorise
    [ "$skip_check" = yes ] || check_key
    # The private half was only ever needed for the check. From here it
    # exists in this script's memory and in the code on screen.
    rm -f "$work/key" "$work/key.pub"
    find_addresses
    build_code
    show
    wait_for_phone
}

say() { printf '%s\n' "$*"; }
die() { printf '%s\n' "$*" >&2; exit 1; }

# Takes the one-time key back out and removes the work folder. Runs on every
# way out: paired, timed out, Ctrl-C, a closed terminal.
cleanup() {
    trap - EXIT
    if [ "${authorised:-no}" = yes ] && [ -f "$helper" ]; then
        sh "$helper" cleanup >/dev/null 2>&1
    fi
    [ -n "${work:-}" ] && rm -rf "$work"
}

# ---------------------------------------------------------------- sshd

check_sshd() {
    scan="$work/scan"
    # The host keys the running server presents on loopback: what the phone
    # must see too. NIOSSH, the app's SSH library, verifies ed25519 and
    # ECDSA host keys.
    ssh-keyscan -T 4 -p "$port" -t ed25519,ecdsa 127.0.0.1 > "$scan" 2> "$work/scan.err"
    if [ ! -s "$scan" ]; then
        if ssh-keyscan -T 4 -p "$port" -t rsa 127.0.0.1 2>/dev/null | grep -q .; then
            die "The SSH server here only has an RSA host key; Awayline needs ed25519 or ECDSA.
Make the missing ones with:  sudo ssh-keygen -A
then restart the SSH server and run this again."
        fi
        say "No SSH server answered on port $port of this computer." >&2
        say "" >&2
        if [ "$(uname -s)" = Darwin ]; then
            die "Turn on Remote Login: System Settings > General > Sharing > Remote Login.
Or run:  sudo systemsetup -setremotelogin on
Then run this again."
        fi
        if command -v sshd >/dev/null 2>&1 || [ -x /usr/sbin/sshd ]; then
            die "The SSH server is installed but not running. Start it:
  sudo systemctl enable --now ssh     (Debian, Ubuntu)
  sudo systemctl enable --now sshd    (Fedora, Arch and others)
If it listens on another port, run this again with --port N."
        fi
        die "Install the SSH server, then run this again:
  sudo apt install openssh-server                  (Debian, Ubuntu)
  sudo dnf install openssh-server                  (Fedora)
  sudo pacman -S openssh                           (Arch)
and start it:  sudo systemctl enable --now ssh   (or sshd)"
    fi

    fingerprints=
    index=0
    while IFS= read -r line; do
        case "$line" in ''|'#'*) continue ;; esac
        index=$((index + 1))
        printf '%s\n' "$line" > "$work/hostkey.$index"
        print=$(ssh-keygen -l -E sha256 -f "$work/hostkey.$index" 2>/dev/null | awk '{ print $2; exit }')
        case "$print" in
            SHA256:*)
                print=${print#SHA256:}
                case "$print" in *[!A-Za-z0-9+/]*|'') continue ;; esac
                fingerprints="$fingerprints $print"
                ;;
        esac
    done < "$scan"
    [ -n "$fingerprints" ] || die "Couldn't read the SSH server's host keys."
}

# The server's OpenSSH version, from the banner it sent the scan; the
# client's when that can't be read. Decides which key options it knows.
read_version() {
    version=$(sed -n 's/.*SSH-2\.0-OpenSSH_\([0-9][0-9]*\)\.\([0-9][0-9]*\).*/\1 \2/p' "$work/scan.err" 2>/dev/null | head -n 1)
    [ -n "$version" ] || version=$(ssh -V 2>&1 | sed -n 's/^OpenSSH_\([0-9][0-9]*\)\.\([0-9][0-9]*\).*/\1 \2/p' | head -n 1)
    major=${version% *}
    minor=${version#* }
    case "$major$minor" in ''|*[!0-9]*) major=0; minor=0 ;; esac

    # "restrict" (7.2) is what keeps the one-time key from a shell or a
    # tunnel. Without it there is no safe way to do this.
    if [ "$major" -ne 0 ] && { [ "$major" -lt 7 ] || { [ "$major" -eq 7 ] && [ "$minor" -lt 2 ]; }; }; then
        die "The SSH server here (OpenSSH $major.$minor) is too old to limit a one-time key. Set the machine up by hand in Awayline instead."
    fi

    deadline=$(($(date +%s) + seconds))
    expiry=
    if [ "${AWAYLINE_PAIR_NO_EXPIRY:-}" = 1 ]; then
        :
    elif [ "$major" -gt 9 ] || { [ "$major" -eq 9 ] && [ "$minor" -ge 1 ]; }; then
        # 9.1 reads a trailing Z as UTC: no guessing the server's time zone.
        expiry=$(date -u -d "@$deadline" +%Y%m%d%H%M%SZ 2>/dev/null) || expiry=$(date -u -r "$deadline" +%Y%m%d%H%M%SZ 2>/dev/null) || expiry=
    elif [ "$major" -gt 7 ] || { [ "$major" -eq 7 ] && [ "$minor" -ge 7 ]; }; then
        # 7.7 to 9.0 read it in the system's time zone, not this shell's.
        expiry=$( (unset TZ; date -d "@$deadline" +%Y%m%d%H%M%S 2>/dev/null || date -r "$deadline" +%Y%m%d%H%M%S 2>/dev/null) ) || expiry=
    fi
    case "$expiry" in *[!0-9Z]*) expiry= ;; esac
}

# ---------------------------------------------------------------- the key

decode64() {
    if command -v base64 >/dev/null 2>&1; then
        base64 -d 2>/dev/null || return 1
    else
        openssl base64 -d -A
    fi
}

encode64url() {
    if command -v base64 >/dev/null 2>&1; then base64; else openssl base64 -A; fi | tr -d '\n=' | tr '+/' '-_'
}

hex() { od -An -tx1 | tr -d ' \n'; }

make_key() {
    ssh-keygen -q -t ed25519 -N '' -C awayline-pair -f "$work/key" || die "Couldn't make a one-time key."
    onetime_public=$(awk '{ print $1 " " $2; exit }' "$work/key.pub")
    case "$onetime_public" in
        "ssh-ed25519 "*) ;;
        *) die "Couldn't read the one-time key." ;;
    esac

    # The QR carries the key's 32-byte seed, not the whole file: a fifth of
    # the size, so the code stays scannable in a terminal. In an unencrypted
    # ed25519 key file the layout is fixed: the public key at byte 62, the
    # type name at 110, the seed at 161, the public key again at 193.
    sed -e '/^-----/d' "$work/key" | tr -d '\n' | decode64 > "$work/key.bin" 2>/dev/null
    if [ ! -s "$work/key.bin" ] && command -v openssl >/dev/null 2>&1; then
        sed -e '/^-----/d' "$work/key" | tr -d '\n' | openssl base64 -d -A > "$work/key.bin" 2>/dev/null
    fi
    kind=$(dd if="$work/key.bin" bs=1 skip=110 count=11 2>/dev/null)
    first=$(dd if="$work/key.bin" bs=1 skip=62 count=32 2>/dev/null | hex)
    second=$(dd if="$work/key.bin" bs=1 skip=193 count=32 2>/dev/null | hex)
    seed=$(dd if="$work/key.bin" bs=1 skip=161 count=32 2>/dev/null | encode64url)
    rm -f "$work/key.bin"
    if [ "$kind" != ssh-ed25519 ] || [ ${#first} -ne 64 ] || [ "$first" != "$second" ] || [ ${#seed} -ne 43 ]; then
        die "Couldn't read the one-time key ssh-keygen made. Set the machine up by hand in Awayline instead."
    fi

    pair_id=$(od -An -N4 -tx1 /dev/urandom | tr -d ' \n')
    case "$pair_id" in *[!0-9a-f]*|'') die "Couldn't read /dev/urandom." ;; esac
    # The one-time line's comment: how it's found again, and when it's stale.
    onetime_comment="awayline-pair-$pair_id-$deadline"
    paired_comment="awayline-$(date +%Y-%m-%d)-$pair_id"
}

# The installer: the only thing the one-time key can run (authorized_keys
# forces it), and what this script edits authorized_keys through. Written
# into the work folder with its paths baked in, so nothing a client sends can
# choose a file.
write_helper() {
    {
        printf '#!/bin/sh\n'
        printf "ak='%s'\nwork='%s'\nonetime_comment='%s'\npaired_comment='%s'\n" \
            "$ak" "$work" "$onetime_comment" "$paired_comment"
        cat <<'HELPER'
# Awayline's pairing installer. Over SSH it runs with no arguments and reads
# ONE ed25519 public key on standard input; the pairing script runs it with
# "authorise" and "cleanup". Whatever the client asked to run is ignored.
set -u
umask 077
LC_ALL=C
export LC_ALL
PATH="/usr/bin:/bin:/usr/sbin:/sbin:$PATH"
lock="$ak.awayline-lock"
nl='
'

refuse() { printf 'awayline-pair-error %s\n' "$1"; exit 1; }

take_lock() {
    tries=0
    while ! mkdir "$lock" 2>/dev/null; do
        tries=$((tries + 1))
        if [ "$tries" -ge 10 ]; then
            # Left by something that died: a lock is held for milliseconds.
            if [ -n "$(find "$lock" -maxdepth 0 -mmin +1 2>/dev/null)" ]; then
                rmdir "$lock" 2>/dev/null
                tries=0
                continue
            fi
            return 1
        fi
        sleep 1
    done
}

drop_lock() { rmdir "$lock" 2>/dev/null; }

# Whether a line's comment (its last field) is exactly $1.
has_line() {
    [ -f "$ak" ] && awk -v want="$1" '{ n = split($0, f, " "); if (n > 0 && f[n] == want) found = 1 } END { exit found ? 0 : 1 }' "$ak"
}

# authorized_keys without the line whose comment is $1 and without one-time
# lines past their time, plus the line $2 when there is one. Written beside
# the file and moved over it, so there is never half a file; its
# permissions are kept. Call with the lock held.
rewrite() {
    tmp=$(mktemp "$ak.awayline-new.XXXXXXXX") || return 1
    if [ -f "$ak" ]; then
        # Copies the mode and owner; the content is replaced just below.
        cp -p "$ak" "$tmp" || { rm -f "$tmp"; return 1; }
        awk -v drop="$1" -v now="$(date +%s)" '{
            n = split($0, f, " ")
            c = n > 0 ? f[n] : ""
            if (drop != "" && c == drop) next
            if (c ~ /^awayline-pair-[0-9a-f]+-[0-9]+$/) {
                split(c, p, "-")
                if (p[4] + 0 < now + 0) next
            }
            print
        }' "$ak" > "$tmp" || { rm -f "$tmp"; return 1; }
        if [ -s "$tmp" ] && [ -n "$(tail -c 1 "$tmp")" ]; then echo >> "$tmp"; fi
    fi
    if [ -n "$2" ]; then printf '%s\n' "$2" >> "$tmp" || { rm -f "$tmp"; return 1; }; fi
    if [ -L "$ak" ]; then
        # A link (dotfiles kept elsewhere) stays a link: write through it.
        cat "$tmp" > "$ak" || { rm -f "$tmp"; return 1; }
        rm -f "$tmp"
    else
        mv -f "$tmp" "$ak" || { rm -f "$tmp"; return 1; }
    fi
}

case "${1:-}" in
    authorise)
        # $2: a file holding the one-time line.
        line=$(cat "$2") || exit 1
        take_lock || exit 1
        # One backup, the first time a pairing touches the file.
        if [ -f "$ak" ] && [ ! -e "$ak.awayline-backup" ]; then
            cp -p "$ak" "$ak.awayline-backup" || { drop_lock; exit 1; }
        fi
        rewrite "" "$line"
        status=$?
        drop_lock
        exit $status
        ;;
    cleanup)
        take_lock || exit 1
        status=0
        if has_line "$onetime_comment"; then rewrite "$onetime_comment" ""; status=$?; fi
        drop_lock
        exit $status
        ;;
    '') ;;
    *) exit 2 ;;
esac

# From here: a connection made with the one-time key.

# One read of at most 512 bytes: a key is 80. Nothing longer is ever held,
# and nothing after the first read is looked at.
chunk=$(dd bs=512 count=1 2>/dev/null; printf x)
chunk=${chunk%x}
case "$chunk" in *"$nl") key=${chunk%"$nl"} ;; *) key=$chunk ;; esac

# The pairing script's own check that this key reaches this installer.
if [ "$key" = ping ]; then echo awayline-pair-pong; exit 0; fi

# Exactly "ssh-ed25519 " and the 68 base64 characters of an ed25519 key:
# no options before it, no comment after it, no second line.
[ ${#key} -eq 80 ] || refuse invalid-key
case "$key" in "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI"*) ;; *) refuse invalid-key ;; esac
blob=${key#ssh-ed25519 }
case "$blob" in *[!A-Za-z0-9+/]*) refuse invalid-key ;; esac
# And ssh-keygen must agree it is a key.
check=$(mktemp "$work/check.XXXXXXXX") || refuse failed
printf '%s\n' "$key" > "$check"
if ! ssh-keygen -l -f "$check" >/dev/null 2>&1; then rm -f "$check"; refuse invalid-key; fi
rm -f "$check"

take_lock || refuse busy
# Once only: a second connection that got in before the line went finds it
# gone and adds nothing.
if ! has_line "$onetime_comment"; then drop_lock; refuse used; fi
if ! rewrite "$onetime_comment" "$key $paired_comment"; then drop_lock; refuse failed; fi
drop_lock
echo awayline-pair-ok
exit 0
HELPER
    } > "$helper" || die "Couldn't write the installer."
    chmod 700 "$helper"
}

authorise() {
    options="restrict,command=\"/bin/sh $helper\""
    [ -n "$expiry" ] && options="$options,expiry-time=\"$expiry\""
    printf '%s %s %s\n' "$options" "$onetime_public" "$onetime_comment" > "$work/line"
    sh "$helper" authorise "$work/line" || die "Couldn't write $ak."
    authorised=yes
    rm -f "$work/line"

    if [ -z "$expiry" ]; then
        # No expiry the server enforces: a timer of this script's own takes
        # the key out, and outlives the terminal if it's closed.
        ( trap '' HUP INT; sleep "$seconds"; [ -f "$helper" ] && sh "$helper" cleanup ) >/dev/null 2>&1 &
    fi
}

# Signs in to this computer with the one-time key, the way the phone will,
# and expects the installer's answer. Reads no SSH configuration and writes
# no known_hosts.
check_key() {
    sed 's/^[^ ]* /[127.0.0.1]:'"$port"' /' "$scan" > "$work/known"
    [ "$port" = 22 ] && sed 's/^[^ ]* /127.0.0.1 /' "$scan" >> "$work/known"
    answer=$(printf 'ping\n' | ssh -F /dev/null -T \
        -o BatchMode=yes -o IdentitiesOnly=yes -o IdentityAgent=none \
        -o StrictHostKeyChecking=yes -o UserKnownHostsFile="$work/known" -o GlobalKnownHostsFile=/dev/null \
        -o PreferredAuthentications=publickey -o ConnectTimeout=6 -o LogLevel=ERROR \
        -i "$work/key" -p "$port" "$user@127.0.0.1" 2> "$work/ssh.err")
    case "$answer" in
        *awayline-pair-pong*) return 0 ;;
    esac
    say "The SSH server here didn't accept a key from $ak." >&2
    sed 's/^/  /' "$work/ssh.err" >&2
    die "
Likely reasons: Remote Login doesn't allow your user; AuthorizedKeysFile or
AllowUsers in /etc/ssh/sshd_config points elsewhere; or your home folder is
writable by others. Fix that and run this again, or set the machine up by
hand in Awayline."
}

# ---------------------------------------------------------------- addresses

valid_host() {
    case "$1" in ''|*[!A-Za-z0-9.-]*|-*|.*) return 1 ;; esac
    [ ${#1} -le 253 ]
}

add_host() {
    valid_host "$1" || return 0
    case " $hosts " in *" $1 "*) return 0 ;; esac
    [ "$host_count" -lt 6 ] || return 0
    hosts="$hosts $1"
    host_count=$((host_count + 1))
}

# Tailscale first (it answers at home and away), then the local network.
find_addresses() {
    hosts=
    host_count=0
    for h in $extra_hosts; do
        valid_host "$h" || die "Not an address a pairing code can carry: $h"
        add_host "$h"
    done

    t=$(command -v tailscale 2>/dev/null)
    [ -z "$t" ] && [ -x /Applications/Tailscale.app/Contents/MacOS/Tailscale ] && t=/Applications/Tailscale.app/Contents/MacOS/Tailscale
    if [ -n "$t" ]; then
        for a in $("$t" ip -4 2>/dev/null); do add_host "$a"; done
    fi

    if [ "$(uname -s)" = Darwin ]; then
        for i in $(ifconfig -l 2>/dev/null); do
            case "$i" in en*) a=$(ipconfig getifaddr "$i" 2>/dev/null) && add_host "$a" ;; esac
        done
        n=$(scutil --get LocalHostName 2>/dev/null) && [ -n "$n" ] && add_host "$n.local"
    elif command -v ip >/dev/null 2>&1; then
        for a in $(ip -4 -o addr show scope global 2>/dev/null | awk '
            $2 ~ /^(docker|br-|virbr|veth|tailscale|cni|flannel|kube|lxc|lxd|vmnet|zt|wg|tun|tap)/ { next }
            { sub(/\/.*/, "", $4); print $4 }'); do add_host "$a"; done
    else
        for a in $(hostname -I 2>/dev/null); do add_host "$a"; done
    fi

    [ -n "$hosts" ] || die "Couldn't find an address for this computer. Run this again with --host ADDRESS."

    name=$(hostname -s 2>/dev/null || hostname 2>/dev/null)
    case "$name" in ''|*[!A-Za-z0-9._-]*) name= ;; esac
    [ ${#name} -le 63 ] || name=
}

# ---------------------------------------------------------------- the code

# Every value was checked against a plain character set above, so the JSON
# needs no escaping.
build_code() {
    list=
    for h in $hosts; do list="$list${list:+,}\"$h\""; done
    prints=
    for f in $fingerprints; do prints="$prints${prints:+,}\"$f\""; done
    json="{\"h\":[$list],\"p\":$port,\"u\":\"$user\",\"k\":\"$seed\",\"f\":[$prints]"
    [ -n "$name" ] && json="$json,\"n\":\"$name\""
    json="$json}"
    # printf is the shell's own: the key is never another program's argument,
    # where other users of this computer could read it.
    code="awayline-pair:1:$(printf '%s' "$json" | encode64url)"
    seed=
    json=
}

# Rows of 0 and 1 on standard input, drawn two rows to a line of text, dark
# on white whatever the terminal's colours.
draw() {
    awk '
    { rows[NR] = $0; if (length($0) > width) width = length($0) }
    END {
        margin = 2
        for (r = 1 - margin; r <= NR + margin; r += 2) {
            line = ""
            for (c = 1 - margin; c <= width + margin; c++) {
                top = (r >= 1 && r <= NR) ? substr(rows[r], c, 1) : "0"
                bottom = (r + 1 >= 1 && r + 1 <= NR) ? substr(rows[r + 1], c, 1) : "0"
                if (c < 1 || c > width) { top = "0"; bottom = "0" }
                if (top == "1" && bottom == "1") line = line "\342\226\210"
                else if (top == "1") line = line "\342\226\200"
                else if (bottom == "1") line = line "\342\226\204"
                else line = line " "
            }
            printf "\033[38;5;16m\033[48;5;231m%s\033[0m\n", line
        }
    }'
}

# The code as rows of 0 and 1, by macOS itself (Core Image), when there's no
# qrencode. Reads the code on standard input.
mac_matrix() {
    osascript -l JavaScript -e '
        ObjC.import("AppKit"); ObjC.import("CoreImage");
        function run() {
            var input = $.NSFileHandle.fileHandleWithStandardInput.readDataToEndOfFile;
            var filter = $.CIFilter.filterWithName("CIQRCodeGenerator");
            filter.setValueForKey(input, "inputMessage");
            filter.setValueForKey("L", "inputCorrectionLevel");
            var rep = $.NSBitmapImageRep.alloc.initWithCIImage(filter.outputImage);
            var rows = [];
            for (var y = 0; y < rep.pixelsHigh; y++) {
                var row = "";
                for (var x = 0; x < rep.pixelsWide; x++) {
                    row += rep.colorAtXY(x, y).colorUsingColorSpace($.NSColorSpace.genericGrayColorSpace).whiteComponent < 0.5 ? "1" : "0";
                }
                rows.push(row);
            }
            return rows.join("\n");
        }' 2>/dev/null
}

show() {
    until=$(date -d "@$deadline" +%H:%M 2>/dev/null || date -r "$deadline" +%H:%M 2>/dev/null || echo "in 10 minutes")
    say "  Computer   $user@${name:-this computer}"
    say "  Addresses $hosts"
    say "  Port       $port"
    say ""

    drawn=no
    if [ "$show_code" = no ]; then
        if command -v qrencode >/dev/null 2>&1; then
            printf '%s' "$code" | qrencode -t ANSIUTF8 -m 2 -l L -o - 2>/dev/null && drawn=yes
        fi
        if [ "$drawn" = no ] && [ "$(uname -s)" = Darwin ] && command -v osascript >/dev/null 2>&1; then
            matrix=$(printf '%s' "$code" | mac_matrix)
            case "$matrix" in
                [01]*) printf '%s\n' "$matrix" | draw && drawn=yes ;;
            esac
            matrix=
        fi
    fi

    if [ "$drawn" = yes ]; then
        say ""
        say "In Awayline: Connect My Computer > Scan QR Code."
    else
        if [ "$show_code" = no ]; then
            say "No QR code: this needs qrencode (apt install qrencode, brew install qrencode)."
            say "Paste this code instead."
            say ""
        fi
        say "$code"
        say ""
        say "In Awayline: Connect My Computer > Paste Code."
    fi
    say "The code works once, and stops working at $until. Don't share it."
    say ""
    say "Waiting for your phone (Ctrl-C to cancel)..."
    code=
}

# ---------------------------------------------------------------- waiting

has_comment() {
    [ -f "$ak" ] && awk -v want="$1" '{ n = split($0, f, " "); if (n > 0 && f[n] == want) found = 1 } END { exit found ? 0 : 1 }' "$ak"
}

wait_for_phone() {
    while [ "$(date +%s)" -lt "$deadline" ]; do
        if ! has_comment "$onetime_comment"; then
            if has_comment "$paired_comment"; then
                paired
                exit 0
            fi
            authorised=no
            die "The one-time key was removed from $ak before a phone used it. Run this again."
        fi
        sleep 1
    done
    say ""
    say "Time's up: the one-time key is gone. Run this again for a new code."
    exit 1
}

paired() {
    authorised=no
    line=$(awk -v want="$paired_comment" '{ n = split($0, f, " "); if (f[n] == want) { print; exit } }' "$ak")
    printf '%s\n' "$line" > "$work/paired.pub"
    print=$(ssh-keygen -l -E sha256 -f "$work/paired.pub" 2>/dev/null | awk '{ print $2; exit }')
    print=${print#SHA256:}
    say ""
    say "Paired. The one-time key is gone."
    if [ ${#print} -ge 8 ]; then
        say ""
        say "  Check code: $(printf '%s' "$print" | cut -c1-4)-$(printf '%s' "$print" | cut -c5-8)"
        say ""
        say "Awayline shows the same check code. If it doesn't, or your phone says the"
        say "code was already used, someone else scanned it. Remove their key with:"
    else
        say "To remove this phone's key later:"
    fi
    say "  curl -fsSL https://linyou.github.io/awayline-support/pair.sh | sh -s -- --revoke $pair_id"
    say "(or delete the line ending in $paired_comment from $ak)."
}

# Removes the phone key a pairing added: the line whose comment ends in the
# pairing's ID.
revoke_key() {
    case "$1" in ''|*[!0-9a-f]*) die "That isn't a pairing ID." ;; esac
    [ -f "$ak" ] || die "There is no $ak."
    if ! awk -v id="$1" '{ n = split($0, f, " "); if (f[n] ~ ("^awayline-[0-9]+-[0-9]+-[0-9]+-" id "$")) found = 1 } END { exit found ? 0 : 1 }' "$ak"; then
        die "No key from pairing $1 in $ak."
    fi
    tmp=$(mktemp "$ak.awayline-new.XXXXXXXX") || die "Couldn't write beside $ak."
    cp -p "$ak" "$tmp" || { rm -f "$tmp"; die "Couldn't write beside $ak."; }
    awk -v id="$1" '{ n = split($0, f, " "); if (f[n] ~ ("^awayline-[0-9]+-[0-9]+-[0-9]+-" id "$")) next; print }' "$ak" > "$tmp" \
        || { rm -f "$tmp"; die "Couldn't write beside $ak."; }
    if [ -L "$ak" ]; then cat "$tmp" > "$ak" && rm -f "$tmp"; else mv -f "$tmp" "$ak"; fi
    say "Removed the key from pairing $1."
}

main "$@"
