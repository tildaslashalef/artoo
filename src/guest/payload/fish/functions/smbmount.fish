function __smbmount_help
    echo "Usage: smbmount <command> [options]"
    echo ""
    echo "Manage persistent SMB3 mounts (systemd automount + 0600 credentials) on Linux."
    echo ""
    echo "Commands:"
    echo "  add <host> <share> [mountpoint]   Mount //host/share persistently via /etc/fstab"
    echo "  add //<host>/<share> [mountpoint] Same, using UNC syntax"
    echo "  add <share> [mountpoint]          Same, using \$SMBMOUNT_HOST as host"
    echo "  ls                                List active CIFS mounts and /etc/fstab entries"
    echo "  rm <mountpoint>                   Unmount and remove an /etc/fstab SMB entry"
    echo ""
    echo "Options (for add):"
    echo "  -u, --user <name>   SMB username (defaults to \$SMBMOUNT_USER or current user)"
    echo "  -r, --ro            Mount read-only (default: read-write)"
    echo "  -R, --reauth        Re-prompt for password even if the credentials file exists"
    echo "  -h, --help          Show this help"
    echo ""
    echo "Examples:"
    echo "  smbmount add nas.home.arpa media -u shareuser"
    echo "  smbmount add //nas.home.arpa/media /mnt/nas/media -u shareuser --ro"
    echo "  smbmount ls"
    echo "  smbmount rm /mnt/nas/media"
end

function __smbmount_require_linux
    if test (uname) != Linux
        set_color $gruvbox_red
        echo "✗ smbmount is Linux-only (on macOS, connect with Finder or 'open smb://host/share')" >&2
        set_color normal
        return 1
    end
end

function __smbmount_add
    argparse h/help 'u/user=' r/ro R/reauth -- $argv
    or return 1

    if set -q _flag_help
        __smbmount_help
        return 0
    end

    __smbmount_require_linux
    or return 1

    set -l host ""
    set -l share ""
    set -l mountpoint ""
    set -l argc (count $argv)

    if test $argc -ge 1; and string match -qr '^//[^/]+/[^/]+$' -- "$argv[1]"
        set -l trimmed (string replace -r '^//' '' -- "$argv[1]")
        set -l parts (string split -m1 '/' -- "$trimmed")
        set host $parts[1]
        set share $parts[2]
        if test $argc -eq 2
            set mountpoint $argv[2]
        else if test $argc -gt 2
            __smbmount_help >&2
            return 1
        end
    else if test $argc -eq 1; and set -q SMBMOUNT_HOST; and test -n "$SMBMOUNT_HOST"
        set host $SMBMOUNT_HOST
        set share $argv[1]
    else if test $argc -eq 2; and set -q SMBMOUNT_HOST; and test -n "$SMBMOUNT_HOST"; and string match -qr '^/' -- "$argv[2]"
        set host $SMBMOUNT_HOST
        set share $argv[1]
        set mountpoint $argv[2]
    else if test $argc -eq 2; or test $argc -eq 3
        set host $argv[1]
        set share $argv[2]
        if test $argc -eq 3
            set mountpoint $argv[3]
        end
    else
        __smbmount_help >&2
        return 1
    end

    set -l smb_user (id -un)
    if set -q SMBMOUNT_USER; and test -n "$SMBMOUNT_USER"
        set smb_user $SMBMOUNT_USER
    end
    if set -q _flag_user
        set smb_user $_flag_user
    end

    if not string match -qr '^[A-Za-z0-9._-]+$' -- "$host"
        set_color $gruvbox_red
        echo "✗ invalid host: $host" >&2
        set_color normal
        return 1
    end
    if not string match -qr '^[A-Za-z0-9._-]+$' -- "$share"; or test "$share" = "."; or test "$share" = ".."
        set_color $gruvbox_red
        echo "✗ invalid share name: $share" >&2
        set_color normal
        return 1
    end
    if not string match -qr '^[A-Za-z0-9._-]+$' -- "$smb_user"
        set_color $gruvbox_red
        echo "✗ invalid SMB username: $smb_user" >&2
        set_color normal
        return 1
    end

    set -l short_host $host
    if not string match -qr '^[0-9.]+$' -- "$host"
        set short_host (string split -m1 '.' -- "$host")[1]
    end
    set short_host (string lower -- "$short_host")

    if test -z "$mountpoint"
        set mountpoint "/mnt/$short_host/$share"
    end
    set mountpoint (string replace -r '/+$' '' -- "$mountpoint")
    if test -z "$mountpoint"; or not string match -qr '^/[A-Za-z0-9._/-]+$' -- "$mountpoint"; or string match -q '*..*' -- "$mountpoint"; or string match -q '*//*' -- "$mountpoint"
        set_color $gruvbox_red
        echo "✗ invalid mountpoint: $mountpoint" >&2
        set_color normal
        return 1
    end

    if awk -v m="$mountpoint" '$1 !~ /^#/ && $2 == m { found=1 } END { exit !found }' /etc/fstab
        set_color $gruvbox_red
        echo "✗ $mountpoint is already in /etc/fstab (run 'smbmount rm $mountpoint' first)" >&2
        set_color normal
        return 1
    end

    set_color $gruvbox_blue
    echo "◆ checking $host:445…"
    set_color normal
    if not getent ahosts "$host" >/dev/null 2>&1
        set_color $gruvbox_red
        echo "✗ cannot resolve host: $host" >&2
        set_color normal
        return 1
    end
    if not timeout 3 bash -c 'exec 3<>/dev/tcp/"$1"/445' _ "$host" 2>/dev/null
        set_color $gruvbox_red
        echo "✗ SMB port 445 is not reachable on $host" >&2
        set_color normal
        return 1
    end

    sudo -v
    or return 1

    if not command -q mount.cifs
        set_color $gruvbox_blue
        echo "◆ installing cifs-utils…"
        set_color normal
        sudo apt-get update && sudo apt-get install -y cifs-utils
        or return 1
    end

    set -l ts (date -u +%Y%m%dT%H%M%SZ)
    set -l backup_dir "/root/pve-setup-backups/smbmount-$ts"
    sudo install -d -m 0700 "$backup_dir" && sudo cp -a /etc/fstab "$backup_dir/"
    or return 1

    set -l cred_slug (string lower -- (string replace -a '.' '-' -- "$short_host-$smb_user"))
    set -l cred_file "/etc/smbcredentials/$cred_slug"

    if set -q _flag_reauth; or not sudo test -f "$cred_file"
        sudo install -d -m 0700 -o root -g root /etc/smbcredentials
        or return 1
        read -s -P "SMB password for $smb_user@$host: " -l smb_pass
        echo ""
        if test -z "$smb_pass"
            set_color $gruvbox_red
            echo "✗ empty password; cancelled" >&2
            set_color normal
            return 1
        end
        sudo install -m 0600 -o root -g root /dev/null "$cred_file"
        or return 1
        printf 'username=%s\npassword=%s\n' "$smb_user" "$smb_pass" | sudo tee "$cred_file" >/dev/null
        set -l tee_status $status
        set -e smb_pass
        if test $tee_status -ne 0
            return 1
        end
        set_color $gruvbox_green
        echo "✓ saved credentials to $cred_file (0600)"
        set_color normal
    else
        set_color $gruvbox_blue
        echo "◆ reusing credentials $cred_file (pass --reauth to update)"
        set_color normal
    end

    set -l uid (id -u)
    set -l gid (id -g)
    set -l mode_opts "file_mode=0664,dir_mode=0775"
    if set -q _flag_ro
        set mode_opts "ro,file_mode=0444,dir_mode=0555"
    end
    set -l opts "credentials=$cred_file,uid=$uid,gid=$gid,$mode_opts,vers=3.0,_netdev,nofail,x-systemd.automount"
    set -l fstab_line "//$host/$share $mountpoint cifs $opts 0 0"

    sudo mkdir -p "$mountpoint"
    or return 1
    printf '%s\n' "$fstab_line" | sudo tee -a /etc/fstab >/dev/null
    or return 1

    set -l automount_unit (systemd-escape --path --suffix=automount "$mountpoint")
    set -l mount_unit (systemd-escape --path --suffix=mount "$mountpoint")

    sudo systemctl daemon-reload
    and sudo systemctl start "$automount_unit"
    or return 1

    if not ls -la "$mountpoint" >/dev/null 2>&1
        set_color $gruvbox_red
        echo "✗ mount trigger failed for //$host/$share → $mountpoint" >&2
        echo "  inspect: sudo journalctl -u $mount_unit -n 20 --no-pager" >&2
        echo "  retry credentials: smbmount rm $mountpoint && smbmount add $host $share $mountpoint -u $smb_user --reauth" >&2
        set_color normal
        return 1
    end

    set_color $gruvbox_green
    echo "✓ mounted //$host/$share → $mountpoint (fstab backup: $backup_dir/fstab)"
    set_color normal
    findmnt "$mountpoint"
    df -h "$mountpoint"
end

function __smbmount_ls
    __smbmount_require_linux
    or return 1

    set_color --bold $gruvbox_aqua
    echo "◆ Active CIFS mounts:"
    set_color normal
    if not findmnt -t cifs -o TARGET,SOURCE,FSTYPE,OPTIONS 2>/dev/null
        echo "  (none)"
    end

    echo ""
    set_color --bold $gruvbox_aqua
    echo "◆ /etc/fstab CIFS entries:"
    set_color normal
    set -l entries (awk '$1 !~ /^#/ && $3 == "cifs"' /etc/fstab)
    if test (count $entries) -eq 0
        echo "  (none)"
    else
        for line in $entries
            echo "  $line"
        end
    end
end

function __smbmount_rm
    argparse h/help -- $argv
    or return 1

    if set -q _flag_help
        __smbmount_help
        return 0
    end

    __smbmount_require_linux
    or return 1

    if test (count $argv) -ne 1
        __smbmount_help >&2
        return 1
    end

    set -l mountpoint (string replace -r '/+$' '' -- "$argv[1]")
    if test -z "$mountpoint"; or not string match -qr '^/' -- "$mountpoint"
        set_color $gruvbox_red
        echo "✗ mountpoint must be an absolute path: $argv[1]" >&2
        set_color normal
        return 1
    end

    set -l matched (awk -v m="$mountpoint" '$1 !~ /^#/ && $2 == m && $3 == "cifs"' /etc/fstab)
    if test (count $matched) -eq 0
        set_color $gruvbox_red
        echo "✗ no cifs entry for $mountpoint in /etc/fstab" >&2
        set_color normal
        return 1
    end

    set_color $gruvbox_yellow
    echo "◆ Will unmount and remove from /etc/fstab:"
    for line in $matched
        echo "  $line"
    end
    set_color normal

    read -P "Proceed? [y/N] " -l answer
    if not string match -qr '^[Yy]$' -- "$answer"
        echo "Cancelled."
        return 1
    end

    set -l cred_file ""
    set -l cred_match (string match -r 'credentials=[^,[:space:]]+' -- "$matched[1]")
    if test -n "$cred_match"
        set cred_file (string replace -r '^credentials=' '' -- "$cred_match")
    end

    sudo -v
    or return 1

    set -l ts (date -u +%Y%m%dT%H%M%SZ)
    set -l backup_dir "/root/pve-setup-backups/smbmount-rm-$ts"
    sudo install -d -m 0700 "$backup_dir" && sudo cp -a /etc/fstab "$backup_dir/"
    or return 1

    set -l automount_unit (systemd-escape --path --suffix=automount "$mountpoint")
    set -l mount_unit (systemd-escape --path --suffix=mount "$mountpoint")
    sudo systemctl stop "$automount_unit" 2>/dev/null
    sudo systemctl stop "$mount_unit" 2>/dev/null
    if mountpoint -q "$mountpoint"
        sudo umount "$mountpoint"
        or return 1
    end

    set -l tmp (mktemp)
    awk -v m="$mountpoint" '$1 ~ /^#/ || !($2 == m && $3 == "cifs")' /etc/fstab >"$tmp"
    sudo install -m 0644 -o root -g root "$tmp" /etc/fstab
    set -l rc $status
    command rm -f "$tmp"
    if test $rc -ne 0
        return 1
    end

    sudo systemctl daemon-reload

    set_color $gruvbox_green
    echo "✓ removed $mountpoint (fstab backup: $backup_dir/fstab)"
    set_color normal

    if test -n "$cred_file"; and sudo test -f "$cred_file"
        if not grep -qF "credentials=$cred_file" /etc/fstab
            read -P "Remove unused credentials file $cred_file? [y/N] " -l rm_cred
            if string match -qr '^[Yy]$' -- "$rm_cred"
                sudo rm -f "$cred_file"
                set_color $gruvbox_green
                echo "✓ removed $cred_file"
                set_color normal
            end
        end
    end
end

function smbmount -d "Manage persistent SMB3 mounts on Linux (add, ls, rm)"
    if test (count $argv) -eq 0
        __smbmount_help
        return 0
    end

    switch $argv[1]
        case -h --help help
            __smbmount_help
            return 0
        case add
            __smbmount_add $argv[2..-1]
        case ls list
            __smbmount_ls $argv[2..-1]
        case rm remove
            __smbmount_rm $argv[2..-1]
        case '*'
            set_color $gruvbox_red
            echo "✗ unknown command: $argv[1]" >&2
            set_color normal
            __smbmount_help >&2
            return 1
    end
end
