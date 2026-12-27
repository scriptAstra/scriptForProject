require_root() {
    (( EUID == 0 )) || { echo "требуются права root" >&2; return 1; }
}

check_os() {
    [[ $FORCE_OS == 1 ]] && return 0
    [[ -f /etc/astra_version ]] && return 0
    grep -qiE '^(ID|NAME)=.*astra' /etc/os-release 2>/dev/null
}

os_version() {
    cat /etc/astra_version 2>/dev/null || sed -n 's/^PRETTY_NAME=//p' /etc/os-release | tr -d '"'
}

is_x86() { [[ $(uname -m) == x86_64 ]]; }

backup_file() {
    [[ -e $1 || -L $1 ]] || return 0
    [[ $1 == /* && $1 != *'/../'* ]] || return 1
    BACKUP_DIR="$BACKUP_ROOT/$RUN_ID"
    mkdir -p "$BACKUP_DIR" && chmod 700 "$BACKUP_DIR" || return 1
    [[ -e $BACKUP_DIR/${1#/} || -L $BACKUP_DIR/${1#/} ]] && return 0
    (cd / && cp -a --parents -- "${1#/}" "$BACKUP_DIR/")
}

conf_set_first() {
    local file=$1 key=$2 value=$3
    sed -i -E "/^[[:space:]]*$key[[:space:]]+/Id" "$file" && sed -i "1i $key $value" "$file"
}

list_homes() {
    getent passwd | awk -F: '($3==0 || ($3>=1000 && $3<65534)) && $7 !~ /(nologin|false)$/ && $6!="" {print $6}' | sort -u
}

wheel_has_members() {
    getent group wheel | cut -d: -f4 | tr ',' '\n' | grep -vx root | grep -q .
}

# Resolve a symlink to its existing target before checking or changing metadata.
# This is required for SysV init links under /etc/rc*.d; chmod/stat must operate
# on the target, never on the link inode. Broken links are reported, not ignored.
permission_label() {
    if [[ $1 == "$2" ]]; then printf '%s' "$1"; else printf '%s (цель: %s)' "$1" "$2"; fi
}
permission_target() {
    local path=$1 target
    if [[ -L $path ]]; then
        target=$(readlink -e -- "$path") || {
            log_warn "битая или недоступная символьная ссылка: $path"
            return 1
        }
    else
        target=$path
    fi
    [[ -e $target && ( -f $target || -d $target ) ]] || return 1
    printf '%s\n' "$target"
}

# Human-readable, non-mutating inventory for reports. A completed scan always
# returns success; an unsafe path is described in the value rather than being
# confused with an execution ERROR.
perm_report() {
    local mask=$1 lister=$2 f target mode found=0
    local -a issues=()
    while IFS= read -r f; do
        [[ -e $f || -L $f ]] || continue
        if ! target=$(permission_target "$f"); then
            issues+=("$f: цель ссылки не разрешена")
            continue
        fi
        [[ -d $target && -k $target ]] && continue
        mode=$(stat -c %a -- "$target") || { issues+=("$f: stat не выполнен"); continue; }
        if (( 8#$mode & 8#$mask )); then
            issues+=("$(permission_label "$f" "$target"): mode=$mode")
        fi
    done < <("$lister")
    if (( ${#issues[@]} == 0 )); then
        printf 'нарушений нет\n'
    else
        printf '%s\n' "${issues[@]}"
    fi
}

perm_check() {
    local mask=$1 lister=$2 f target mode rc=0
    while IFS= read -r f; do
        [[ -e $f || -L $f ]] || continue
        target=$(permission_target "$f") || { rc=1; continue; }
        [[ -d $target && -k $target ]] && continue
        mode=$(stat -c %a -- "$target") || { rc=1; continue; }
        if (( 8#$mode & 8#$mask )); then
            log_warn "права $mode: $(permission_label "$f" "$target")"
            rc=1
        fi
    done < <("$lister")
    return $rc
}

perm_apply() {
    local mask=$1 lister=$2 f target cur new rc=0
    while IFS= read -r f; do
        [[ -e $f || -L $f ]] || continue
        target=$(permission_target "$f") || { rc=1; continue; }
        [[ -d $target && -k $target ]] && continue
        cur=$(stat -c %a -- "$target") || { rc=1; continue; }
        (( 8#$cur & 8#$mask )) || continue
        new=$(printf '%o' $(( 8#$cur & ~8#$mask )))
        backup_metadata "$target" || { rc=1; continue; }
        if chmod "$new" -- "$target"; then
            log_info "chmod $new (было $cur): $(permission_label "$f" "$target")"
        else
            log_error "chmod не выполнен: $target"
            rc=1
        fi
    done < <("$lister")
    return $rc
}

owner_check() {
    local lister=$1 f target rc=0
    while IFS= read -r f; do
        [[ -e $f || -L $f ]] || continue
        target=$(permission_target "$f") || { rc=1; continue; }
        [[ -f $target ]] || continue
        if (( $(stat -c %u -- "$target") >= 1000 )); then
            log_warn "владелец $(stat -c %U -- "$target"): $(permission_label "$f" "$target")"
            rc=1
        fi
    done < <("$lister")
    return $rc
}

owner_apply() {
    local lister=$1 f target rc=0
    while IFS= read -r f; do
        [[ -e $f || -L $f ]] || continue
        target=$(permission_target "$f") || { rc=1; continue; }
        [[ -f $target ]] || continue
        (( $(stat -c %u -- "$target") >= 1000 )) || continue
        backup_metadata "$target" || { rc=1; continue; }
        if chown root -- "$target"; then
            log_info "chown root: $target"
        else
            log_error "chown не выполнен: $target"
            rc=1
        fi
    done < <("$lister")
    return $rc
}

# Metadata-only journal for chmod/chown operations; no recursive content copies.
backup_metadata() {
    local f=$1 mode uid gid
    read -r mode uid gid < <(stat -c '%a %u %g' -- "$f") || return 1
    mkdir -p "$BACKUP_ROOT/$RUN_ID" && chmod 700 "$BACKUP_ROOT/$RUN_ID" || return 1
    printf '%q\t%s\t%s\t%s\n' "$f" "$mode" "$uid" "$gid" >> "$BACKUP_ROOT/$RUN_ID/metadata.tsv"
}

policy_tool() { python3 "$BASE_DIR/lib/policy_edit.py" "$@"; }

# Resolve only an already-existing administrator; never create a privileged user
# or grant group membership. The project report requires an administrative UZ
# from astra-admin, and the target VM exposes that group as the authoritative list.
resolve_policy_admin() {
    local candidate members count=0 chosen='' ssh_members=()
    members=$(getent group astra-admin | awk -F: '{print $4}' | tr ',' '\n' | sed '/^$/d')
    while IFS= read -r candidate; do
        [[ -n $candidate ]] || continue
        if valid_local_name "$candidate" && id -nG "$candidate" 2>/dev/null | tr ' ' '\n' | grep -qx astra-admin; then
            ssh_members+=("$candidate")
            chosen=$candidate
            ((count+=1))
        fi
    done <<< "$members"
    if [[ -n ${POLICY_ADMIN_USER:-} ]] && valid_local_name "$POLICY_ADMIN_USER" &&
       id -nG "$POLICY_ADMIN_USER" 2>/dev/null | tr ' ' '\n' | grep -qx astra-admin; then
        chosen=$POLICY_ADMIN_USER
    elif [[ -n ${SUDO_USER:-} ]] && valid_local_name "$SUDO_USER" &&
         id -nG "$SUDO_USER" 2>/dev/null | tr ' ' '\n' | grep -qx astra-admin; then
        chosen=$SUDO_USER
    elif (( count != 1 )); then
        chosen=''
    fi
    if [[ -n $chosen ]]; then
        POLICY_ADMIN_USER=$chosen
        [[ -n ${POLICY_SSH_ADMIN:-} ]] || POLICY_SSH_ADMIN=$chosen
        export POLICY_ADMIN_USER POLICY_SSH_ADMIN
    fi
    if (( ${#POLICY_SSH_USERS[@]} == 0 && ${#ssh_members[@]} > 0 )); then
        POLICY_SSH_USERS=("${ssh_members[@]}")
    fi
}

# The approved local policy is specified by the operator, not guessed.
valid_local_name() { [[ $1 =~ ^[a-z_][a-z0-9_-]{0,30}$ ]]; }
