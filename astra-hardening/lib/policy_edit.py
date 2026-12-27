#!/usr/bin/env python3
"""Conservative text edits for reviewed configuration files, no shell execution.
Pure transformations are tested separately. The caller must take a backup and
explicitly authorize system changes. Never changes the PAM auth stack blindly.
"""
import argparse
import os
import re
import stat
import subprocess
import tempfile
from pathlib import Path


class PolicyError(ValueError):
    pass


def pam_rows(text, kind='password'):
    rows = []
    for i, line in enumerate(text.splitlines()):
        if line.lstrip().startswith('#') or not line.strip():
            continue
        if line.lstrip().startswith('@include'):
            raise PolicyError('вложенный PAM @include: требуется ручная проверка порядка')
        m = re.match(r'^\s*(-?\w+)\s+(\[[^]]+\]|\S+)\s+(\S+)(?:\s+(.*))?$', line)
        if m and m[1].lstrip('-') == kind:
            if '\\' in line or '#' in line:
                raise PolicyError('неподдерживаемая конструкция PAM: комментарий/перенос в активной строке')
            rows.append((i, m[2], m[3].rsplit('/', 1)[-1], (m[4] or '').split()))
    return rows


def options(args):
    result = {}
    for token in args:
        k, sep, v = token.partition('=')
        if k in result:
            raise PolicyError('повтор параметра PAM: ' + k)
        result[k] = v if sep else True
    return result


def history_read(text, depth=4):
    rows = pam_rows(text)
    q = [r for r in rows if r[2] in ('pam_pwquality.so', 'pam_cracklib.so')]
    h = [r for r in rows if r[2] == 'pam_pwhistory.so']
    u = [r for r in rows if r[2] == 'pam_unix.so']
    if not h:
        return False, 'pam_pwhistory отсутствует'
    if len(h) != 1 or len(q) != 1 or len(u) != 1:
        return False, 'неоднозначный стек PAM'
    _, control, _, args = h[0]
    opts = options(args)
    ok = (q[0][0] < h[0][0] < u[0][0] and q[0][1] == 'requisite'
          and control in ('required', 'requisite') and opts.get('remember') == str(depth)
          and opts.get('enforce_for_root') is True and opts.get('use_authtok') is True)
    # No positive jump or include before history that could bypass the check.
    prior = [r for r in rows if r[0] < h[0][0]]
    if any(r[1] not in ('required', 'requisite') for r in prior):
        ok = False
    if any('remember' in options(r[3]) for r in u):
        ok = False  # don't accept two incompatible history mechanisms
    return ok, f"{control} {' '.join(args)}; порядок={'корректный' if ok else 'проверить'}"


def history_transform(text, depth=4):
    if not 1 <= depth <= 50:
        raise PolicyError('недопустимая глубина истории')
    rows = pam_rows(text)
    q = [r for r in rows if r[2] in ('pam_pwquality.so', 'pam_cracklib.so')]
    u = [r for r in rows if r[2] == 'pam_unix.so']
    h = [r for r in rows if r[2] == 'pam_pwhistory.so']
    if len(q) != 1 or len(u) != 1 or len(h) > 1:
        raise PolicyError('неоднозначная конфигурация common-password; требуется администратор')
    if q[0][1] != 'requisite' or q[0][0] >= u[0][0] or 'use_authtok' not in u[0][3]:
        raise PolicyError('неподдерживаемый порядок PAM')
    # Do not change numeric jumps by adding a rule inside an existing jump region.
    if any(r[1] not in ('required', 'requisite') for r in rows if r[0] < q[0][0]):
        raise PolicyError('сложный порядок PAM перед проверкой качества')
    if any(r[0] > q[0][0] and r[0] < u[0][0] and r[2] != 'pam_pwhistory.so' for r in rows):
        raise PolicyError('дополнительные модули между качеством и pam_unix; нужна ручная проверка')
    if h and not q[0][0] < h[0][0] < u[0][0]:
        raise PolicyError('существующая история расположена вне ожидаемого места')
    if 'remember' in options(u[0][3]):
        raise PolicyError('обнаружен legacy remember в pam_unix; миграция требует ручного решения')
    # Preserve the remaining PAM control expressions, including numeric jumps.
    lines = text.splitlines(keepends=True)
    if h:
        idx = h[0][0]
        kept = [v for v in h[0][3] if v.partition('=')[0] not in {'remember','enforce_for_root','use_authtok'}]
        lines[idx] = 'password requisite pam_pwhistory.so ' + ' '.join(kept + ['use_authtok','enforce_for_root',f'remember={depth}']) + '\n'
    else:
        idx = q[0][0]
        if not lines[idx].endswith('\n'):
            lines[idx] += '\n'
        lines.insert(idx+1, f'password requisite pam_pwhistory.so use_authtok enforce_for_root remember={depth}\n')
    result = ''.join(lines)
    if not history_read(result, depth)[0]:
        raise PolicyError('проверка итогового стека не пройдена')
    return result


def quality_spec(module):
    base = {'minlen':'12','lcredit':'-1','ucredit':'-1','dcredit':'-1','ocredit':'-1','difok':'2','enforce_for_root':True}
    if module == 'pam_pwquality.so':
        base.update(usercheck='1', gecoscheck='1')
    else:
        base.update(reject_username=True, gecoscheck=True)
    return base


def quality_read(text):
    rows = pam_rows(text)
    q = [r for r in rows if r[2] in ('pam_pwquality.so','pam_cracklib.so')]
    u = [r for r in rows if r[2] == 'pam_unix.so']
    if len(q) != 1 or len(u) != 1:
        return False, 'нет единственного поддерживаемого модуля качества'
    idx, control, module, args = q[0]
    wanted = quality_spec(module)
    actual = options(args)
    ok = (control == 'requisite' and idx < u[0][0]
          and all(r[1] in ('required','requisite') for r in rows if r[0] < idx)
          and all(actual.get(k) == v for k,v in wanted.items()))
    return ok, module + ' ' + ' '.join(str(k)+'='+str(actual.get(k,'отсутствует')) for k in wanted)


def quality_transform(text):
    rows = pam_rows(text)
    q = [r for r in rows if r[2] in ('pam_pwquality.so','pam_cracklib.so')]
    u = [r for r in rows if r[2] == 'pam_unix.so']
    if len(q) != 1 or len(u) != 1 or q[0][0] >= u[0][0] or q[0][1] != 'requisite' or 'use_authtok' not in u[0][3]:
        raise PolicyError('неподдерживаемый стек PAM; настройте штатный модуль качества')
    idx, control, module, args = q[0]
    wanted = quality_spec(module)
    options(args)  # reject duplicates
    keep = [t for t in args if t.partition('=')[0] not in wanted]
    keep.extend(k if v is True else k+'='+v for k,v in wanted.items())
    lines = text.splitlines(keepends=True)
    lines[idx] = f'password {control} {module} ' + ' '.join(keep) + '\n'
    result = ''.join(lines)
    if not quality_read(result)[0]:
        raise PolicyError('проверка качества не пройдена')
    return result


def lockout_rows(text):
    rows = [r for r in pam_rows(text, 'auth') if r[2] == 'pam_faillock.so']
    # The 1.8 vendor stack has preauth/authfail rows. Do not synthesize the
    # authentication flow; only tune options of an existing, recognizable stack.
    if not rows or not any('preauth' in r[3] for r in rows) or not any('authfail' in r[3] for r in rows):
        raise PolicyError('нет поддерживаемого стека pam_faillock preauth/authfail')
    if any(r[1] not in ('required','requisite','sufficient') and not r[1].startswith('[') for r in rows):
        raise PolicyError('неизвестный управляющий оператор faillock')
    return rows


def lockout_read(text, key):
    wanted={'deny':'5','unlock_time':'900','even_deny_root':True}
    if key not in wanted: raise PolicyError('неизвестный параметр faillock')
    try: rows=lockout_rows(text)
    except PolicyError as e: return False,str(e)
    values=[]
    for r in rows:
        opts=options(r[3]); values.append(opts.get(key,'absent'))
    # per_user controls tally-file handling; it does not prevent applying the
    # common deny/unlock_time/even_deny_root policy. Preserve it unchanged.
    return all(v==wanted[key] for v in values), ', '.join(map(str,values))


def lockout_transform(text, allow_global=False):
    rows=lockout_rows(text)
    wanted={'deny':'5','unlock_time':'900','even_deny_root':True}
    lines=text.splitlines(keepends=True)
    for i,control,module,args in rows:
        options(args)
        # Keep Astra's existing per_user option. It is not a request to migrate
        # to a global policy and does not conflict with the table 11 values.
        keep=[a for a in args if a.partition('=')[0] not in wanted]
        keep.extend(k if v is True else k+'='+v for k,v in wanted.items())
        lines[i]='auth '+control+' '+module+' '+' '.join(keep)+'\n'
    out=''.join(lines)
    if not all(lockout_read(out,k)[0] for k in wanted):
        raise PolicyError('проверка итогового faillock не пройдена')
    return out


def fstab_passno_transform(text):
    out=[]
    for line in text.splitlines(keepends=True):
        stripped=line.strip()
        if not stripped or stripped.startswith('#'):
            out.append(line); continue
        fields=stripped.split()
        if len(fields) < 3 or fields[2] not in ('ext2','ext3','ext4','xfs','btrfs'):
            out.append(line); continue
        if len(fields) < 4:
            raise PolicyError('неполная запись локальной ФС в fstab')
        while len(fields) < 5: fields.append('0')
        while len(fields) < 6: fields.append('0')
        fields[5]='1' if fields[1]=='/' else '2'
        out.append('\t'.join(fields)+'\n')
    return ''.join(out)


def fstab_vartmp_transform(text):
    out=[]; found=0
    for line in text.splitlines(keepends=True):
        stripped=line.strip()
        if not stripped or stripped.startswith('#'):
            out.append(line); continue
        fields=stripped.split()
        if len(fields) >= 4 and fields[1]=='/var/tmp':
            found += 1
            if len(fields) < 6:
                raise PolicyError('неполная запись /var/tmp в fstab')
            opts=[x for x in fields[3].split(',') if x and x not in ('exec','suid','dev','noexec','nodev','nosuid')]
            opts.extend(('noexec','nodev','nosuid'))
            fields[3]=','.join(dict.fromkeys(opts))
            out.append('\t'.join(fields)+'\n')
        else:
            out.append(line)
    if found != 1:
        raise PolicyError('в fstab должна быть ровно одна запись отдельной ФС /var/tmp')
    return ''.join(out)


AFICK_REQUIRED_PATHS = ('/boot','/bin','/sbin','/usr/bin','/usr/sbin','/lib','/usr/lib','/etc','/etc/pam.d','/etc/ssh','/etc/audit','/etc/parsec')


def afick_paths_transform(text):
    lines=text.splitlines(keepends=True)
    active={line.strip().split()[0] for line in lines if line.strip() and not line.lstrip().startswith('#')}
    missing=[path for path in AFICK_REQUIRED_PATHS if path not in active]
    if not missing:
        return text
    if lines and not lines[-1].endswith('\n'):
        lines[-1]+='\n'
    lines.extend(path+'\n' for path in missing)
    out=''.join(lines)
    check={line.strip().split()[0] for line in out.splitlines() if line.strip() and not line.lstrip().startswith('#')}
    if not set(AFICK_REQUIRED_PATHS).issubset(check):
        raise PolicyError('не удалось внести полный перечень Afick')
    return out


def faildelay_transform(text, delay=3000000):
    if not 100000 <= delay <= 10000000:
        raise PolicyError('недопустимая задержка PAM')
    lines=text.splitlines(keepends=True)
    active=[i for i,line in enumerate(lines) if line.lstrip() and not line.lstrip().startswith('#') and re.match(r'^\s*auth\s+\S+\s+pam_faildelay[.]so(?:\s|$)',line)]
    if len(active)>1:
        raise PolicyError('несколько активных pam_faildelay; требуется ручная проверка')
    if active:
        i=active[0]
        line=lines[i]
        if re.search(r'\bdelay=[0-9]+',line):
            line=re.sub(r'\bdelay=[0-9]+',f'delay={delay}',line)
        else:
            line=line.rstrip('\n')+f' delay={delay}\n'
        lines[i]=line
    else:
        # Put the delay before the common authentication stack, preserving all
        # existing controls and include ordering.
        idx=next((i for i,line in enumerate(lines) if line.lstrip() and not line.lstrip().startswith('#') and re.match(r'^\s*auth\s',line)),0)
        lines.insert(idx,f'auth required pam_faildelay.so delay={delay}\n')
    out=''.join(lines)
    found=re.findall(r'^\s*auth\s+\S+\s+pam_faildelay[.]so\s+.*?delay=([0-9]+)',out,re.M)
    if found != [str(delay)]:
        raise PolicyError('итоговая настройка pam_faildelay неоднозначна')
    return out


def kv_read(text, key):
    matches = re.findall(r'^\s*'+re.escape(key)+r'\s*=\s*([^#\n]*?)\s*(?:#.*)?$', text, re.M)
    if len(matches) != 1:
        return 'absent' if not matches else 'duplicate'
    return matches[0].strip()


def kv_transform(text, changes):
    for key, value in changes.items():
        if not re.fullmatch(r'[A-Za-z0-9_.-]+', key) or not re.fullmatch(r'[A-Za-z0-9_.-]+', value):
            raise PolicyError('небезопасный ключ/значение')
        text = re.sub(r'^\s*'+re.escape(key)+r'\s*=.*(?:\n|$)', '', text, flags=re.M)
        text = text.rstrip('\n')+'\n'+key+' = '+value+'\n'
    if any(kv_read(text,k) != v for k,v in changes.items()):
        raise PolicyError('не удалось подготовить однозначную конфигурацию')
    return text


def ssh_transform(text, changes, client=False):
    """Edit only global directives. Preserve Match/Host sections and Include."""
    lines = text.splitlines(keepends=True)
    boundary = re.compile(r'^\s*(?:Host|Match)\s+' if client else r'^\s*Match\s+', re.I)
    first = next((i for i,l in enumerate(lines) if boundary.match(l)),len(lines))
    keys = {k.lower() for k in changes}
    global_lines=[]
    for line in lines[:first]:
        m=re.match(r'^\s*([A-Za-z][A-Za-z0-9]+)(?:\s+|\s*=)',line)
        if not m or m[1].lower() not in keys:
            global_lines.append(line)
    for key,val in changes.items():
        if not re.fullmatch(r'[A-Za-z][A-Za-z0-9]+',key) or not re.fullmatch(r'[A-Za-z0-9_.@ -]+',val):
            raise PolicyError('недопустимое значение SSH')
    prefix=''.join(f'{k} {v}\n' for k,v in changes.items())
    return prefix+''.join(global_lines+lines[first:])


def su_read(text):
    lines=text.splitlines()
    exact=[i for i,l in enumerate(lines) if re.fullmatch(r'\s*auth\s+required\s+pam_wheel[.]so\s+use_uid\s*',l)]
    if len(exact)!=1: return False
    for l in lines[:exact[0]]:
        l=l.strip()
        if not l or l.startswith('#'): continue
        # pam_rootok is the intended exception for already privileged root.
        if l.startswith('@include') or l.startswith('auth') and not re.fullmatch(r'auth\s+sufficient\s+pam_rootok[.]so(?:\s+.*)?',l): return False
    return True


def su_transform(text):
    if su_read(text): return text
    lines=text.splitlines(keepends=True)
    if any(re.match(r'^\s*auth\s+.*pam_wheel[.]so',l) for l in lines):
        raise PolicyError('существующая нестандартная строка pam_wheel; требуется ручная проверка')
    root=[i for i,l in enumerate(lines) if re.match(r'^\s*auth\s+sufficient\s+pam_rootok[.]so(?:\s|$)',l)]
    include=[i for i,l in enumerate(lines) if re.match(r'^\s*@include\s+common-auth(?:\s|$)',l)]
    if len(root)!=1 or len(include)!=1 or root[0]>=include[0]:
        raise PolicyError('неподдерживаемая структура /etc/pam.d/su')
    lines.insert(root[0]+1,'auth required pam_wheel.so use_uid\n')
    result=''.join(lines)
    if not su_read(result): raise PolicyError('строка pam_wheel не защищает порядок аутентификации')
    return result


def shell_block_transform(text, kind):
    blocks={
        'umask':'umask 077',
        'tmout':'declare -r TMOUT=300\nexport TMOUT',
    }
    if kind not in blocks: raise PolicyError('неизвестный блок')
    begin='# BEGIN ASTRA-HARDENING '+kind.upper()
    end='# END ASTRA-HARDENING '+kind.upper()
    old=text
    if old.count(begin)!=old.count(end) or old.count(begin)>1: raise PolicyError('неоднозначный управляемый блок')
    old=re.sub(re.escape(begin)+r'\n.*?'+re.escape(end)+r'(?:\n|$)','',old,flags=re.S)
    if kind=='umask' and re.search(r'(?m)^\s*umask\s+(?!0?077(?:\s|$))',old):
        raise PolicyError('конфликтующий umask: ручная проверка ветвей профиля')
    if kind=='tmout' and re.search(r'(?m)^[^#\n]*\bTMOUT\s*=',old):
        raise PolicyError('конфликтующая настройка TMOUT')
    return old.rstrip('\n')+'\n'+begin+'\n'+blocks[kind]+'\n'+end+'\n'


def limits_transform(text):
    matches=[l for l in text.splitlines() if not l.lstrip().startswith('#') and re.search(r'\bmaxlogins\b',l)]
    if matches and matches!=['* hard maxlogins 1']:
        raise PolicyError('существующая политика maxlogins требует согласования')
    if matches: return text
    return text.rstrip('\n')+'\n* hard maxlogins 1\n'


def ssh_effective_value(output,key):
    found=[]
    for line in output.splitlines():
        parts=line.split(None,1)
        if len(parts)==2 and parts[0].lower()==key.lower(): found.append(parts[1].strip())
    if key.lower()=='allowusers': return ' '.join(sorted(' '.join(found).split())) if found else 'absent'
    return ' '.join(found) if found else 'absent'


def ssh_apply_file(path,text,client,changes,binary):
    new=ssh_transform(text,changes,client)
    def validate(tmp):
        if client:
            out=subprocess.run([binary,'-G','-F',str(tmp),'localhost'],capture_output=True,text=True,check=True).stdout
        else:
            subprocess.run([binary,'-t','-f',str(tmp)],check=True)
            out=subprocess.run([binary,'-T','-f',str(tmp)],capture_output=True,text=True,check=True).stdout
        for key,val in changes.items():
            target=' '.join(sorted(val.split())) if key.lower()=='allowusers' else val
            if ssh_effective_value(out,key)!=target:
                raise PolicyError('Include/Match/Host или повтор переопределяет '+key)
    atomic_text(path,new,validate)


def grub_transform(text, token):
    if not re.fullmatch(r'[A-Za-z0-9_.-]+(?:=[A-Za-z0-9_.,-]+)?',token):
        raise PolicyError('недопустимый параметр GRUB')
    key=token.split('=',1)[0]
    lines=text.splitlines(keepends=True)
    hits=[i for i,l in enumerate(lines) if re.match(r'^\s*GRUB_CMDLINE_LINUX_DEFAULT\s*=',l)]
    if len(hits)>1: raise PolicyError('повтор GRUB_CMDLINE_LINUX_DEFAULT')
    cur=[]
    if hits:
        m=re.fullmatch(r'\s*GRUB_CMDLINE_LINUX_DEFAULT\s*=\s*["\']([^"\'\n]*)["\']\s*',lines[hits[0]])
        if not m or re.search(r'[$`\\]',m[1]): raise PolicyError('сложная конфигурация GRUB')
        cur=m[1].split()
    if any(not re.fullmatch(r'[A-Za-z0-9_.:,/=-]+',t) for t in cur): raise PolicyError('сложный параметр GRUB')
    cur=[t for t in cur if t.split('=',1)[0]!=key]+[token]
    line='GRUB_CMDLINE_LINUX_DEFAULT="'+' '.join(cur)+'"\n'
    if hits: lines[hits[0]]=line
    else: lines.append(('\n' if text and not text.endswith('\n') else '')+line)
    return ''.join(lines)



def grub_var_transform(text, key, value):
    """Safely edit the one supported scalar in /etc/default/grub.

    This file is sourced as shell code by grub-mkconfig. Generic key/value
    writers that emit `KEY = value` create an invalid shell assignment.
    Keep this operation deliberately narrow until other GRUB variables have
    explicit policy and validation rules.
    """
    if key != 'GRUB_DISABLE_RECOVERY' or value not in ('true', 'false'):
        raise PolicyError('неподдерживаемая переменная/значение GRUB')
    lines = text.splitlines(keepends=True)
    pattern = re.compile(r'^[ \t]*' + re.escape(key) + r'[ \t]*=')
    hits = [i for i, line in enumerate(lines) if pattern.match(line)]
    if len(hits) > 1:
        raise PolicyError('повтор ' + key)
    if hits:
        i = hits[0]
        if not re.fullmatch(
            r"[ \t]*" + re.escape(key) +
            r"[ \t]*=[ \t]*([\"']?)(?:true|false)\1[ \t]*(?:#[^\n]*)?(?:\n)?",
            lines[i],
        ):
            raise PolicyError('сложное выражение ' + key + '; требуется ручная проверка')
        lines[i] = f'{key}={value}\n'
    else:
        if lines and not lines[-1].endswith('\n'):
            lines[-1] += '\n'
        lines.append(f'{key}={value}\n')
    out = ''.join(lines)
    if len(re.findall(r'(?m)^[ \t]*' + re.escape(key) + r'[ \t]*=', out)) != 1:
        raise PolicyError('итоговая конфигурация GRUB неоднозначна')
    return out

def atomic_text(path, text, validate=None):
    """Validate a candidate, then update the existing inode to retain PARSEC labels/xattrs."""
    path=Path(path)
    st=path.lstat()
    if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
        raise PolicyError('файл не является обычным или имеет жёсткие ссылки')
    original=path.read_bytes()
    data=text.encode('utf-8')
    if original == data:
        return
    # Build and validate a disposable candidate, but do not replace the target
    # inode: rename(2) can discard Astra/PARSEC labels attached to that inode.
    fd,name=tempfile.mkstemp(prefix='.'+path.name+'.ahat-',dir=path.parent)
    os.close(fd)
    tmp=Path(name)
    target_fd=None
    try:
        tmp.write_bytes(data)
        os.chmod(tmp, stat.S_IMODE(st.st_mode))
        if validate is not None:
            validate(tmp)
        target_fd=os.open(path, os.O_RDWR | getattr(os, 'O_NOFOLLOW', 0))
        now=os.fstat(target_fd)
        chunks=[]
        while True:
            chunk=os.read(target_fd, 65536)
            if not chunk:
                break
            chunks.append(chunk)
        current=b''.join(chunks)
        if ((now.st_dev,now.st_ino,now.st_mode,now.st_uid,now.st_gid,now.st_mtime_ns) !=
            (st.st_dev,st.st_ino,st.st_mode,st.st_uid,st.st_gid,st.st_mtime_ns) or current != original):
            raise PolicyError('файл изменён параллельно')
        xattrs_before={k:os.getxattr(path,k) for k in os.listxattr(path)}
        try:
            os.ftruncate(target_fd, 0)
            os.lseek(target_fd, 0, os.SEEK_SET)
            view=memoryview(data)
            while view:
                written=os.write(target_fd, view)
                if written <= 0:
                    raise OSError('неполная запись конфигурации')
                view=view[written:]
            os.fsync(target_fd)
            xattrs_after={k:os.getxattr(path,k) for k in os.listxattr(path)}
            if xattrs_after != xattrs_before:
                raise PolicyError('расширенные атрибуты изменились при записи; выполнен откат содержимого')
        except Exception:
            # Keep the original inode and restore the old bytes on any write/label error.
            os.ftruncate(target_fd, 0)
            os.lseek(target_fd, 0, os.SEEK_SET)
            view=memoryview(original)
            while view:
                written=os.write(target_fd, view)
                if written <= 0:
                    raise OSError('не удалось восстановить исходное содержимое')
                view=view[written:]
            os.fsync(target_fd)
            raise
    finally:
        if target_fd is not None:
            os.close(target_fd)
        tmp.unlink(missing_ok=True)


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('action',choices=['history-read','history-apply','history-plan','quality-read','quality-apply','quality-plan','lockout-read','lockout-apply','lockout-plan','kv-read','kv-apply','ssh-render','ssh-apply','grub-apply','grub-var-apply','su-read','su-apply','shell-block','limits-apply','faildelay-apply','afick-paths-apply','fstab-passno-apply','fstab-vartmp-apply'])
    p.add_argument('file',type=Path)
    p.add_argument('args',nargs='*')
    a=p.parse_args()
    try:
        data=a.file.read_text(encoding='utf-8')
        if a.action.startswith('history'):
            depth=int(a.args[0]) if a.args else 4
            if a.action.endswith('read'):
                ok,actual=history_read(data,depth); print(('ok: ' if ok else 'mismatch: ')+actual)
            elif a.action.endswith('plan'): history_transform(data,depth); print('ok')
            else: atomic_text(a.file,history_transform(data,depth))
        elif a.action.startswith('quality'):
            if a.action.endswith('read'):
                ok,actual=quality_read(data); print(('ok: ' if ok else 'mismatch: ')+actual)
            elif a.action.endswith('plan'): quality_transform(data); print('ok')
            else: atomic_text(a.file,quality_transform(data))
        elif a.action=='lockout-read':
            ok,actual=lockout_read(data,a.args[0]); print(('ok: ' if ok else 'mismatch: ')+actual)
        elif a.action in ('lockout-plan','lockout-apply'):
            if a.args and a.args != ['yes'] and a.args != ['no']:
                raise PolicyError('недопустимое разрешение изменения индивидуальной политики')
            new=lockout_transform(data,allow_global=(a.args==['yes']))
            if a.action.endswith('plan'): print('ok')
            else: atomic_text(a.file,new)
        elif a.action=='kv-read': print(kv_read(data,a.args[0]))
        elif a.action=='kv-apply': atomic_text(a.file,kv_transform(data,dict(v.split('=',1) for v in a.args)))
        elif a.action=='ssh-render': print(ssh_transform(data,dict(v.split('=',1) for v in a.args)),end='')
        elif a.action=='ssh-apply': ssh_apply_file(a.file,data,a.args[0]=='client',dict(v.split('=',1) for v in a.args[2:]),a.args[1])
        elif a.action=='grub-apply': atomic_text(a.file,grub_transform(data,a.args[0]))
        elif a.action=='grub-var-apply':
            if len(a.args) != 1: raise PolicyError('ожидался ровно один параметр KEY=value')
            key, sep, value = a.args[0].partition('=')
            if not sep: raise PolicyError('ожидался параметр KEY=value')
            atomic_text(a.file,grub_var_transform(data,key,value),lambda p: subprocess.run(['bash','-n',str(p)],check=True))
        elif a.action=='su-read': print('yes' if su_read(data) else 'no')
        elif a.action=='su-apply': atomic_text(a.file,su_transform(data))
        elif a.action=='shell-block': atomic_text(a.file,shell_block_transform(data,a.args[0]),lambda p: subprocess.run(['bash','-n',str(p)],check=True))
        elif a.action=='limits-apply': atomic_text(a.file,limits_transform(data))
        elif a.action=='faildelay-apply':
            delay=int(a.args[0]) if a.args else 3000000
            atomic_text(a.file,faildelay_transform(data,delay))
        elif a.action=='afick-paths-apply': atomic_text(a.file,afick_paths_transform(data))
        elif a.action=='fstab-passno-apply':
            atomic_text(a.file,fstab_passno_transform(data),lambda p: subprocess.run(['findmnt','--verify','--tab-file',str(p)],check=True,stdout=subprocess.DEVNULL))
        elif a.action=='fstab-vartmp-apply':
            atomic_text(a.file,fstab_vartmp_transform(data),lambda p: subprocess.run(['findmnt','--verify','--tab-file',str(p)],check=True,stdout=subprocess.DEVNULL))
    except (OSError,ValueError,subprocess.CalledProcessError) as e:
        p.exit(1,f'policy_edit: {e}\n')

if __name__=='__main__': main()
