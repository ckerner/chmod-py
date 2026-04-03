#!/usr/bin/env python3
"""
chmod-safe.py: chmod replacement that uses setfacl to avoid clobbering ACLs,
and also preserves/sets suid/sgid/sticky bits like GNU chmod.

Usage:
  chmod-safe.py [-R] MODE FILE...

Requires: Python 3.8+, getfacl, setfacl, chmod
"""

import sys
import os
import stat
import subprocess
import shlex
import shutil

def eprint(*a, **k): print(*a, file=sys.stderr, **k)

def run(cmd, check=True, capture=False):
    if isinstance(cmd, (list, tuple)):
        args = cmd
    else:
        args = shlex.split(cmd)
    if capture:
        return subprocess.run(args, check=check, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    else:
        return subprocess.run(args, check=check)

def usage():
    eprint("Usage: {} [-R] MODE FILE...".format(sys.argv[0]))
    sys.exit(2)

# --- parse args ---
args = sys.argv[1:]
recurse = False
if not args:
    usage()
if args[0] == '-R':
    recurse = True
    args = args[1:]
if len(args) < 2:
    usage()
mode = args[0]
targets = args[1:]

# --- helpers for ACL and perms ---
def get_class_perms(path):
    """Return dict {'u': 'rwx'|'rw'|..., 'g':..., 'o':...} from getfacl (canonical)."""
    try:
        out = run(['getfacl', '-cp', path], capture=True)
        text = out.stdout
    except subprocess.CalledProcessError:
        return {'u':'', 'g':'', 'o':''}
    res = {'u':'', 'g':'', 'o':''}
    for line in text.splitlines():
        if line.startswith('user::'):
            res['u'] = line.split(':',2)[2].strip()
        elif line.startswith('group::'):
            res['g'] = line.split(':',2)[2].strip()
        elif line.startswith('other::'):
            res['o'] = line.split(':',2)[2].strip()
    return res

def set_basic_acls(path, u=None, g=None, o=None):
    """Use setfacl -m to set user::,group::,other::. None leaves unchanged."""
    mods = []
    if u is not None:
        mods.append('u::' + u)
    if g is not None:
        mods.append('g::' + g)
    if o is not None:
        mods.append('o::' + o)
    if not mods:
        return
    run(['setfacl','-m'] + mods + [path])

def set_default_acls(path, u=None, g=None, o=None):
    mods = []
    if u is not None:
        mods.append('d:u::' + u)
    if g is not None:
        mods.append('d:g::' + g)
    if o is not None:
        mods.append('d:o::' + o)
    if not mods:
        return
    run(['setfacl','-m'] + mods + [path])

def is_dir(path):
    try:
        return os.path.isdir(path)
    except OSError:
        return False

def has_any_exec_bit(path):
    try:
        st = os.lstat(path)
    except OSError:
        return False
    return bool(st.st_mode & (stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH))

def normalize_rwx(s):
    r = 'r' if 'r' in s else ''
    w = 'w' if 'w' in s else ''
    x = 'x' if 'x' in s else ''
    return r + w + x

# --- special bits handling ---
def get_special_bits(path):
    try:
        st = os.lstat(path)
    except OSError:
        return 0
    return st.st_mode & (stat.S_ISUID | stat.S_ISGID | stat.S_ISVTX)

def apply_special_bits(path, special_mask, set_mask):
    """
    Set/clear special bits. special_mask: which bits to affect.
    set_mask: bits to turn on (subset of special_mask).
    """
    try:
        st = os.lstat(path)
    except OSError as e:
        eprint("stat failed:", e)
        return
    cur_mode = stat.S_IMODE(st.st_mode)
    cur_special = st.st_mode & (stat.S_ISUID | stat.S_ISGID | stat.S_ISVTX)
    new_special = (cur_special & ~special_mask) | (set_mask & special_mask)
    new_mode = (cur_mode & ~(stat.S_ISUID | stat.S_ISGID | stat.S_ISVTX)) | new_special
    # Use chmod with octal mode (preserve rwx bits)
    # Format octal without leading '0o'
    run(['chmod', oct(new_mode)[2:], path])

# --- parsing numeric modes (including leading special digit) ---
def is_numeric_mode(m):
    return bool(len(m) in (3,4) and all(ch in '01234567' for ch in m))

def numeric_to_components(m):
    """Return (special, u_rwx, g_rwx, o_rwx)"""
    if len(m) == 4:
        special = int(m[0], 8)
        base = m[1:]
    else:
        special = 0
        base = m
    u = int(base[0], 8)
    g = int(base[1], 8)
    o = int(base[2], 8)
    def bits_to_str(v):
        s = ''
        if v & 4: s += 'r'
        if v & 2: s += 'w'
        if v & 1: s += 'x'
        return s
    return (special, bits_to_str(u), bits_to_str(g), bits_to_str(o))

# --- symbolic parsing ---
import re
def parse_symbolic_clause(clause):
    m = re.match(r'^([ugoa]*)([=+\-])(.+)$', clause)
    if not m:
        raise ValueError("Invalid symbolic clause: " + clause)
    who = m.group(1) or 'a'
    op = m.group(2)
    perms = m.group(3)
    return {'who': who, 'op': op, 'perms': perms}

def apply_symbolic(mode_str, path):
    clauses = mode_str.split(',')
    for clause in clauses:
        info = parse_symbolic_clause(clause)
        perms = info['perms']
        # copy-from (e.g., g=u)
        if info['op'] == '=' and perms in ('u','g','o'):
            classes = get_class_perms(path)
            perms = classes[perms]
        # handle X
        if 'X' in perms:
            if is_dir(path) or has_any_exec_bit(path):
                perms = perms.replace('X','x')
            else:
                perms = perms.replace('X','')
        whos = list(info['who'])
        if 'a' in whos:
            whos = ['u','g','o']
        # apply r/w/x changes per class
        for cls in whos:
            classes = get_class_perms(path)
            cur = classes.get(cls,'')
            new = cur
            if info['op'] == '=':
                new = ''.join(ch for ch in perms if ch in 'rwx')
            else:
                for ch in 'rwx':
                    if ch in perms:
                        if info['op'] == '+':
                            if ch not in new: new += ch
                        else:
                            new = new.replace(ch,'')
            new = normalize_rwx(new)
            if cls == 'u':
                set_basic_acls(path, u=new)
                if is_dir(path) and info['op'] == '=':
                    set_default_acls(path, u=new)
            elif cls == 'g':
                set_basic_acls(path, g=new)
                if is_dir(path) and info['op'] == '=':
                    set_default_acls(path, g=new)
            elif cls == 'o':
                set_basic_acls(path, o=new)
                if is_dir(path) and info['op'] == '=':
                    set_default_acls(path, o=new)
        # handle special bits s/t
        special_mask = 0
        desired_bits = 0
        if 's' in info['perms'] or 't' in info['perms'] or info['op'] == '=':
            # determine which special bits are affected
            if 'u' in whos:
                special_mask |= stat.S_ISUID
            if 'g' in whos:
                special_mask |= stat.S_ISGID
            # sticky applies to "others" context historically; chmod treats 't' with who 'a' or 'o'? We'll affect sticky whenever 'o' or 'a' present.
            if 'o' in whos or 'a' in info['who'] or 'a' in whos:
                special_mask |= stat.S_ISVTX
        if 's' in info['perms']:
            if 'u' in whos:
                desired_bits |= stat.S_ISUID
            if 'g' in whos:
                desired_bits |= stat.S_ISGID
        if 't' in info['perms']:
            desired_bits |= stat.S_ISVTX
        # For '+', we turn on desired bits; for '-', we clear relevant bits; for '=' we set exactly desired (clear others in mask)
        if special_mask:
            if info['op'] == '+':
                apply_special_bits(path, special_mask, desired_bits)
            elif info['op'] == '-':
                apply_special_bits(path, special_mask, 0)
            elif info['op'] == '=':
                apply_special_bits(path, special_mask, desired_bits)

# --- main apply for a single path ---
def apply_mode_to_path(mode, path):
    if is_numeric_mode(mode):
        special, u, g, o = numeric_to_components(mode)
        # set basic ACLs
        set_basic_acls(path, u=u, g=g, o=o)
        if is_dir(path):
            set_default_acls(path, u=u, g=g, o=o)
        # special digit handling
        special_bits = 0
        set_bits = 0
        if special & 4:
            special_bits |= stat.S_ISUID
            set_bits |= stat.S_ISUID
        if special & 2:
            special_bits |= stat.S_ISGID
            set_bits |= stat.S_ISGID
        if special & 1:
            special_bits |= stat.S_ISVTX
            set_bits |= stat.S_ISVTX
        if special_bits:
            apply_special_bits(path, special_bits, set_bits)
    else:
        apply_symbolic(mode, path)

# --- iterate targets (with recursion) ---
def walk_targets(paths, recurse):
    for t in paths:
        if recurse and os.path.isdir(t) and not os.path.islink(t):
            for root, dirs, files in os.walk(t, topdown=True, followlinks=False):
                yield root
                for name in files:
                    yield os.path.join(root, name)
        else:
            yield t

# check required commands
for cmd in ('getfacl','setfacl','chmod'):
    if shutil.which(cmd) is None:
        eprint("Required command not found in PATH:", cmd)
        sys.exit(1)

# process
errors = 0
for p in walk_targets(targets, recurse):
    try:
        apply_mode_to_path(mode, p)
    except Exception as exc:
        eprint("Failed on {}: {}".format(p, exc))
        errors += 1

if errors:
    sys.exit(1)

