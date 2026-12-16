#!/bin/sh
# SBOM for a wolfMQTT build that is not the Autotools or top-level CMake
# library target. Those two builds use `make sbom` and
# `cmake --build <dir> --target sbom`.
#
# Usage:
#   scripts/sbom-port.sh zephyr --compdb <west-build>/compile_commands.json
#   scripts/sbom-port.sh compdb <build>/compile_commands.json
#   scripts/sbom-port.sh visual-studio
#   scripts/sbom-port.sh arduino --options-h <build>/wolfmqtt/options.h
#
# compdb is the route for ESP-IDF, QNX, Microchip Harmony, and STM32Cube.
# Pass extra frontend flags after the mode. --cdx-out and --spdx-out
# override the default file names in the current directory.

set -e

# A frontend imports included_sources.py from tools/sbom/frontends.
# That import writes __pycache__ beside the vendored copy. The Zephyr
# loader also sets sys.dont_write_bytecode before its own import.
export PYTHONDONTWRITEBYTECODE=1

ROOT=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
MODE=${1:-}
if [ -n "$MODE" ]; then
    shift
fi

DRIVER="$ROOT/tools/sbom/sbom-driver"
ZEPHYR="$ROOT/tools/sbom/frontends/zephyr_sbom.py"
COMPDB="$ROOT/tools/sbom/frontends/compdb_sbom.py"
VERSION_FILE="$ROOT/wolfmqtt/version.h"
LICENSE="$ROOT/LICENSE"

usage() {
    echo "Usage: $0 zephyr|compdb|visual-studio|arduino [frontend flags]" >&2
    exit 1
}

need_file() {
    if [ ! -f "$1" ]; then
        echo "ERROR: $1 is missing. Vendor tools/sbom from wolfssl-compliance-tooling." >&2
        exit 1
    fi
}

need_file "$DRIVER"

# Read a literal #define from a flat header. A generated options.h is already
# expanded, so the literal is the configured value.
header_defines() {
    grep -E -q "^[[:space:]]*#define[[:space:]]+$2([[:space:]]|\$)" "$1"
}

header_enables_tls() {
    header_defines "$1" ENABLE_MQTT_TLS
}

# The caller can pass --hostcc, or set HOSTCC. The stock default is cc.
# The last --hostcc wins, which is what the driver's argparse does.
resolve_hostcc() {
    hostcc=${HOSTCC:-cc}
    prev=""
    for arg in "$@"; do
        if [ "$prev" = "--hostcc" ]; then
            hostcc=$arg
            prev=""
            continue
        fi
        case "$arg" in
            --hostcc=*)
                hostcc=${arg#--hostcc=}
                ;;
        esac
        prev=$arg
    done
    printf '%s\n' "$hostcc"
}

case "$MODE" in
zephyr)
    need_file "$ZEPHYR"
    # The Zephyr module compiles its sources into the application
    # (target_sources(app ...)). The frontend selects that target.
    # The caller passes --compdb <west-build>/compile_commands.json.
    #
    # zephyr_sbom.py records a source inventory until it receives
    # --user-settings or --options-h. When the compile command names a
    # wolfMQTT settings header, pass --user-settings so the host compiler
    # expands that header together with the -D flags. Otherwise copy the
    # -D macros into a flat header.
    state=$(mktemp)
    optfile=""
    trap 'rm -f "$state"; if [ -n "$optfile" ]; then rm -f "$optfile"; fi' EXIT INT TERM HUP
    set +e
    python3 - "$ZEPHYR" "$ROOT" "$state" "$@" <<'PY'
import importlib.util
import os
import sys

zephyr_path, root, state, *args = sys.argv[1:]
compdb = None
caller_cfg = False
caller_kind = ""
caller_header = ""
it = iter(args)
for arg in it:
    if arg in ("--options-h", "--user-settings"):
        caller_cfg = True
        caller_kind = arg
        caller_header = next(it, "") or ""
    elif arg.startswith("--options-h=") or arg.startswith("--user-settings="):
        caller_cfg = True
        caller_kind, caller_header = arg.split("=", 1)
    elif arg == "--compdb":
        compdb = next(it, None)
    elif arg.startswith("--compdb="):
        compdb = arg.split("=", 1)[1]

def write(mode, path, dep):
    with open(state, "w", encoding="utf-8") as out:
        out.write("%s\n%s\n%s\n" % (mode, path, dep))

if not compdb:
    write("missing", "", "no")
    sys.exit(2)

sys.dont_write_bytecode = True
spec = importlib.util.spec_from_file_location("zephyr_sbom", zephyr_path)
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
try:
    entries, _outside = mod.compdb_entries(
        compdb, root, mod.module_name(root), "app")
    flags = mod._defines(entries)
except mod.ParseError as exc:
    sys.stderr.write("ERROR: %s\n" % exc)
    sys.exit(1)

def flag_on(tokens, name):
    on = False
    i = 0
    while i < len(tokens):
        tok = tokens[i]
        if tok in ("-D", "-U") and i + 1 < len(tokens):
            got = tokens[i + 1].split("=", 1)[0]
            if got == name:
                on = tok == "-D"
            i += 2
            continue
        if tok.startswith("-D") and tok[2:].split("=", 1)[0] == name:
            on = True
        elif tok == "-U" + name:
            on = False
        i += 1
    return on

def read_text(path):
    try:
        return open(path, encoding="utf-8", errors="replace").read()
    except OSError:
        return ""

def define_value(text, name):
    for raw in text.splitlines():
        line = raw.split("/*", 1)[0].split("//", 1)[0].strip()
        parts = line.split()
        if len(parts) >= 2 and parts[0] == "#define" and parts[1] == name:
            return parts[2] if len(parts) >= 3 else ""
    return None

def macro_on(text, name):
    val = define_value(text, name)
    if val is None:
        return False
    return val.strip().strip('"') not in ("0", "n")

def quoted_define(text, name):
    val = define_value(text, name)
    if not val:
        return ""
    val = val.strip()
    if len(val) >= 2 and val[0] == '"' and val.endswith('"'):
        return val[1:-1]
    return ""

def pulls_zephyr(path):
    text = read_text(path)
    return "#include <zephyr/" in text or '#include "zephyr/' in text

def resolve(directory, path):
    if os.path.isabs(path):
        return path
    return os.path.join(directory or root, path)

def mqtt_settings(path):
    base = os.path.basename(path)
    if base == "wolfSSL.I-CUBE-wolfMQTT_conf.h":
        return True
    if base != "user_settings.h":
        return False
    if "mqtt" in path.lower():
        return True
    try:
        text = open(path, encoding="utf-8", errors="replace").read()
    except OSError:
        return False
    return "WOLFMQTT" in text or "ENABLE_MQTT" in text

settings = ""
header_tls = False
header_curl = False
includes = []

def note_header(path, accept):
    global settings
    if not os.path.isfile(path):
        return
    # A Zephyr sample settings header includes zephyr/net/socket_select.h.
    # The host compiler cannot preprocess that file, so it stays out of
    # --user-settings. CONFIG_WOLFMQTT_TLS from autoconf.h still selects
    # the wolfSSL dependency. A text search of #define is not used: a
    # define under an inactive #if would claim wolfSSL.
    if pulls_zephyr(path) or settings or not accept:
        return
    settings = os.path.abspath(path)

def hostcc_from(argv):
    hostcc = os.environ.get("HOSTCC", "cc")
    i = 0
    while i < len(argv):
        arg = argv[i]
        if arg == "--hostcc" and i + 1 < len(argv):
            hostcc = argv[i + 1]
            i += 2
            continue
        if arg.startswith("--hostcc="):
            hostcc = arg.split("=", 1)[1]
        i += 1
    return hostcc

def dump_on(macros, name):
    line = macros.get(name, "")
    parts = line.split()
    if len(parts) < 2 or parts[0] != "#define" or parts[1] != name:
        return False
    val = parts[2] if len(parts) >= 3 else ""
    return val.strip().strip('"') not in ("0", "n")

if not caller_cfg:
    includes = []
    forced = []
    try:
        for _src, entry in entries:
            directory = entry.get("directory") or root
            for opt, arg in mod._options(entry):
                if not arg:
                    continue
                path = resolve(directory, arg)
                if opt == "-I":
                    includes.append(path)
                elif opt in ("-include", "-imacros") and os.path.isfile(path):
                    forced.append(path)
    except mod.ParseError as exc:
        sys.stderr.write("ERROR: %s\n" % exc)
        sys.exit(1)
    for path in forced:
        text = read_text(path)
        if macro_on(text, "CONFIG_WOLFMQTT_TLS"):
            header_tls = True
        if macro_on(text, "ENABLE_MQTT_CURL"):
            header_curl = True
        rel = quoted_define(text, "CONFIG_WOLFMQTT_SETTINGS_FILE")
        if rel:
            candidates = [os.path.join(inc, rel) for inc in includes]
            candidates.append(os.path.join(root, "zephyr", rel))
            candidates.append(os.path.join(root, rel))
            for cand in candidates:
                if os.path.isfile(cand):
                    note_header(cand, mqtt_settings(cand))
                    break
        note_header(path, mqtt_settings(path))
    if not settings:
        seen = set()
        for inc in includes:
            if inc in seen or inc.startswith(("/usr", "/Library", "/Applications")):
                continue
            seen.add(inc)
            for base in ("user_settings.h", "wolfSSL.I-CUBE-wolfMQTT_conf.h"):
                note_header(os.path.join(inc, base), mqtt_settings(os.path.join(inc, base)))
                if settings:
                    break

if caller_kind == "--options-h":
    # The generator records only this header. The wolfSSL dependency
    # follows the header, so a -D on the compile line adds nothing the
    # header lacks.
    text = read_text(caller_header)
    tls = (macro_on(text, "ENABLE_MQTT_TLS")
           or macro_on(text, "CONFIG_WOLFMQTT_TLS"))
    curl = macro_on(text, "ENABLE_MQTT_CURL")
    dep = "yes" if tls and not curl else "no"
    write("caller", "", dep)
    sys.exit(0)

if caller_header:
    note_header(caller_header, True)

# A header this host can preprocess. The dependency follows that dump,
# together with the -D flags, so an inactive #if does not count and a
# -DENABLE_MQTT_TLS on the compile line still counts.
if settings:
    cc_flags = []
    for inc in includes:
        if inc.startswith(("/usr", "/Library", "/Applications")):
            continue
        cc_flags += ["-I", inc]
    header_dir = os.path.dirname(settings)
    if header_dir and not header_dir.startswith(
            ("/usr", "/Library", "/Applications")):
        cc_flags += ["-I", header_dir]
    cc_flags += flags
    cc_flags += ["-include", settings]
    try:
        macros = mod._dump_macros(hostcc_from(args), cc_flags, root)
    except mod.ParseError as exc:
        sys.stderr.write("ERROR: %s\n" % exc)
        sys.exit(1)
    if dump_on(macros, "ENABLE_MQTT_TLS"):
        header_tls = True
    if dump_on(macros, "ENABLE_MQTT_CURL"):
        header_curl = True

tls = flag_on(flags, "ENABLE_MQTT_TLS") or header_tls
curl = flag_on(flags, "ENABLE_MQTT_CURL") or header_curl
dep = "yes" if tls and not curl else "no"

if caller_cfg:
    write("caller", "", dep)
elif settings:
    write("user", settings, dep)
else:
    lines = ["/* wolfMQTT Zephyr macros from the compile commands */", ""]
    i = 0
    while i < len(flags):
        if flags[i] == "-D" and i + 1 < len(flags):
            token = flags[i + 1]
            name, sep, val = token.partition("=")
            if not sep:
                val = "1"
            lines.append("#undef %s" % name)
            lines.append("#define %s %s" % (name, val))
            lines.append("")
            i += 2
        else:
            i += 1
    # CONFIG_WOLFMQTT_TLS and a nested settings header are not -D flags.
    # A Zephyr settings header is not preprocessed here, so record the
    # macros that scan already proved.
    written = "\n".join(lines)
    if tls and "#define ENABLE_MQTT_TLS" not in written:
        lines.append("#undef ENABLE_MQTT_TLS")
        lines.append("#define ENABLE_MQTT_TLS 1")
        lines.append("")
    if curl and "#define ENABLE_MQTT_CURL" not in written:
        lines.append("#undef ENABLE_MQTT_CURL")
        lines.append("#define ENABLE_MQTT_CURL 1")
        lines.append("")
    optfile = state + ".h"
    with open(optfile, "w", encoding="utf-8") as out:
        out.write("\n".join(lines) + "\n")
    write("options", optfile, dep)
PY
    rc=$?
    set -e
    if [ "$rc" -ne 0 ]; then
        exit "$rc"
    fi
    mode=$(sed -n '1p' "$state")
    path=$(sed -n '2p' "$state")
    dep=$(sed -n '3p' "$state")
    rm -f "$state"
    if [ "$mode" = options ]; then
        optfile=$path
        set -- --options-h "$optfile" "$@"
    elif [ "$mode" = user ]; then
        set -- --user-settings "$path" --hostcc "$(resolve_hostcc "$@")" "$@"
    fi
    set -- --dep-wolfssl "$dep" "$@"
    python3 "$ZEPHYR" \
        --root "$ROOT" \
        --target app \
        --name wolfmqtt \
        --version-file "$VERSION_FILE" \
        --version-macro LIBWOLFMQTT_VERSION_STRING \
        --license-file "$LICENSE" \
        --license-override GPL-3.0-or-later \
        --supplier "wolfSSL Inc." \
        "$@"
    status=$?
    if [ -n "$optfile" ]; then
        rm -f "$optfile"
    fi
    exit "$status"
    ;;
compdb)
    need_file "$COMPDB"
    # Keep the wolfMQTT library sources. Drop examples and the application.
    # When the compile command names a wolfMQTT settings header, pass
    # --settings-h so the host compiler expands the macros that header
    # derives. -I and -isystem from those commands are forwarded in the
    # order the compile command lists them, so a header such as
    # sdkconfig.h resolves. The wolfSSL dependency comes from that same
    # preprocessor output. A flat --options-h supplies the dependency
    # on its own.
    prefix=$(python3 -c 'import re, sys; print(re.escape(sys.argv[1]))' "$ROOT")
    set -- --include "^${prefix}"'/src/mqtt_[^/]+\.c$' "$@"
    state=$(mktemp)
    incs=""
    trap 'rm -f "$state"; if [ -n "$incs" ]; then rm -f "$incs"; fi' EXIT INT TERM HUP
    python3 - "$state" "$ROOT" "$@" <<'PY'
import json
import os
import re
import shlex
import subprocess
import sys

state, root, *args = sys.argv[1:]

def write(dep, settings, includes):
    with open(state, "w", encoding="utf-8") as out:
        out.write("%s\n%s\n" % (dep, settings))
        for inc in includes:
            out.write(inc + "\n")

def flag_values(name):
    vals = []
    i = 0
    while i < len(args):
        arg = args[i]
        if arg == name and i + 1 < len(args):
            vals.append(args[i + 1])
            i += 2
            continue
        if arg.startswith(name + "="):
            vals.append(arg.split("=", 1)[1])
        i += 1
    return vals

def has_flag(name):
    return bool(flag_values(name))

compdb = None
i = 0
while i < len(args):
    arg = args[i]
    if arg == "--compdb" and i + 1 < len(args):
        compdb = args[i + 1]
        break
    if arg.startswith("--compdb="):
        compdb = arg.split("=", 1)[1]
        break
    if arg.startswith("--"):
        i += 2 if "=" not in arg else 1
        continue
    compdb = arg
    break

if not compdb or not os.path.isfile(compdb):
    sys.stderr.write(
        "ERROR: compdb mode requires the path of a compile_commands.json file.\n")
    sys.exit(1)

caller_kind = ""
caller_header = ""
ci = 0
while ci < len(args):
    arg = args[ci]
    if arg in ("--options-h", "--settings-h") and ci + 1 < len(args):
        caller_kind = arg
        caller_header = args[ci + 1]
        ci += 2
        continue
    if arg.startswith("--options-h=") or arg.startswith("--settings-h="):
        caller_kind, caller_header = arg.split("=", 1)
    ci += 1
if caller_header and not os.path.isfile(caller_header):
    sys.stderr.write("ERROR: configuration header %s is missing.\n" % caller_header)
    sys.exit(1)

if has_flag("--dep-wolfssl"):
    dep = "keep"
else:
    dep = "no"
settings = ""

def mqtt_settings(path):
    base = os.path.basename(path)
    if base == "wolfSSL.I-CUBE-wolfMQTT_conf.h":
        return True
    if base != "user_settings.h":
        return False
    if "mqtt" in path.lower():
        return True
    try:
        text = open(path, encoding="utf-8", errors="replace").read()
    except OSError:
        return False
    return "WOLFMQTT" in text or "ENABLE_MQTT" in text

def macro_on(text, name):
    for raw in text.splitlines():
        line = raw.split("/*", 1)[0].split("//", 1)[0].strip()
        parts = line.split()
        if len(parts) >= 2 and parts[0] == "#define" and parts[1] == name:
            val = parts[2] if len(parts) >= 3 else ""
            return val.strip().strip('"') not in ("0", "n")
    return False

def hostcc_from(argv):
    hostcc = os.environ.get("HOSTCC", "cc")
    i = 0
    while i < len(argv):
        arg = argv[i]
        if arg == "--hostcc" and i + 1 < len(argv):
            hostcc = argv[i + 1]
            i += 2
            continue
        if arg.startswith("--hostcc="):
            hostcc = arg.split("=", 1)[1]
        i += 1
    return hostcc

def preprocess(hostcc, includes, defines, header):
    # Same shape as sbom-driver.py capture_macros: -I paths, then -D
    # flags, then -include of the settings header.
    cmd = [hostcc, "-dM", "-E", "-DWOLFSSL_USER_SETTINGS"]
    for inc in includes:
        cmd += ["-I", inc]
    cmd.extend(defines)
    if header:
        cmd += ["-include", header]
    cmd += ["-x", "c", os.devnull]
    try:
        res = subprocess.run(cmd, capture_output=True, text=True, check=True)
    except OSError:
        sys.stderr.write(
            "ERROR: '%s -dM -E' failed. Pass --hostcc or set HOSTCC.\n" % hostcc)
        sys.exit(1)
    except subprocess.CalledProcessError as exc:
        detail = (exc.stderr or "").strip()
        sys.stderr.write(
            "ERROR: '%s -dM -E' failed while reading the wolfMQTT "
            "configuration.\n%s\n" % (hostcc, detail))
        sys.exit(1)
    return res.stdout

def add_inc(path, dest):
    if not path or path in dest:
        return
    if path.startswith(("/usr", "/Library", "/Applications")):
        return
    dest.append(path)

# The frontend keeps a source when any --include matches and no --exclude
# matches, inside --root. This mode always passes one include for the
# library sources. An application entry must not choose the dependency.
include_res = [re.compile(p) for p in flag_values("--include")]
exclude_res = [re.compile(p) for p in flag_values("--exclude")]
root_abs = os.path.realpath(root)

def selected(entry):
    fpath = entry.get("file") or ""
    directory = entry.get("directory") or root
    if not os.path.isabs(fpath):
        fpath = os.path.join(directory, fpath)
    fpath = os.path.normpath(fpath)
    real = os.path.realpath(fpath)
    try:
        inside = os.path.commonpath([real, root_abs]) == root_abs
    except ValueError:
        inside = False
    if not inside:
        return False
    if not any(pat.search(fpath) for pat in include_res):
        return False
    if any(pat.search(fpath) for pat in exclude_res):
        return False
    return True

def read_text(path):
    try:
        return open(path, encoding="utf-8", errors="replace").read()
    except OSError:
        return ""

db = json.load(open(compdb, encoding="utf-8"))
tls = False
curl = False
include_dirs = []
cc_defs = []
seen_inc = set()
for entry in db:
    if not selected(entry):
        continue
    directory = entry.get("directory") or root
    if entry.get("arguments"):
        tokens = entry["arguments"]
    else:
        tokens = shlex.split(entry.get("command") or "")
    i = 0
    entry_includes = []
    while i < len(tokens):
        tok = tokens[i]
        arg = None
        if tok in ("-I", "-isystem", "-include", "-imacros", "-D", "-U") and i + 1 < len(tokens):
            arg = tokens[i + 1]
            i += 2
        else:
            if tok.startswith("-isystem") and tok != "-isystem":
                arg = tok[len("-isystem"):]
                tok = "-isystem"
            elif tok.startswith("-I") and tok != "-I":
                arg = tok[2:]
                tok = "-I"
            elif tok.startswith("-D"):
                arg = tok[2:]
                tok = "-D"
            elif tok.startswith("-U") and tok != "-U":
                arg = tok[2:]
                tok = "-U"
            i += 1
        if tok == "-D" and arg is not None:
            cc_defs.append("-D" + arg)
            name = arg.split("=", 1)[0]
            if name == "ENABLE_MQTT_TLS":
                tls = True
            elif name == "ENABLE_MQTT_CURL":
                curl = True
        elif tok == "-U" and arg is not None:
            cc_defs.append("-U" + arg)
            if arg == "ENABLE_MQTT_TLS":
                tls = False
            elif arg == "ENABLE_MQTT_CURL":
                curl = False
        elif tok in ("-I", "-isystem") and arg:
            inc = arg if os.path.isabs(arg) else os.path.join(directory, arg)
            inc = os.path.abspath(inc)
            entry_includes.append(inc)
            if inc.startswith(("/usr", "/Library", "/Applications")):
                continue
            if inc not in seen_inc:
                seen_inc.add(inc)
                include_dirs.append(inc)
        elif tok in ("-include", "-imacros") and arg and not settings and not caller_header:
            path = arg if os.path.isabs(arg) else os.path.join(directory, arg)
            if os.path.isfile(path) and mqtt_settings(path):
                settings = os.path.abspath(path)
    if settings or caller_header:
        continue
    for inc in entry_includes:
        if inc.startswith(("/usr", "/Library", "/Applications")):
            continue
        for base in ("user_settings.h", "wolfSSL.I-CUBE-wolfMQTT_conf.h"):
            path = os.path.join(inc, base)
            if os.path.isfile(path) and mqtt_settings(path):
                settings = os.path.abspath(path)
                break
        if settings:
            break

if dep != "keep":
    header = ""
    if caller_kind == "--options-h":
        # The generator records only this header. The wolfSSL dependency
        # follows the header, so a -D the header lacks adds no component.
        text = read_text(caller_header)
        tls = macro_on(text, "ENABLE_MQTT_TLS")
        curl = macro_on(text, "ENABLE_MQTT_CURL")
    elif caller_kind == "--settings-h" or settings:
        header = caller_header if caller_kind == "--settings-h" else settings
        final_incs = []
        for inc in include_dirs:
            add_inc(inc, final_incs)
        add_inc(os.path.dirname(os.path.abspath(header)), final_incs)
        add_inc(os.path.abspath(root), final_incs)
        dumped = preprocess(hostcc_from(args), final_incs, cc_defs, header)
        tls = macro_on(dumped, "ENABLE_MQTT_TLS")
        curl = macro_on(dumped, "ENABLE_MQTT_CURL")
        include_dirs = final_incs
    # ENABLE_MQTT_CURL keeps ENABLE_MQTT_TLS and links libcurl. That
    # configuration references no wolfSSL symbol.
    dep = "yes" if tls and not curl else "no"
if caller_header:
    settings = ""
write(dep, settings, include_dirs)
PY
    dep=$(sed -n '1p' "$state")
    settings=$(sed -n '2p' "$state")
    incs=$(mktemp)
    sed -n '3,$p' "$state" > "$incs"
    rm -f "$state"
    # --include-dir feeds settings-header capture. The frontend rejects it
    # together with --options-h, which is already a flat header.
    forward_inc=yes
    for a in "$@"; do
        case "$a" in
            --options-h|--options-h=*)
                forward_inc=no
                ;;
        esac
    done
    if [ -n "$settings" ]; then
        set -- "$@" --settings-h "$settings"
    fi
    if [ "$forward_inc" = yes ]; then
        while IFS= read -r inc; do
            if [ -n "$inc" ]; then
                set -- "$@" --include-dir "$inc"
            fi
        done < "$incs"
    fi
    rm -f "$incs"
    if [ "$dep" != keep ]; then
        set -- --dep-wolfssl "$dep" "$@"
    fi
    python3 "$COMPDB" \
        --name wolfmqtt \
        --version-file "$VERSION_FILE" \
        --version-macro LIBWOLFMQTT_VERSION_STRING \
        --license-file "$LICENSE" \
        --license-override GPL-3.0-or-later \
        --supplier "wolfSSL Inc." \
        --root "$ROOT" \
        "$@"
    ;;
visual-studio)
    need_file "$DRIVER"
    srcs=$(mktemp)
    probe=$(mktemp)
    trap 'rm -f "$srcs" "$probe"' EXIT INT TERM HUP
    python3 - "$ROOT" > "$srcs" <<'PY'
import os
import sys
import xml.etree.ElementTree as ET

root = sys.argv[1]
project = ET.parse(os.path.join(root, "wolfmqtt.vcxproj"))
for item in project.findall(".//{*}ClCompile[@Include]"):
    path = item.get("Include").replace("\\", "/")
    if path.endswith(".c"):
        print(os.path.join(root, path))
PY
    # Preprocess wolfmqtt/vs_settings.h with the same compiler the driver
    # uses. -D_WIN32 selects the template. HAVE_CONFIG_H stays unset, so
    # the template body is visible. WOLFMQTT_PROPERTY_CB sits inside
    # #ifdef WOLFMQTT_V5 and is recorded only after the preprocessor runs.
    # A text scan of the template cannot record that macro, so a missing
    # compiler stops here.
    hostcc=$(resolve_hostcc "$@")
    dep=no
    curl=no
    if "$hostcc" -D_WIN32 -dM -E -I"$ROOT" -include "$ROOT/wolfmqtt/vs_settings.h" \
            -x c /dev/null >"$probe" 2>/dev/null; then
        if grep -E -q '^#define ENABLE_MQTT_TLS( |$)' "$probe"; then
            dep=yes
        fi
        if grep -E -q '^#define ENABLE_MQTT_CURL( |$)' "$probe"; then
            curl=yes
        fi
    else
        echo "ERROR: visual-studio mode needs a host compiler that accepts 'cc -dM -E'." >&2
        echo "Pass --hostcc or set HOSTCC." >&2
        exit 1
    fi
    rm -f "$probe"
    if [ "$curl" = yes ]; then
        dep=no
    fi
    "$DRIVER" \
        --name wolfmqtt \
        --version-file "$VERSION_FILE" \
        --version-macro LIBWOLFMQTT_VERSION_STRING \
        --license-file "$LICENSE" \
        --license-override GPL-3.0-or-later \
        --supplier "wolfSSL Inc." \
        --root "$ROOT" \
        --cflags="-D_WIN32" \
        --settings-h "$ROOT/wolfmqtt/vs_settings.h" \
        --include-dir "$ROOT" \
        --srcs-file "$srcs" \
        --dep-wolfssl "$dep" \
        --hostcc "$hostcc" \
        "$@"
    ;;
arduino)
    need_file "$DRIVER"
    # The Arduino build writes wolfmqtt/options.h. options.h.in is the empty
    # Autotools template, so the caller passes the generated header.
    options_h=""
    prev=""
    for a in "$@"; do
        if [ "$prev" = "--options-h" ]; then
            options_h=$a
        fi
        case "$a" in
            --options-h=*)
                options_h=${a#--options-h=}
                ;;
        esac
        prev=$a
    done
    if [ -z "$options_h" ] || [ ! -f "$options_h" ]; then
        echo "ERROR: arduino mode requires --options-h PATH." >&2
        echo "PATH is the wolfmqtt/options.h produced by the Arduino build." >&2
        exit 2
    fi
    dep=no
    if header_enables_tls "$options_h" && \
            ! header_defines "$options_h" ENABLE_MQTT_CURL; then
        dep=yes
    fi
    srcs=$(mktemp)
    trap 'rm -f "$srcs"' EXIT INT TERM HUP
    find "$ROOT/src" -name '*.c' | sort > "$srcs"
    "$DRIVER" \
        --name wolfmqtt \
        --version-file "$VERSION_FILE" \
        --version-macro LIBWOLFMQTT_VERSION_STRING \
        --license-file "$LICENSE" \
        --license-override GPL-3.0-or-later \
        --supplier "wolfSSL Inc." \
        --root "$ROOT" \
        --srcs-file "$srcs" \
        --dep-wolfssl "$dep" \
        "$@"
    ;;
*)
    usage
    ;;
esac
