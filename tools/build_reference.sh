#!/bin/sh
# Compile the dexlib2 reference harness used by tests/test_reference.py.
#
# The harness source is tracked at tools/reference/RefDump.java; the dexlib2
# jars and the compiled classes are NOT tracked (reference/ is gitignored), so
# this script fetches/builds them on demand:
#
#   * locally the vendored jars under reference/javaref are reused as-is
#   * in CI (or any fresh checkout) the jars are downloaded from Maven Central
#
# This runs once per checkout. It is never part of the test loop itself.
set -eu

root=$(cd "$(dirname "$0")/.." && pwd)
harness="$root/reference/javaref"
classes="$harness/classes"
source_file="$root/tools/reference/RefDump.java"
libs="$harness/lib"

if ! command -v javac >/dev/null 2>&1; then
    echo "error: javac not found; install a JDK to build the reference harness" >&2
    exit 1
fi

[ -f "$source_file" ] || { echo "error: missing $source_file" >&2; exit 1; }

maven_get() {
    # maven_get <url> <destination>
    if [ -s "$2" ]; then
        return 0
    fi
    echo "fetching $(basename "$2")"
    attempt=1
    while [ "$attempt" -le 5 ]; do
        if command -v curl >/dev/null 2>&1; then
            # Maven Central throttles bursts of CI traffic with plain 403s, so
            # retry rather than failing the release on a transient response.
            if curl -fsSL --retry 3 --retry-delay 2 --retry-all-errors "$1" -o "$2"; then
                return 0
            fi
        elif command -v wget >/dev/null 2>&1; then
            if wget -q --tries=3 --waitretry=2 "$1" -O "$2"; then
                return 0
            fi
        else
            echo "error: neither curl nor wget is available" >&2
            return 1
        fi
        echo "attempt $attempt failed for $(basename "$2"); retrying" >&2
        attempt=$((attempt + 1))
        sleep $((attempt * 2))
    done
    echo "error: could not download $1" >&2
    echo "hint: commit the jar under tools/reference/lib/ to make the build hermetic" >&2
    return 1
}

mkdir -p "$classes" "$libs"

# dexlib2 itself. tools/reference/dexlib2-master.jar is committed on purpose:
# CI must compile against the exact same library the parity assertions were
# validated against, otherwise a different dexlib2 release could change the
# dump format and fail the comparison for no real reason.
#
# The jar is copied INTO the harness directory because tests/support.py builds
# the runtime classpath from there; leaving it in tools/ would compile fine but
# fail at runtime with NoClassDefFoundError.
committed_jar="$root/tools/reference/dexlib2-master.jar"
dexlib2_jar="$harness/google-dexlib2-master.jar"
if [ -s "$committed_jar" ]; then
    cp "$committed_jar" "$dexlib2_jar"
elif [ ! -s "$dexlib2_jar" ]; then
    maven_get \
        "https://repo1.maven.org/maven2/com/android/tools/smali/smali-dexlib2/3.0.9/smali-dexlib2-3.0.9.jar" \
        "$dexlib2_jar"
fi

maven_get "https://repo1.maven.org/maven2/com/google/guava/guava/33.0.0-jre/guava-33.0.0-jre.jar" \
    "$libs/guava-33.0.0-jre.jar"
maven_get "https://repo1.maven.org/maven2/com/google/guava/failureaccess/1.0.2/failureaccess-1.0.2.jar" \
    "$libs/failureaccess-1.0.2.jar"
maven_get "https://repo1.maven.org/maven2/com/google/code/findbugs/jsr305/3.0.2/jsr305-3.0.2.jar" \
    "$libs/jsr305-3.0.2.jar"

classpath=""
for jar in "$dexlib2_jar" "$libs"/*.jar; do
    [ -s "$jar" ] || continue
    classpath="${classpath:+$classpath:}$jar"
done

[ -n "$classpath" ] || { echo "error: no dexlib2 jars available" >&2; exit 1; }

javac -nowarn -cp "$classpath" -d "$classes" "$source_file"
echo "built $classes/RefDump.class"
