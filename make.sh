#!/bin/bash

usage() {
    echo "Usage: $0 [options]"
    echo "Options:"
    echo "  -s, --sign <pkcs.pfx>   sign with pkcs.pfx (Kernel Mode pfx)"
    echo "  -c, --clean             clean"
    echo "  -h, --help              show help"
    echo ""
    exit 0
}

name=$(basename "$PWD")

while [[ $# -gt 0 ]]; do
    case "$1" in
        -s|--sign) [ -n "$2" ] && pkcs="$2" && read -rsp "password: " pass && echo -ne '\r' || usage; shift 2;;
        -c|--clean) cargo clean; exit $?;;
        -h|--help) usage; shift 1;;
        *) echo "Unknown parameter: $1"; usage; exit 1;;
    esac
done

set -e
target='x86_64-pc-windows-msvc'
tardir="target/$target/release"

#cargo +nightly xwin build --release --target $target
cargo xwin build --release --target $target
for file in $tardir/$name.dll; do echo "     Created $file $(numfmt --to=iec-i --suffix=B --format="%04.1f" $(stat -c %s $file))"; done

[ -n "$pkcs" ] && {
    rm -f $tardir/$name.{sys,cat,cat.unsigned}
    osslsigncode sign -pkcs12 "$pkcs" -ph -n "$name" -h sha256 -in $tardir/$name.dll -out $tardir/$name.sys -readpass <(echo "$pass") 1>/dev/null #/dev/tty
    for file in $tardir/$name.sys; do echo "     Created $file $(numfmt --to=iec-i --suffix=B --format="%04.1f" $(stat -c %s $file)) (signed)"; done
    
    which catgen 1>/dev/null || { rustc --edition 2021 -O catgen.rs && chmod +x catgen && sudo mv catgen /usr/local/bin/catgen; }

    catgen $name.inf  $tardir/$name.sys $tardir/$name.cat.unsigned
    osslsigncode sign -pkcs12 "$pkcs" -n "$name" -h sha256 -in $tardir/$name.cat.unsigned -out $tardir/$name.cat -readpass <(echo "$pass") 1>/dev/null #/dev/tty
    for file in $tardir/$name.cat; do echo "     Created $file $(numfmt --to=iec-i --suffix=B --format="%04.1f" $(stat -c %s $file)) (signed)"; done
}
