#!/usr/bin/env bash

src="main.cpp"

case "$1" in
    'capture') src="main.cpp" ;;
    'scanner') src="arp.cpp" ;;
    "" ) ;;
    *) echo "Usage: $0 [capture|scanner]"; exit 1 ;;
esac

g++ -Wall -Wextra -o bin/main "$src" -lpcap
./bin/main