#!/usr/bin/env bash

src="arp.cpp"

g++ -Wall -Wextra -o bin/main "$src" -lpcap