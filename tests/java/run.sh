#!/bin/bash
# Compiles the backend against tiny Gson/Pcap4J *stubs* (no Maven download needed) and runs the tests.
# Requires a JDK (javac) 17+. Uses a simulated network adapter that returns REAL raw frames;
# PostgreSQL is intentionally absent.
set -e
cd "$(dirname "$0")"
OUT=$(mktemp -d)
javac -d "$OUT" $(find stubs ../../backend/src/main/java -name '*.java') ApiTest.java RawPacketParserTest.java
echo "=== Parser unit tests"
java -cp "$OUT" RawPacketParserTest
echo "=== API tests"
HOME_DIR=$(mktemp -d)
java -Duser.home="$HOME_DIR" -cp "$OUT" ApiTest
