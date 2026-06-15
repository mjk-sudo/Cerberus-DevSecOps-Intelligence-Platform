#!/bin/bash
# Builds CerberusScanner.jar (requires Java 17+).
set -e
cd "$(dirname "$0")"
mkdir -p build
javac -d build CerberusScanner.java ScanResult.java rules/RuleRegistry.java
cd build
echo "Main-Class: CerberusScanner" > manifest.txt
jar cfm ../CerberusScanner.jar manifest.txt *.class rules/*.class
cd ..
rm -rf build
echo "Built: $(pwd)/CerberusScanner.jar"
