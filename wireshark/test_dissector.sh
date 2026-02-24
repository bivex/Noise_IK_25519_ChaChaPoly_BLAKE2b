#!/bin/bash
# Test script for Noise IK Wireshark dissector

set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")"; pwd)"
PROJECT_ROOT="$(dirname "$SCRIPT_DIR")"
BUILD_DIR="$PROJECT_ROOT/build"
DISSECTOR_FILE="$SCRIPT_DIR/noise_ik.lua"
WIRESHARK_PLUGINS="$HOME/Library/Application Support/Wireshark/Plugins"

echo "=== Noise IK Dissector Test ==="
echo ""

# Check if Wireshark is installed
if ! command -v /Applications/Wireshark.app/Contents/MacOS/tshark &> /dev/null; then
    echo "ERROR: Wireshark not found. Install with: brew install wireshark"
    exit 1
fi

TSHARK="/Applications/Wireshark.app/Contents/MacOS/tshark"

# Create plugins directory if it doesn't exist
mkdir -p "$WIRESHARK_PLUGINS"

# Copy dissector to plugins directory
echo "1. Installing dissector to: $WIRESHARK_PLUGINS"
cp "$DISSECTOR_FILE" "$WIRESHARK_PLUGINS/"
echo "   Dissector installed: noise_ik.lua"
echo ""

# Kill any existing servers
echo "2. Cleaning up..."
pkill -9 mesh_server 2>/dev/null || true
pkill -9 mesh_client 2>/dev/null || true
sleep 1
echo "   Done"
echo ""

# Start server
echo "3. Starting mesh_server on port 8000..."
cd "$BUILD_DIR"
./mesh_server 8000 > /tmp/mesh_server.log 2>&1 &
SERVER_PID=$!
echo "   Server PID: $SERVER_PID"
sleep 1
echo ""

# Start capture
echo "4. Starting packet capture on lo0..."
CAPTURE_FILE="/tmp/noise_dissector_test.pcap"
$TSHARK -i lo0 -w "$CAPTURE_FILE" -f "port 8000" >/dev/null 2>&1 &
TSHARK_PID=$!
echo "   Capture PID: $TSHARK_PID"
sleep 1
echo ""

# Run client
echo "5. Running mesh_client..."
./mesh_client 127.0.0.1 8000
echo "   Client completed"
echo ""

# Stop capture
echo "6. Stopping capture..."
sleep 1
kill $TSHARK_PID 2>/dev/null || true
wait $TSHARK_PID 2>/dev/null || true
echo "   Capture saved to: $CAPTURE_FILE"
echo ""

# Analyze with dissector
echo "7. Analyzing packets with Noise IK dissector..."
echo ""
echo "   Frame | Time       | Direction        | Protocol    | Info"
echo "   ------|------------|------------------|-------------|----------------------------------"

$TSHARK -r "$CAPTURE_FILE" -Y "noise_ik or tcp" -T fields \
    -e frame.number \
    -e frame.time_relative \
    -e tcp.srcport \
    -e tcp.dstport \
    -e frame.protocol \
    -e frame.info 2>/dev/null | head -20

echo ""
echo "8. Detailed Noise IK messages:"
echo ""

$TSHARK -r "$CAPTURE_FILE" -Y "noise_ik" -V 2>/dev/null | grep -A 20 "Noise IK Protocol" | head -60

echo ""
echo "=== Test Complete ==="

# Cleanup
kill $SERVER_PID 2>/dev/null || true

echo ""
echo "To open in Wireshark GUI:"
echo "  open -a Wireshark '$CAPTURE_FILE'"
echo ""
echo "The dissector will parse Noise IK protocol messages on ports 7000 and 8000."
