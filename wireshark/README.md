# Wireshark Dissector for Noise_IK Protocol

## Installation

### macOS
```bash
cp wireshark/noise_ik.lua ~/Library/Application\ Support/Wireshark/Plugins/
```

### Linux
```bash
cp wireshark/noise_ik.lua ~/.local/lib/wireshark/plugins/
```

### Windows
```bash
copy wireshark\noise_ik.lua %APPDATA%\Wireshark\plugins\
```

## Usage

### Command Line (tshark)
```bash
# Load dissector and analyze capture
tshark -r capture.pcap -X lua_script:wireshark/noise_ik.lua

# Filter for Noise IK packets only
tshark -r capture.pcap -X lua_script:wireshark/noise_ik.lua -Y "noise_ik"

# Show detailed breakdown
tshark -r capture.pcap -X lua_script:wireshark/noise_ik.lua -V
```

### GUI (Wireshark)
```bash
# Open capture with dissector
open -a Wireshark capture.pcap

# Or load from command line
wireshark -X lua_script:wireshark/noise_ik.lua capture.pcap
```

## Protocol Breakdown

The dissector recognizes four message types based on payload length:

| Type | Length | Name | Description |
|------|--------|------|-------------|
| 1 | 96 | Handshake Init: e, s | Initiator's ephemeral + encrypted static key |
| 2 | 48 | Handshake Response: e, ee, se | Responder's ephemeral + DH results |
| 3 | 45 | Handshake Final: s, es + Data | Final handshake + encrypted payload |
| 4 | 44+ | Transport Data | Encrypted application data |

### Example Output

```
Noise IK Protocol, C→S, Handshake Init: e, s
    Message Length: 96
    Message Type: 1
    Direction: C→S
    Ephemeral Public Key: 77 d3 35 05 8e 9a 25 f6 63 45 9e 8f 52 1f 9b 77 ...
    Poly1305 Auth Tag: e8 f0 4f 53 60 31 e4 36 5e e7 7e 8c 68 2b d6 2f
    Encrypted Static Key: 53 39 32 c5 2e 6a 12 79 49 e8 99 4e eb d3 56 a8 ...
```

## Testing

Run the test script to verify the dissector works with your implementation:

```bash
./wireshark/test_dissector.sh
```

This will:
1. Install the dissector
2. Start mesh_server on port 8000
3. Run mesh_client
4. Capture and analyze the traffic
5. Display the parsed protocol fields
