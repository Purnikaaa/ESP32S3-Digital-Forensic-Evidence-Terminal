# ESP32-S3 Digital Forensic Evidence Export and Reporting Terminal

A compact academic prototype that receives Wi-Fi frame metadata from an ESP32-S3 over USB serial, displays the records in a desktop dashboard, exports evidence datasets, calculates SHA-256 hashes, and creates an investigation summary.

## Project files

- `esp.ino` – ESP32-S3 Arduino firmware for passive Wi-Fi frame metadata monitoring.
- `sniffer.py` – Python/Tkinter desktop capture, export, integrity-check and summary application.
- `requirements.txt` – Python dependency list.
- `exports/` – created automatically for exported evidence files.

## Hardware and software

- ESP32-S3 development board with USB data connection
- Computer running Arduino IDE and Python 3
- USB data cable
- An authorised 2.4 GHz Wi-Fi test environment
- Arduino ESP32 board support package

## Firmware configuration

The firmware uses a fixed 2.4 GHz channel, configured by `TARGET_CHANNEL` near the top of `esp.ino` (default: channel 6). Configure the authorised test access point to the same channel. The firmware enables a promiscuous receive filter for management and data frames. It does not capture control frames or decrypt protected Wi-Fi payloads.

The serial output is newline-delimited JSON at 115200 baud. Each captured record includes a device sequence number, ESP32 uptime, channel, broad frame type, subtype, RSSI, received length and transmitter MAC when the header provides one. The transmitter address is not necessarily the original source/destination endpoint in every 802.11 frame.

## Python setup

Open a terminal in this folder and run:

```bash
python -m pip install -r requirements.txt
python sniffer.py
```

Select the ESP32-S3 COM port (for example, COM6), keep the baud rate at 115200, choose a capture duration, and select **Start Capture**. Use **Stop** to end early. The serial port must not be open in Arduino Serial Monitor at the same time.

## Evidence outputs

Select **Export & Hash** to create:

- Timestamped CSV evidence records
- Timestamped JSON evidence records with session metadata
- A `.sha256` manifest containing hashes for the CSV and JSON files
- A text investigation summary

Select **Verify SHA-256**, then choose a previously exported CSV or JSON file. The application searches saved manifests in the exports folder and compares the computed digest with the stored digest. If no reference manifest exists, the application reports that a hash was computed but integrity cannot be confirmed against a baseline.

## Forensic interpretation and limitations

- This is a frame-metadata acquisition prototype, not a full packet-content analyser.
- Capture coverage is limited to the configured channel and the frame types selected by the firmware filter (management and data).
- Wi-Fi activity on other channels is not collected during a fixed-channel session.
- Protected data payloads are not decrypted or reconstructed.
- A transmitter MAC field should not automatically be described as the original source MAC for all frame/addressing cases.
- The `captured_utc` Python host timestamp records when the serial line was received by the computer. The export can contain multiple capture sessions; the JSON records each session ID and its start time, COM port, baud rate and configured channel. ESP32 uptime is a device-relative time, not a trusted wall-clock timestamp.
- SHA-256 detects changes relative to a trusted saved hash. It does not independently prove device identity, acquisition authenticity, completeness, or legal chain of custody.
- Conduct captures only on networks and devices for which permission has been obtained.

## Demonstration checklist

1. Configure the authorised test router to channel 6 (or change `TARGET_CHANNEL` and re-upload firmware).
2. Upload `esp.ino` to the ESP32-S3.
3. Close Arduino Serial Monitor so the Python application can use the COM port.
4. Run `sniffer.py`, select the board's COM port and capture for a chosen duration.
5. Export CSV/JSON and the SHA-256 manifest.
6. Verify an unchanged exported file, then verify a deliberately modified *copy* to demonstrate mismatch detection.
7. Review the generated investigation summary and explain the stated acquisition limitations.

## Validation status

Python source syntax can be checked with `python -m py_compile sniffer.py`. Firmware compilation and hardware behaviour must be verified in Arduino IDE on the actual ESP32-S3 board. The project should not be described as hardware-tested until that test has been performed.
