#!/bin/sh
# Speech to text for the companion: the audio of any file ffmpeg can read, as 16 kHz mono, transcribed by whisper.cpp,
# printed as JSON with timestamps. It reads the file; it never runs it.
set -e
dir=$(dirname "$1")
ffmpeg -nostdin -v error -y -i "$1" -vn -ar 16000 -ac 1 -c:a pcm_s16le "$dir/speech.wav"
/opt/whisper/whisper-cli -m /opt/whisper/ggml-base.bin -l auto -f "$dir/speech.wav" -oj -of "$dir/speech" -np > /dev/null 2>&1
cat "$dir/speech.json"
