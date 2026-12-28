#!/usr/bin/env sh
# Builds tests/corpus/ctf.mp4 with ffmpeg in Docker: 3 s of H.264 video and an AAC tone, a subtitle track and a metadata
# comment that each hold a flag, then a free box with another flag appended after the media, as CTF authors hide data.
set -e
cd "$(dirname "$0")/.."
printf '1\n00:00:00,500 --> 00:00:02,500\nthe relay says flag{subtitle_track}\n' > tests/corpus/.sub.srt
MSYS_NO_PATHCONV=1 docker run --rm -v "$(pwd -W 2>/dev/null || pwd)/tests/corpus:/out" linuxserver/ffmpeg:version-7.1-cli \
  -y -loglevel error -f lavfi -i testsrc=size=160x120:rate=10:duration=3 -f lavfi -i sine=frequency=1000:duration=3 -i /out/.sub.srt \
  -map 0 -map 1 -map 2 -c:v libx264 -pix_fmt yuv420p -preset veryfast -c:a aac -b:a 64k -c:s mov_text \
  -metadata comment="flag{metadata_comment}" -metadata title="kestrel field footage" -fflags +bitexact -flags:v +bitexact -flags:a +bitexact /out/ctf.mp4
rm -f tests/corpus/.sub.srt
python - <<'PY'
import struct; p = "tests/corpus/ctf.mp4"; body = b"flag{free_box_after_the_media}"
open(p, "ab").write(struct.pack(">I", 8 + len(body)) + b"free" + body)
PY
