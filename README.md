# Assay

A microscope for files. Drop in any file and every byte becomes a particle you can rearrange, lasso, decode and listen to. Use it to find out what is inside firmware, malware samples, CTF files, unknown formats and damaged data.

![The cube lens](docs/cube.png)

## Run it

Needs Node 20 or later and a browser with WebGL 2.

```
npm install
npm start
```

Open http://127.0.0.1:4173. Files are read in the browser and never uploaded. Assay is for desktop computers: phones, tablets and windows narrower than 1,024 pixels get a message instead.

If Docker is installed, `npm start` also starts it when needed and keeps the analysis tools (radare2, capa, FLOSS, Detect It Easy, and Whisper for speech to text) running in a container on 127.0.0.1, and Assay connects to them by itself: the header says when they are ready. `ASSAY_GHIDRA=1 npm start` adds Ghidra. `npm run companion:stop` stops the container. Without Docker everything else works, and the header says the tools are offline.

## Finding your way

Four workspaces, switched in the header, each with only what it needs:

- **Overview**: what the file is, what stands out (Findings, with Next steps at the top), and your marks and history.
- **Structure**: how the file is built, part by part, and the objects found inside it.
- **Investigate**: decode, unlock and search for hidden data, with Findings and Intel alongside.
- **Lab**: the real analysis tools in Docker, and sandbox reports.

When an action needs another workspace, such as a next step or **Try the key**, Assay moves there. **More** and **Less** in the inspector show or hide the summary above the bytes.

## Try this first

The app opens on a made-up firmware image with nine layers buried in it.

1. Press **2**. The bytes fly from the map into the cube, where each kind of data has its own shape.
2. Under Findings, press **Try the key** on "Hidden with a repeating key". Drag a key wheel and watch the bytes leave the text box, then press **Find key**.
3. Press **View as rows** on "Likely a raw image".
4. Press **Listen** on "WAV audio".
5. Press **Decompress** on "gzip stream". It opens as a new layer with its own findings.

## Lenses

| Key | Lens | Good for |
| --- | --- | --- |
| 1 | Map: the file on a folded line, so neighbours stay together | Seeing what a file is made of |
| 2 | Cube: each byte placed by its value and the next two | Telling code, text, sound and encryption apart |
| 3 | Rows: bytes in reading order at any width | Finding raw images and record tables |
| 4 | Trace: value against position | Audio, counters, padding |
| 5 | Entropy: randomness against position | Finding compressed and encrypted parts, and where they start and stop |

## Inspector

- MD5, SHA-1, SHA-256 and CRC-32 of every layer, and of any unbroken selection on request. Click a hash to copy it.
- **Values** reads the bytes at the cursor as integers (8 to 64 bits, signed and unsigned), floats, UTF-8 and times, in little or big endian. Times are shown only between 1990 and 2040, so random bytes are not passed off as dates. Click a row to select the bytes it read.
- **Bytes** shows hex or bits.
- In ELF and PE programs, `Ctrl+K` with an address such as `0x401000` goes to the file offset that holds it, through the section table or, if that is stripped, the load segments. `+0x100` and `-16` move from the cursor.
- Objects inside a file (archive members, compressed streams, PDF streams, firmware payloads) are opened and analysed in the background, up to 3 levels deep, 128 MB in all and 4 seconds. They are listed under **Inside** in Structure, and **Open** makes every layer on the way. A limit that stops the search is shown on the object it stopped.
- Data after a file's end (a PNG with bytes after IEND, a program's overlay) and files that are two formats at once (a GIF that is also a ZIP, a JPEG with a PDF inside its first 1,024 bytes) are reported.
- **Export carved files** (Structure, or `Ctrl+K`) saves every embedded file and every object found inside as one ZIP, with a manifest in JSON and Markdown. Each carved file is read again on its own to confirm it is a complete file of its format, and each extracted object is extracted again to confirm the same SHA-256. The manifest says which passed.
- A file whose name promises one format but whose bytes are another (a `.jpg` that is a PNG, an `.exe` that is a GIF) is reported, and so is a strong signature at the start of a file with no valid structure behind it. The name is compared with the content, never used to decide what it is.
- Repeated 16-byte blocks among random-looking bytes are reported: the trace a block cipher leaves in ECB mode. **Show copies** selects them, and N steps through them.

## Video and audio

- MP4, QuickTime and 3GP files show their whole box tree, every track (video, audio, subtitles) with its codec, size and length, and metadata such as title and comment.
- A subtitle track opens as its text, and any track can be extracted as its samples, from Structure.
- A free box that holds anything but zeros is reported: players skip free space, which is why data gets hidden there.
- The inspector plays the video with the browser's own decoder. **Save this frame as a layer** turns the frame on screen into a PNG layer, open to the lowest-bit check and every other picture tool. The spectrogram shows a video's audio track as well as WAV files.
- Boxes that no standard defines (such as a recorder's own) and bytes inside the media data that no track uses are reported.
- **Whisper** in the Lab transcribes the speech in a video or sound file, with timestamps, using whisper.cpp in the tools container.
- `scripts/make_video.sh` rebuilds the test video with ffmpeg in Docker.

## Malware analysis (static)

Assay never runs a file. Everything below is read from the bytes.

- Windows programs: imports by library, exports, resources (opened if they hold a file), TLS callbacks, entry point and its section, Authenticode signature (found, not verified), and the imphash, which matches pefile's.
- **Capabilities** from imports and strings, each with the evidence and an ATT&CK technique only where that evidence supports one: code injection (T1055), Run-key persistence (T1547.001), downloading (T1105), keylogging (T1056.001), service creation (T1543.003), debugger checks (T1622, low confidence). An import is the ability to call a function, not proof that the program does.
- **Packed or obfuscated** when two or more signs agree: packer section names, writable and executable sections, empty sections that are large in memory, random-looking code, an entry point outside the first code section, few imports that load the rest at run time.
- **Intel** (left panel): URLs, domains, IP addresses, emails, registry keys, paths and user agents, in ASCII and UTF-16, each linked to its offset.
- **Code** (inspector): disassembly from the cursor by Capstone, at program addresses where the file has them; **Entry point** jumps there. x86, x86-64, ARM, Thumb and ARM64.
- **Rules** (inspector): YARA rules, run by YARA itself in WebAssembly against the current layer. Matches link to their offsets.

## Companion and sandbox (optional)

Some tools cannot run in a browser. `npm run companion` starts a small Node script, with no dependencies, that runs them on this computer for the **Lab** tab: radare2 or rizin (functions), capa (capabilities with ATT&CK and MBC), FLOSS (decoded and stack strings), Detect It Easy (packers and compilers) and Ghidra headless (functions, through `companion/ghidra/ExportFunctions.java`, with `GHIDRA_HOME` set). Install the tools you want; the Lab tab shows which it found.

- It listens on 127.0.0.1 only and needs the token it prints. It answers only Assay's own pages (Origin) and only to 127.0.0.1 (Host), which stops other sites and DNS rebinding.
- Tools start with fixed arguments and no shell. Each file is written to a new private folder and deleted before the answer is sent. Time and size are limited (`ASSAY_TIMEOUT`, 120 s).
- It never runs the file. The tools it starts only read it.

**With Docker**, no tools need installing: `npm run companion:docker` builds an image with radare2 6.2.6, capa 10.0.0, FLOSS 3.2.0 and Detect It Easy 4.0.0, and runs the companion in it, published only to 127.0.0.1:7373. Its token is printed in the container's output. `npm run companion:docker:ghidra` adds Ghidra 12.2 and Java 25 (a much larger image). `npm run test:tools` runs the adapters against these real tools (add `-- --ghidra` for Ghidra).

A sandbox does run files. Set `ASSAY_SANDBOX_URL` to a CAPE server in an isolated machine and the Lab tab can send the current file there, after you tick that you understand it will run. Without one, **Load a sandbox report** reads a CAPE JSON report: the process tree, files, registry, commands, mutexes, DNS, HTTP and connections, and the sandbox's signatures with their ATT&CK tags. The report is matched to the open file by SHA-256.

## CTF tools

- Flag-shaped strings (a name with flag or CTF in it, or HTB, THM, DUCTF, CSAW, SECCON, then text in braces) are found in every file and layer.
- Text with no flag in sight is searched for one under layers of encoding: base64, base32, base85, hex, binary, URL encoding, ROT13, ROT47, reversal, gzip and zlib, six steps deep. **Decodes to a flag** opens each step as a layer. **Solve** in the Treat tab does the same for a selection.
- The Treat tab decodes any of those by hand, ranks every single-byte XOR key, and recovers a repeating XOR key from a piece of known plaintext such as `flag{`. Key bytes the known text does not reach are set to 00 for you to turn.
- **Save recipe** (under Provenance) writes every step from the file on disk to the current layer as JSON. **Replay a recipe** (`Ctrl+K`) applies one to the current layer.
- PNG and BMP pictures are checked for data in the lowest bit of their colour values. EXIF (camera, software, time, GPS) and PNG text chunks are shown with the picture's details. WAV files show a spectrogram.
- Hex searches (`de ad be ef`) match exactly; text searches match either case.

## Editing without touching the evidence

The original bytes are never changed. The first edit makes a working copy, a new layer whose record is the list of patches applied to the original; it is rebuilt from the untouched original after every change.

- **Edit bytes** in the Bytes tab: type two hex digits to overwrite the byte at the cursor, Insert to insert a zero byte, Delete to remove the byte or selection. With editing on, the Values tab flips single bits.
- **Replace** in the Treat tab: every match of text (either case) or hex (exactly), as one patch each.
- The **Edits** panel shows each patch, before and after side by side, and the SHA-256 before and after. Undo and redo (`Ctrl+Z`, `Ctrl+Shift+Z`), **Compare with the original**, **Back to the original**.
- **Repair checksums** recomputes what an edit broke: PNG chunk CRCs, DEX checksum and SHA-1 signature, U-Boot data and header CRCs, GPT array and header CRCs, and the PE header checksum when one is set. Each repair is a patch you can see and undo.
- **Save file** writes the edited bytes. **Save patch** writes the patches as JSON with the SHA-256 of the file they were made for; **Apply a patch file** refuses any other file. Each patch checks the bytes it replaces before it applies.

## Views that stay in step

Every view works on one selection: the five lenses, the core sample, the structure tree, the hex and bit view, the picture and the spectrogram.

- **Compare with** (`Ctrl+K`) another open layer: the bytes that differ become the selection, so every view shows them and N steps through them. The inspector says how many bytes differ and where, which sections changed, and when an insertion shifted the rest.
- **Context** (inspector): what the cursor or selection is inside (file, structure, section), its program address, the findings and indicators that overlap it, and the objects extracted from it.
- **History** (Marks tab): what was opened, made, searched, marked, compared, solved and exported, each going back to its layer and bytes.

## Next steps and reports

- **Next steps** (top of Findings) are chosen from what was found, each with its reason, and each opens the panel that does it: repair a damaged structure's checksums, disassemble a program's entry point, run capa and Ghidra in the Lab, send a packed sample to a sandbox, open what the limits stopped, export carved files, try to unlock random-looking bytes, turn indicators into YARA rules.
- Costly modules run only where what was found says they can help: the lowest-bit check for pictures, the decoding search for text, nested opening for files that hold others. The report lists every module, and why any was skipped.
- **Save a report** writes Markdown a person can check: summary and hashes; every finding with its confidence, method and evidence; indicators; objects inside; provenance and edits; marks; history; next steps; and how it was analysed. **Save a report as JSON** writes the same facts for other tools.

## Evidence and provenance

- Every finding shows how sure it is (high, medium or low), the method that found it, and the evidence. Select a finding to read its evidence. High means verified against the bytes, such as matching checksums.
- Parsers check what they can: PNG chunk checksums, ZIP end records, WAV and SQLite sizes, ELF sections, BMP pixel data. A damaged or cut-short file is still recognised, and gets its own finding saying what is wrong.
- Each layer records the operation that made it, and its SHA-256. Under the inspector's Provenance heading, the parent's name takes you to the exact bytes it came from. The report lists the whole chain.
- A long analysis shows its progress and can be stopped. Stopping leaves the bytes open, and Study again restarts it.

Hold Shift and drag to lasso bytes in any lens. Press `?` for all shortcuts, and `Ctrl+K` to find text, hex (`de ad ?? ef`), offsets and commands.

## Tests

```
npm test               # 229 unit tests: analysis, formats, CTF, malware, carving, editing, reports, companion
npm start              # then, in another terminal:
npm run test:e2e       # 30 browser journeys in Chrome; set CHROME if it is not at /usr/bin/google-chrome
npm run test:tools     # the companion's adapters against the real tools in Docker (add -- --ghidra)
```

On Windows, point `CHROME` at Chrome first, for example in Git Bash: `export CHROME="C:/Program Files/Google/Chrome/Application/chrome.exe"`.

## Code

- `src/core`: analysis with no interface code. Material detection, format parsers and their checks, key recovery, layouts.
  - `derive.ts`: every way of making a layer from its parent. A layer can always be rebuilt from its record.
  - `jobs.ts`: runs analyses on a worker one at a time, and cancels by replacing the worker.
  - `hash.ts`: MD5, SHA-1, SHA-256 and CRC-32, written out so they work without a secure context.
  - `interpret.ts`, `address.ts`, `repeats.ts`: values at an offset, program addresses, repeated blocks.
- `src/gl`: the particle renderer. The shader and `core/layout.ts` compute the same positions, and a test checks they agree.
- `src/ui`, `src/store.ts`: interface and state.
- `src/core/formats`: one parser per format, registered in `src/core/parse.ts`. A parser must check every field it can, because many signatures are short.
- `scripts/make_specimens.py`: rebuilds the samples (needs Go, numpy and Pillow).
- `companion/`: the optional companion. `tests/stubs/tool.mjs` stands in for its tools in tests, printing each tool's JSON format.
- `scripts/make_corpus.py`: rebuilds `tests/corpus`, including two synthetic Windows programs for the malware tests (their code only returns, and no import is called), one small file per format plus damaged, nested, appended and polyglot ones (needs Pillow). It writes the same bytes on every run.

## Limits

- Files up to 64 MB. Above 4 million bytes the drawing samples evenly; analysis, search and the byte view still use every byte.
- Material labels are statistical guesses. Machine code detection knows x86-64 and ARM64.
- Key recovery handles repeating XOR keys up to 32 bytes over mostly plain text. It does not break real encryption.
- Formats recognised, at any offset, with their structure: ELF, PE, Mach-O (and universal), WebAssembly, Android DEX, Java class, Python bytecode; PNG, JPEG, GIF, BMP, TIFF, WebP; WAV, MP3, FLAC, MP4, Matroska and WebM; ZIP and the formats built on it (Office documents, APK, JAR, EPUB, OpenDocument), gzip, TAR, CPIO, 7-Zip and RAR headers; PDF; SQLite; PCAP and pcapng; MBR, GPT, FAT, ext2/3/4, SquashFS and U-Boot images.
- 7-Zip and RAR contents, and other compression than gzip, zlib and deflate, are listed but not opened.
- Marks and settings are remembered. Open files are not, so reopen them after a reload. Marks are saved under the file's SHA-256, so marks made before version 2 do not carry over.
- Confidence is a judgement from fixed rules, not a probability.
- Capabilities come from Windows imports only; ELF and Mach-O imports are not read yet. Ordinal-only imports count as `ordN` in the imphash, without pefile's name lookup. YARA and Capstone load the first time they are used.
- Picture decoding for the lowest-bit check covers 8-bit PNGs that are not interlaced and uncompressed 24- and 32-bit BMPs. Flags written in UTF-16 are not found.
