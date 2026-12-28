# Assay

A microscope for files. Drop in any file and every byte becomes a particle you can rearrange, lasso, decode and listen to. Use it to find out what is inside firmware, malware samples, CTF files, unknown formats and damaged data.

![The cube lens](docs/cube.png)

## Run it

Needs Node 20 or later and a browser with WebGL 2.

```
npm install
npm start
```

Open http://127.0.0.1:4173. Files are read in the browser and never uploaded.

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

## Inspector

- MD5, SHA-1, SHA-256 and CRC-32 of every layer, and of any unbroken selection on request. Click a hash to copy it.
- **Values** reads the bytes at the cursor as integers (8 to 64 bits, signed and unsigned), floats, UTF-8 and times, in little or big endian. Times are shown only between 1990 and 2040, so random bytes are not passed off as dates. Click a row to select the bytes it read.
- **Bytes** shows hex or bits.
- In ELF and PE programs, `Ctrl+K` with an address such as `0x401000` goes to the file offset that holds it, through the section table or, if that is stripped, the load segments. `+0x100` and `-16` move from the cursor.
- Repeated 16-byte blocks among random-looking bytes are reported: the trace a block cipher leaves in ECB mode. **Show copies** selects them, and N steps through them.

## Evidence and provenance

- Every finding shows how sure it is (high, medium or low), the method that found it, and the evidence. Select a finding to read its evidence. High means verified against the bytes, such as matching checksums.
- Parsers check what they can: PNG chunk checksums, ZIP end records, WAV and SQLite sizes, ELF sections, BMP pixel data. A damaged or cut-short file is still recognised, and gets its own finding saying what is wrong.
- Each layer records the operation that made it, and its SHA-256. Under the inspector's Provenance heading, the parent's name takes you to the exact bytes it came from. The report lists the whole chain.
- A long analysis shows its progress and can be stopped. Stopping leaves the bytes open, and Study again restarts it.

Hold Shift and drag to lasso bytes in any lens. Press `?` for all shortcuts, and `Ctrl+K` to find text, hex (`de ad ?? ef`), offsets and commands.

## Tests

```
npm test            # analysis and layout
npm start           # then, in another terminal:
npm run test:e2e    # drives the app in Chrome; set CHROME if it is not at /usr/bin/google-chrome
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
- `scripts/make_specimens.py`: rebuilds the samples (needs Go, numpy and Pillow).

## Limits

- Files up to 64 MB. Above 4 million bytes the drawing samples evenly; analysis, search and the byte view still use every byte.
- Material labels are statistical guesses. Machine code detection knows x86-64 and ARM64.
- Key recovery handles repeating XOR keys up to 32 bytes over mostly plain text. It does not break real encryption.
- Formats parsed: ELF, PE, PNG, JPEG, BMP, WAV, ZIP, gzip, SQLite, WebAssembly.
- Marks and settings are remembered. Open files are not, so reopen them after a reload. Marks are saved under the file's SHA-256, so marks made before version 2 do not carry over.
- Confidence is a judgement from fixed rules, not a probability.
