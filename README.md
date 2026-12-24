
<div align="center">

# StegoVault — Encrypted Steganography

**A zero-backend, client-side steganography app that encrypts messages with AES-256-GCM and hides them inside the least-significant bits (LSB) of any image — with PBKDF2-SHA256 key derivation, dual-copy redundancy, clipboard screenshot paste, and pure-JS offline fallback.**

[![HTML5](https://img.shields.io/badge/HTML5-E34F26?style=for-the-badge&logo=html5&logoColor=white)](https://developer.mozilla.org/en-US/docs/Web/HTML)
[![CSS3](https://img.shields.io/badge/CSS3-1572B6?style=for-the-badge&logo=css3&logoColor=white)](https://developer.mozilla.org/en-US/docs/Web/CSS)
[![JavaScript](https://img.shields.io/badge/JavaScript-F7DF1E?style=for-the-badge&logo=javascript&logoColor=black)](https://developer.mozilla.org/en-US/docs/Web/JavaScript)
[![GitHub Pages](https://img.shields.io/badge/GitHub%20Pages-222222?style=for-the-badge&logo=GitHub%20Pages&logoColor=white)](https://pages.github.com/)

[![Live Demo](https://img.shields.io/badge/Live_Demo-8b5cf6?style=for-the-badge)](https://pradheepa73.github.io/Interncircle-03-StegoVault/)
[![License](https://img.shields.io/badge/License-MIT-34d399?style=for-the-badge)](LICENSE)
[![Accessibility](https://img.shields.io/badge/WCAG-AA_Compliant-22d3ee?style=for-the-badge)](https://www.w3.org/WAI/WCAG2AA-Conformance)

</div>

---

## Table of Contents

- [Overview](#overview)
- [Live Demo](#live-demo)
- [Features](#features)
- [Crypto & Payload Reference](#crypto--payload-reference)
- [Tech Stack](#tech-stack)
- [Project Structure](#project-structure)
- [Getting Started](#getting-started)
- [Design Decisions](#design-decisions)
- [Error Handling & Data Safety](#error-handling--data-safety)
- [Accessibility](#accessibility)
- [Browser Support](#browser-support)
- [Roadmap](#roadmap)
- [Author](#author)
- [License](#license)

---

## Overview

**StegoVault** is an interactive steganography and cryptography tool built as **InternCircle Fullstack Web Development — Project 03**.

Unlike standard encryption tools that leave ciphertext visible, StegoVault hides both the **content** and the **existence** of a message inside the RGB pixels of an ordinary image:

- Encrypt messages with **AES-256-GCM** and **PBKDF2-SHA256 (200,000 iterations)**
- Embed payloads into the **least-significant bits (LSB)** of PNG, JPG, JFIF, WEBP, GIF, BMP, or AVIF cover images
- Load images via **file picker, drag & drop, or clipboard paste (`Ctrl+V`)** for instant screenshots
- Export a **lossless PNG** (`stego-<name>.png`) so LSB data survives
- Embed **dual copies** of the payload when capacity allows for partial-corruption recovery
- Verify payload headers and re-read the canvas **after embedding**
- Fall back automatically to a built-in **pure-JS SHA-256 / HMAC / PBKDF2 / AES-256-GCM** engine when opened via `file://`

All processing runs locally in your browser — **no server, no uploads, no telemetry, no frameworks, no build step**.

---

## Live Demo

> **https://pradheepa73.github.io/Interncircle-03-StegoVault/**

Hosted on **GitHub Pages**. Works both over HTTPS and when opened locally from disk (`file://`).

---

## Features

<table>
<tr>
<td width="50%">

### Cryptography & Key Derivation
- **AES-256-GCM** authenticated encryption
- **PBKDF2-SHA256** with **200,000 iterations**
- Random **16-byte salt** and **12-byte IV**
- Fixed Associated Data (`StegoVault-v2`)
- Constant-time GCM tag verification in pure-JS mode
- 41-byte header stores iteration count for forward compatibility

</td>
<td width="50%">

### LSB Steganography & Redundancy
- Embeds payload bits into **R, G, B channels only** (alpha untouched)
- MSB-first bit order within each byte
- Alpha normalized to `255` for deterministic canvas round-trips
- **Dual-copy embedding**: bit 0 and channel midpoint when capacity allows
- **Post-embed verification**: canvas re-read & header parsed before download
- Always exports lossless **PNG** (`stego-<name>.png`)

</td>
</tr>
<tr>
<td width="50%">

### Image Input & Sharing Workflow
- Accepts **PNG, JPG, JFIF, WEBP, GIF, BMP, AVIF**
- Unrestricted file dialog — WhatsApp `.jfif` / `.webp` files load cleanly
- **Clipboard screenshot paste** (`Ctrl+V` / button)
- **Drag & drop** on any card
- Live **capacity meter** (single vs dual copy indicator)
- Clear warnings for WhatsApp/Telegram/social-media photo compression

</td>
<td width="50%">

### Offline Resilience & 3D UI
- **Native WebCrypto** on HTTPS / localhost
- Automatic **pure-JS fallback** on `file://` (chunked PBKDF2 with progress %)
- **Verify payload** button (header check without passphrase)
- Password strength meter + optional **auto-clear** of sensitive fields
- Spinning 3D hero cube, isometric ambient cubes, pointer tilt, parallax
- Full `prefers-reduced-motion` support

</td>
</tr>
<tr>
<td width="50%">

### Verification & Safety
- GCM authentication tag detects any pixel tampering or recompression
- Magic (`STGV`) + version + iteration bounds validated before decryption
- Distinct errors for wrong passphrase vs destroyed LSBs
- User text rendered with `textContent` only (XSS-safe)
- No storage persistence — secrets stay only in the current tab

</td>
<td width="50%">

### Accessibility & UX
- Semantic landmarks (`header`, `main`, `section`, `footer`)
- ARIA `role="tablist"`, `aria-selected`, `aria-live="polite"` status regions
- Visible `:focus-visible` outlines
- Live password-strength bar & capacity readout
- Export toast notifications
- Touch-friendly buttons >= 36–44px

</td>
</tr>
</table>

---

## Crypto & Payload Reference

### Encryption Pipeline

| Step | Algorithm / Parameter | Detail |
| :--- | :--- | :--- |
| **KDF** | PBKDF2-HMAC-SHA256 | 200,000 iterations, 16-byte random salt |
| **Cipher** | AES-256-GCM | 256-bit key, 12-byte random IV, 16-byte tag |
| **AAD** | Fixed string | `StegoVault-v2` |
| **Header** | 41 bytes | Big-endian multi-field header |
| **Carrier** | RGB LSBs | MSB-first bit packing, alpha skipped |
| **Export** | Lossless PNG | `image/png` via `canvas.toBlob` |

### 41-Byte Header Layout (v2)

| Offset | Size | Field | Description |
| :---: | :---: | :--- | :--- |
| `0` | 4 B | **Magic** | `STGV` (`0x53 0x54 0x47 0x56`) |
| `4` | 1 B | **Version** | Format version (`2`) |
| `5` | 4 B | **Iterations** | PBKDF2 rounds (uint32 BE) |
| `9` | 16 B | **Salt** | Random PBKDF2 salt |
| `25` | 12 B | **IV** | Random AES-GCM nonce |
| `37` | 4 B | **Cipher Length** | Ciphertext + 16-byte tag length (BE) |
| `41` | `N + 16` B | **Ciphertext + Tag** | AES-256-GCM sealed output |

### Capacity Formula

```text
Total usable channels = Width × Height × 3          (RGB only)
Total capacity (bytes) = floor(Total usable channels / 8)
Usable payload (bytes) = Total capacity − 41 bytes   (header overhead)
Dual copy available    = floor(Total usable channels / 2 / 8) × 8 >= payloadBits
```

### Sharing Matrix (Important)

| Action | Payload Survives? | Reason |
| :--- | :---: | :--- |
| Save exported `stego-*.png` to disk | ✅ Yes | Lossless |
| Send PNG as **Document / File** (WhatsApp/Telegram) | ✅ Yes | Original bytes preserved |
| Place PNG inside a **ZIP** before sending | ✅ Yes | Lossless container |
| Send PNG as a **Photo** (WhatsApp/Telegram/Discord) | ❌ No | Recompressed to JPEG |
| Upload to Instagram / social media | ❌ No | Resized & recompressed |
| Take a screenshot of the stego PNG | ❌ No | Resampled pixels |
| Use a WhatsApp `.jfif`/`.webp` as the **cover input** | ✅ Yes | Input re-encoded to fresh PNG |

---

## Tech Stack

| Layer | Technology | Notes |
| :---: | :--- | :--- |
| **Markup** | HTML5 (semantic) | `header`, `main`, `section`, `footer`, ARIA tabs |
| **Styling** | CSS3 | Custom properties, `backdrop-filter`, `preserve-3d`, `clip-path`, media queries |
| **Scripting** | Vanilla JS (IIFE) | Zero dependencies, works on `file://` (no ES module CORS issue) |
| **Cryptography** | WebCrypto API + Pure-JS fallback | SHA-256, HMAC-SHA256, PBKDF2, AES-256, GHASH / GCM |
| **Imaging** | Canvas 2D + `ImageData` | `createImageBitmap` → `ObjectURL` → `FileReader` decode chain |
| **Input** | File API, Clipboard API, Drag & Drop | `Ctrl+V` screenshots, unrestricted file dialog |
| **Fonts** | Google Fonts | Fraunces, Inter, JetBrains Mono |
| **Hosting** | GitHub Pages | Static site, zero backend |

**Zero dependencies.** No frameworks, no npm, no bundler.

---

## Project Structure

```text
Interncircle-03-StegoVault/
├── index.html      # Page structure, Hide/Extract tabs, loader guard
├── style.css       # 3D hero cube, ambient scene, glassmorphism, responsive rules
├── app.js          # Crypto engine (WebCrypto + pure-JS), LSB codec, image pipeline
├── README.md
└── LICENSE
```

---

## Getting Started

### Run locally

```bash
# 1. Clone the repo
git clone https://github.com/pradheepa73/Interncircle-03-StegoVault.git
cd Interncircle-03-StegoVault

# 2. Open index.html in a browser
# Option A: double-click index.html (works via file:// with pure-JS crypto)
# Option B: serve over localhost for native WebCrypto
python -m http.server 8080
# then open http://localhost:8080
```

No install step, no build, no API keys.

---

## Design Decisions

### 1. Header-driven cryptographic parameters
The 41-byte header stores the exact PBKDF2 iteration count alongside salt, IV, and ciphertext length. Older stego images remain decryptable even if future versions increase the default iteration count.

### 2. Dual-copy LSB redundancy
When capacity allows (`halfChannel >= payloadBits`), the payload is embedded twice: at channel `0` and at the channel midpoint. Extraction checks copy 1 first, then copy 2, enabling recovery from localized damage.

### 3. Pure-JS crypto fallback for `file://`
Chromium blocks `crypto.subtle` and ES modules (`type="module"`) on `file://` origins. StegoVault uses a plain IIFE script and detects WebCrypto availability at runtime, falling back to an embedded pure-JS implementation:
- Pre-padded 2-block SHA-256 compression for fast HMAC loops
- Chunked async PBKDF2 yielding every 4,000 iterations (UI stays responsive with progress %)
- 14-round AES-256 forward cipher + GCTR + GF(2¹²⁸) GHASH + constant-time tag comparison

Payloads created in pure-JS mode and WebCrypto mode are byte-for-byte interoperable.

### 4. Deterministic canvas pixel round-trip
Canvas 2D stores premultiplied alpha internally, which can alter RGB values when alpha < 255. StegoVault detects non-255 alpha channels and normalizes them to `255` before reading `ImageData`, guaranteeing bit-exact LSB embedding.

### 5. Local 3D contexts & progressive enhancement
Each 3D element uses its own local `perspective()` inside its animation rather than one giant fixed `preserve-3d` layer, avoiding GPU compositing issues on Windows. Under `prefers-reduced-motion: reduce`, all animations, tilts, and parallax are disabled.

---

## Error Handling & Data Safety

- **Empty message / short passphrase** → rejected before crypto starts with a clear status message
- **Capacity overflow** → live meter flags `is-over`; embed aborts before encryption
- **Corrupt / oversized image** → rejects > 8192px per side or < 32×32 with explicit reason
- **Missing or destroyed payload** → magic/version/length bounds checked before decryption; error explains WhatsApp/screenshot recompression
- **Wrong passphrase or tampered pixels** → GCM `OperationError` mapped to a clear decryption failure message
- **Post-embed tamper check** → canvas re-read and parsed immediately after `putImageData`; download is blocked if verification fails
- **XSS protection** → all recovered plaintext and file metadata rendered via `textContent`
- **Sensitive fields** → optional auto-clear of message and passphrase after embed/extract
- **Zero network calls** → no fetch/XHR/analytics; fully offline-capable

---

## Accessibility

| Criterion | Implementation |
| :--- | :--- |
| Semantic HTML | `header`, `main`, `section`, `footer` |
| Keyboard navigation | Native `<button>`, `<input>`, `<textarea>`, `<label>` |
| Tab semantics | `role="tablist"`, `role="tab"`, `aria-selected`, `role="tabpanel"` |
| Live regions | `role="status"` + `aria-live="polite"` on status, capacity, strength |
| Focus visibility | `:focus-visible` outlines on tabs, inputs, buttons |
| Motion preferences | `prefers-reduced-motion: reduce` disables spin, drift, tilt, parallax |
| Colour contrast | Text >= 4.5:1 on dark glass surfaces |
| Touch targets | Buttons >= 36–44px |

---

## Browser Support

| Browser | Version | Status |
| :--- | :---: | :---: |
| Chrome / Edge | 90+ | Tested (WebCrypto + `file://` pure-JS fallback) |
| Firefox | 88+ | Tested |
| Safari | 14+ | Tested |
| Mobile Chrome / Safari | modern | Tested |

Older browsers without `backdrop-filter` or 3D transforms still receive a fully functional flat interface.

---

## Roadmap

- [x] AES-256-GCM + PBKDF2-SHA256 (200k iterations)
- [x] 41-byte v2 payload header with stored iteration count
- [x] LSB embedding into RGB channels (alpha skipped)
- [x] Dual-copy redundancy at bit 0 and midpoint
- [x] Multi-format cover input (PNG, JPG, JFIF, WEBP, GIF, BMP, AVIF)
- [x] Clipboard screenshot paste (`Ctrl+V`) + drag & drop
- [x] Post-embed canvas verification
- [x] Payload Verify button (header-only check)
- [x] Pure-JS PBKDF2 + AES-256-GCM fallback for `file://`
- [x] Password strength meter + auto-clear sensitive fields
- [x] 3D hero cube, ambient scene, pointer tilt, reduced-motion support
- [ ] Optional: password-protected self-extracting HTML export
- [ ] Optional: multi-image payload splitting
- [ ] Optional: Reed-Solomon error correction over LSBs

---

## Author

**Pradheepa M**  
B.Sc. Computer Science with Cybersecurity  
InternCircle Fullstack Web Development — Project 03

[![LinkedIn](https://img.shields.io/badge/LinkedIn-0A66C2?style=flat-square&logo=linkedin&logoColor=white)](https://www.linkedin.com/in/pradheepa-m-051728372)
[![GitHub](https://img.shields.io/badge/GitHub-181717?style=flat-square&logo=github&logoColor=white)](https://github.com/pradheepa73)
[![Email](https://img.shields.io/badge/Email-D14836?style=flat-square&logo=gmail&logoColor=white)](mailto:pradheepa378@gmail.com)

---

## License

Open source under the [MIT License](LICENSE).

---

<div align="center">

**If you found this useful, consider giving it a star!**

</div>
