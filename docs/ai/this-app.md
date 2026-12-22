# QR Coder: details

Values, formats, past faults and reasons for this product. `AGENTS.md` is what to follow; open the part you need before working in its area.

## 1. Stack

- Alpine.js app: the root is `x-data="qrCodeGenerator()"` (factory in `main.js`), with the `collapse` and `focus` plugins. Load `alpine.min.js` last among the deferred scripts; `init()` needs the libraries before it.
- Vendored libraries in `assets/`: `qr-code-styling`, `html5-qrcode`, `fflate`, `DOMPurify`.
  - `qr-code-styling` is patched to encode text as UTF-8 by default (`stringToBytesFuncs.default`). Keep that patch when updating the library, then re-check that Japanese and emoji payloads decode correctly.
  - `html5-qrcode` loads on first use of the Verify tab (`loadScannerLibrary()`). It stays in the `sw.js` precache.
- Tailwind CSS v4.3.1. `./build.sh` downloads the standalone binary for the current OS on first run and checks its pinned SHA-256. The binary is git-ignored.

## 2. Data and files

- Name: the app is shown as **QR Coder**, like Cash, Money and People. Internal identifiers never change: the IndexedDB name `GrindQRCoderDB_Standalone` (renaming it loses users' saved QR codes), the `grindqrcoder-` prefix of `CACHE_NAME` in `sw.js`, the `.qrcoder` and `.qrcoder-theme` extensions, the `GRINDEN2` format, the `/tools/qrcoder/` URL and the repository name.
- Storage: IndexedDB `GrindQRCoderDB_Standalone`. Saved QR codes are written as a diff (changed records only); projects, templates and brand kits are rewritten whole.
- Backups: `.qrcoder` (JSON) and `.qrcoder-theme` (design assets). Opened via the File System Access API, drag and drop, or `launchQueue`. Optional `GRINDEN2` encryption: minimum 8 characters, passwords normalized to NFC.
- Opening a backup asks whether to merge or overwrite when the library holds any QR code, project, brand or template. A merge keeps the current save target and password and marks the library as unsaved. Backups open and save up to 200 MB (`MAX_BACKUP_BYTES`).
- Downloading or sharing from the dashboard borrows the editor to draw (`borrowEditorForDashboard`) and then restores what was in it.
- A backup changed outside the window since it was opened or saved (size or time differs) asks before it is overwritten.
- ZIP exports check every QR code and list the ones left out, with the reason; those stay selected.
- A Wi-Fi network other than an open one needs its password. In a CSV without an encryption value, a password means WPA and none means an open network.
- CSV import: unmapped fields take what was typed in the editor, never the content of a saved QR code, and only for the imported type.
- SVG logos are inlined into an exported SVG only when nothing changes by it (`canInlineSvgLogo`); otherwise they stay an image.
- Imports go through the `sanitizeImported*` helpers. Image fields accept `data:image/...` URLs only, so imported files cannot make the app load remote URLs.
- Two unsaved-state flags:
  - `isDirty` (`setDirty()`): the library changed since the last `.qrcoder` save or load. Drives the unsaved badge and the warning when the tab closes.
  - `hasUnsavedEdit`: the editor holds unsaved changes. Drives confirmations when leaving the editor and the auto-draft.
- Auto-drafts never store the Wi-Fi password. When an edit of a saved QR code is restored, the password comes back from the saved record.
- Every path that saves, downloads or copies a QR code must check the payload first (`canExportQr` for buttons, `getQrPayloadBlockReason()` for code paths).
- Saved QR codes, including Wi-Fi passwords, are stored in plaintext in IndexedDB; encryption applies only to exported backups.
- Media types (image gallery, video) are links only (YouTube, Google Photos and similar). Never imply that a local file is hosted online.

## 3. UI

- Look, top bar, shortcuts, toasts, dialogs, wording and languages follow the UI section of the PWA rules (`pwa.md`). Do not restate them here; add only what differs.
- Exempt from the PWA shape and toast rules: qrcoder keeps its own layout (tabs and cards), corner radius and shadows, and its own toast (`flash-toast`, placed by the app) next to the update prompt. Do not migrate it to `rounded-md` or `showToast`.
- `flash-toast` and `update-toast` share one container, so a message never replaces the update prompt.
- Margin (owner, 2026-12-23): always exactly 4 modules, whatever the content. `getQrLayout` picks whole-pixel modules and an image size near 320 px; `createQrCode` applies it to the editor, exports and thumbnails, so never call `new QRCodeStyling` directly. The Minimum Size result uses the same layout.
- A saved `qrOptions.margin` only means on (above 0) or off (0); its value is not a size. With the margin off, the image stays 320 px.
- Use `@input.debounce`, never `x-model.debounce`.
- Dialogs: `appAlert()`, `appConfirm()` and `appPrompt()` follow the signatures in the PWA rules (`pwa.md`). They are Alpine modals; in Alpine handlers use `await appConfirm(...)`.
- Product-specific top-bar controls: none. QR Coder has no Alt+N; it has Undo and Redo (Cmd/Ctrl+Z, Cmd/Ctrl+Y) instead.
- The update prompt (`notifyAppUpdate()` and `window.applyAppUpdate()`) is the reference implementation of the PWA rules' update prompt.
- UI language: English only, for overseas users. Strings stay inline in `index.html` and `main.js`; qrcoder has no `lang/` folder or `i18n.js`, and no language choice.

## 4. Known gaps against the PWA rules (`pwa.md`)

None.
