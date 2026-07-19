# PdfTool — Starter Android app

Overview
- Kotlin + Jetpack Compose app skeleton that:
  - Opens a PDF via SAF
  - Renders the first page using PDFBox-Android
  - Runs on-device OCR (ML Kit) on the page bitmap
  - Lists embedded PDF signatures and provides a signature details UI with optional OCSP revocation checking (opt-in)

OCSP details
- OCSP revocation checks are performed only when you tap "Check revocation (online)" in the signature details UI.
- The OCSP client attempts HTTP POST (application/ocsp-request) first and falls back to HTTP GET with a URL-safe base64 request when POST fails.
- Retries and timeouts are implemented (configurable in code) to handle flaky responders.

Build & run
1. Open this folder in Android Studio (Electric Eel or newer recommended).
2. Let Gradle sync. Ensure you have SDK 34 installed and JDK 11.
3. Run on a device (emulator may require Play services for ML Kit; ML Kit text recognition has an on-device model but some emulator configurations may not work).

Notes
- Certificate chain validation uses the device/system trust anchors. Private CA chains will not validate unless the CA is present on the device.
- Revocation checking uses HTTP to the OCSP responder advertised in the signer's certificate AIA extension.
