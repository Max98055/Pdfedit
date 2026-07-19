## Pull Request: Add OCSP revocation checking and signature details UI

This PR adds a starter Android app for PDF editing with a focus on on-device OCR and robust digital signature verification.

What’s included
- Kotlin + Jetpack Compose app skeleton
- PDF rendering & low-level manipulation using PDFBox-Android
- On-device OCR using Google ML Kit (Text Recognition)
- Signature verification:
  - Reconstructs PDF byte ranges covered by the PDSignature and verifies CMS/PKCS#7 signature integrity
  - Validates signer certificate chain against device/system trust anchors (PKIX)
  - Optional, explicit OCSP revocation checking (network, opt-in) with POST primary and GET fallback; retries and timeouts configured
- Signature Details UI: view signer info, chain validity, and trigger online OCSP checks

How to test
1. Checkout branch `feature/ocsp-signature-details` and open the project in Android Studio.
2. Run on a device with SDK 34 and JDK 11.
3. Pick a PDF using the app. The app copies the PDF to a temp file, renders first page, runs OCR, and lists signatures.
4. Open Signature Details and tap "Check revocation (online)" to run OCSP (network required).

Privacy & security notes
- OCSP checks are performed only when the user explicitly requests them — no automatic network calls.
- Signature chain validation uses system trust anchors. If signer chains to a private CA, chain validation will fail unless CA installed on device.

TODO / Future improvements (not in this PR)
- Export verification report (JSON/PDF)
- Add unit tests and sample signed PDFs (good/bad)
- Add annotation editing & region-based OCR UI
- Add ability to import a custom trust anchor for private CAs

