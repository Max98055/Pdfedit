package com.example.pdftool.sign

import androidx.compose.foundation.layout.*
import androidx.compose.material.Button
import androidx.compose.material.CircularProgressIndicator
import androidx.compose.material.Surface
import androidx.compose.material.Text
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.File

@Composable
fun SignatureDetailsScreen(
    signature: com.tom_roush.pdfbox.pdmodel.interactive.digitalsignature.PDSignature,
    originalFile: File?,
    initialResult: SignatureVerificationResult?,
    onBack: () -> Unit
) {
    var result by remember { mutableStateOf(initialResult) }
    var checkingOcsp by remember { mutableStateOf(false) }
    Surface(modifier = Modifier.fillMaxSize().padding(16.dp)) {
        Column {
            Button(onClick = onBack) { Text("Back") }
            Spacer(modifier = Modifier.height(12.dp))
            Text("Signature: ${signature.name ?: "unnamed"}")
            Text("Covers whole doc: ${signature.byteRange?.isNotEmpty() == true}")
            Text("Sign date: ${signature.signDate ?: "unknown"}")
            Spacer(modifier = Modifier.height(8.dp))

            Text("Signature verification: ${result?.signatureValid}")
            Text("Chain valid: ${result?.chainValid}")
            Text("OCSP: ${result?.ocspStatus ?: "not checked"}")
            Spacer(modifier = Modifier.height(8.dp))

            val signerCert = result?.signerCert
            if (signerCert != null) {
                Text("Signer: ${signerCert.subjectDN.name}")
                Text("Issuer: ${signerCert.issuerDN.name}")
                Text("Valid from: ${signerCert.notBefore} to ${signerCert.notAfter}")
                Spacer(modifier = Modifier.height(8.dp))
            }

            if (originalFile == null) {
                Text("OCSP checks require the original PDF bytes (file).")
            }

            Spacer(modifier = Modifier.height(12.dp))
            if (checkingOcsp) {
                CircularProgressIndicator()
            } else {
                Button(onClick = {
                    if (originalFile == null) return@Button
                    checkingOcsp = true
                    LaunchedEffect(originalFile) {
                        val ocspRes = withContext(Dispatchers.IO) {
                            try {
                                SignatureVerifier.verifySignature(originalFile, signature, checkOcspOnline = true)
                            } catch (e: Exception) {
                                SignatureVerificationResult(signature.name, false, false, null, false, OcspStatus.ERROR, e.message)
                            }
                        }
                        result = ocspRes
                        checkingOcsp = false
                    }
                }) {
                    Text("Check revocation (online)")
                }
            }
        }
    }
}
