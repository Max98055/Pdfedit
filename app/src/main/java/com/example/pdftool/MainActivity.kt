package com.example.pdftool

import android.graphics.Bitmap
import android.net.Uri
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.Image
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.material.Button
import androidx.compose.material.Text
import androidx.compose.material.Surface
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.unit.dp
import com.example.pdftool.ocr.OcrProcessor
import com.example.pdftool.pdf.PdfHandler
import com.example.pdftool.sign.SignatureDetailsScreen
import com.example.pdftool.sign.SignatureVerifier
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import java.io.File
import java.io.InputStream

class MainActivity : ComponentActivity() {
    private val pdfHandler = PdfHandler()
    private var ocrProcessor: OcrProcessor? = null

    private val pickPdf = registerForActivityResult(ActivityResultContracts.OpenDocument()) { uri: Uri? ->
        uri?.let { onPdfPicked(it) }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        ocrProcessor = OcrProcessor(this)

        setContent {
            Surface(modifier = Modifier.fillMaxSize()) {
                MainScreen(onPick = { pickPdf.launch(arrayOf("application/pdf")) })
            }
        }
    }

    private fun onPdfPicked(uri: Uri) {
        CoroutineScope(Dispatchers.IO).launch {
            val tmp = File.createTempFile("pdftool_", ".pdf", cacheDir)
            contentResolver.openInputStream(uri)?.use { input: InputStream ->
                tmp.outputStream().use { out -> input.copyTo(out) }
            }

            pdfHandler.open(tmp)

            val pageCount = pdfHandler.pageCount()
            val bitmap: Bitmap? = if (pageCount > 0) {
                pdfHandler.renderPageToBitmap(0, scale = 1.5f)
            } else null

            val ocrText = bitmap?.let { ocrProcessor?.recognizeBitmap(it) } ?: "No page"

            val signatureSummaries = mutableListOf<com.tom_roush.pdfbox.pdmodel.interactive.digitalsignature.PDSignature>()
            pdfHandler.document?.let { doc ->
                val sigs = SignatureVerifier.listSignatures(doc)
                signatureSummaries.addAll(sigs)
            }

            CoroutineScope(Dispatchers.Main).launch {
                setContent {
                    Surface(modifier = Modifier.fillMaxSize().padding(16.dp)) {
                        var selectedSig by remember { mutableStateOf<com.tom_roush.pdfbox.pdmodel.interactive.digitalsignature.PDSignature?>(null) }
                        Column {
                            Button(onClick = { pickPdf.launch(arrayOf("application/pdf")) }) {
                                Text("Pick another PDF")
                            }
                            Spacer(modifier = Modifier.height(12.dp))
                            if (bitmap != null) {
                                Image(bitmap.asImageBitmap(), contentDescription = "Page preview", modifier = Modifier.height(300.dp))
                                Spacer(modifier = Modifier.height(8.dp))
                            }
                            Text("OCR result (truncated):")
                            Text(ocrText.take(1000))
                            Spacer(modifier = Modifier.height(12.dp))
                            Text("Signatures:")
                            if (signatureSummaries.isEmpty()) {
                                Text("No signatures found")
                            } else {
                                signatureSummaries.forEach { sig ->
                                    Row(modifier = Modifier.fillMaxWidth().padding(4.dp)) {
                                        Text(text = sig.name ?: "unnamed", modifier = Modifier.weight(1f).clickable { selectedSig = sig })
                                        Button(onClick = { selectedSig = sig }) { Text("Details") }
                                    }
                                }
                            }

                            Spacer(modifier = Modifier.height(12.dp))

                            // If a signature selected, show details screen inline
                            selectedSig?.let { s ->
                                SignatureDetailsScreen(s, pdfHandler.getSourceFile(), initialResult = null) {
                                    selectedSig = null
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    override fun onDestroy() {
        super.onDestroy()
        ocrProcessor?.close()
        pdfHandler.close()
    }
}

@Composable
fun MainScreen(onPick: () -> Unit) {
    Column(modifier = Modifier.fillMaxSize().padding(16.dp)) {
        Button(onClick = onPick) {
            Text("Pick a PDF")
        }
        Spacer(modifier = Modifier.height(12.dp))
        Text("Pick a PDF to render the first page, run OCR on it, and verify embedded signatures.")
    }
}
