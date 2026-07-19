package com.example.pdftool.pdf

import android.graphics.Bitmap
import android.graphics.Matrix
import com.tom_roush.pdfbox.pdmodel.PDDocument
import com.tom_roush.pdfbox.rendering.PDFRenderer
import java.io.File
import java.io.InputStream

class PdfHandler {
    var document: PDDocument? = null
        private set
    private var renderer: PDFRenderer? = null
    private var sourceFile: File? = null

    /**
     * Open from a File so we can access original bytes for signature verification.
     */
    fun open(file: File) {
        close()
        sourceFile = file
        document = PDDocument.load(file)
        renderer = PDFRenderer(document)
    }

    /**
     * Convenience: open from input stream (no underlying File available).
     * Signature verification will be limited when opened this way.
     */
    fun open(input: InputStream) {
        close()
        sourceFile = null
        document = PDDocument.load(input)
        renderer = PDFRenderer(document)
    }

    fun renderPageToBitmap(pageIndex: Int, scale: Float = 2.0f): Bitmap {
        val r = renderer ?: throw IllegalStateException("Document not open")
        val page = r.renderImage(pageIndex, scale)
        val matrix = Matrix()
        return Bitmap.createBitmap(page, 0, 0, page.width, page.height, matrix, true)
    }

    fun close() {
        document?.close()
        document = null
        renderer = null
        sourceFile = null
    }

    fun pageCount(): Int = document?.numberOfPages ?: 0

    /**
     * Returns the original File if opened from file; null if opened from InputStream.
     */
    fun getSourceFile(): File? = sourceFile
}
