package com.example.pdftool.sign

import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody
import org.bouncycastle.asn1.x509.Extension
import org.bouncycastle.cert.X509CertificateHolder
import org.bouncycastle.cert.ocsp.BasicOCSPResp
import org.bouncycastle.cert.ocsp.OCSPReq
import org.bouncycastle.cert.ocsp.OCSPReqBuilder
import org.bouncycastle.cert.ocsp.OCSPResp
import org.bouncycastle.cert.ocsp.OCSPRespStatus
import org.bouncycastle.cert.ocsp.SingleResp
import org.bouncycastle.operator.DefaultDigestAlgorithmIdentifierFinder
import org.bouncycastle.operator.DigestCalculatorProvider
import org.bouncycastle.operator.jcajce.JcaDigestCalculatorProviderBuilder
import java.security.SecureRandom
import java.security.cert.X509Certificate
import java.util.*
import java.util.concurrent.TimeUnit

/**
 * OCSP client with POST primary transport and GET fallback. Includes simple retry logic and configurable timeouts.
 */
object OcspClient {
    private val baseClient = OkHttpClient()

    enum class OcspStatus { GOOD, REVOKED, UNKNOWN, ERROR }

    data class OcspResult(val status: OcspStatus, val details: String? = null)

    /**
     * Check OCSP using provided ocspUrl, signer cert and issuer cert.
     * Attempts POST first, then GET as a fallback. Retries up to attempts on transient failures.
     * timeoutMs applies per request attempt.
     */
    fun checkOcsp(
        ocspUrl: String,
        cert: X509Certificate,
        issuerCert: X509Certificate,
        timeoutMs: Int = 10000,
        attempts: Int = 2,
        backoffMs: Long = 500
    ): OcspResult {
        var lastErr: String? = null
        for (i in 1..attempts) {
            try {
                // Build request bytes once
                val reqBytes = buildOcspRequestBytes(cert, issuerCert)
                // Try POST
                val postRes = doPost(ocspUrl, reqBytes, timeoutMs)
                if (postRes != null) return parseOcspResponse(postRes)

                // If POST failed or returned non-success, try GET fallback
                val getBytes = doGet(ocspUrl, reqBytes, timeoutMs)
                if (getBytes != null) return parseOcspResponse(getBytes)

                lastErr = "Both POST and GET failed or returned no body"
            } catch (e: Exception) {
                lastErr = e.message ?: e.toString()
            }

            // simple backoff before retrying
            if (i < attempts) {
                try { Thread.sleep(backoffMs * i) } catch (_: InterruptedException) {}
            }
        }
        return OcspResult(OcspStatus.ERROR, lastErr)
    }

    private fun doPost(ocspUrl: String, reqBytes: ByteArray, timeoutMs: Int): ByteArray? {
        return try {
            val client = baseClient.newBuilder()
                .callTimeout(timeoutMs.toLong(), TimeUnit.MILLISECONDS)
                .build()
            val mediaType = "application/ocsp-request".toMediaType()
            val body = RequestBody.create(mediaType, reqBytes)
            val req = Request.Builder()
                .url(ocspUrl)
                .post(body)
                .header("Accept", "application/ocsp-response")
                .header("User-Agent", "PdfTool/1.0")
                .build()

            val resp = client.newCall(req).execute()
            resp.use {
                if (!it.isSuccessful) return null
                return it.body?.bytes()
            }
        } catch (e: Exception) {
            null
        }
    }

    private fun doGet(ocspUrl: String, reqBytes: ByteArray, timeoutMs: Int): ByteArray? {
        return try {
            val b64 = Base64.getUrlEncoder().withoutPadding().encodeToString(reqBytes)
            val url = if (ocspUrl.endsWith("/")) ocspUrl + b64 else ocspUrl + "/" + b64
            val client = baseClient.newBuilder()
                .callTimeout(timeoutMs.toLong(), TimeUnit.MILLISECONDS)
                .build()
            val req = Request.Builder()
                .url(url)
                .get()
                .header("Accept", "application/ocsp-response")
                .header("User-Agent", "PdfTool/1.0")
                .build()
            val resp = client.newCall(req).execute()
            resp.use {
                if (!it.isSuccessful) return null
                return it.body?.bytes()
            }
        } catch (e: Exception) {
            null
        }
    }

    private fun buildOcspRequestBytes(cert: X509Certificate, issuerCert: X509Certificate): ByteArray {
        val digestAlgorithm = DefaultDigestAlgorithmIdentifierFinder().find("SHA-1")
        val digestCalcProv: DigestCalculatorProvider = JcaDigestCalculatorProviderBuilder().build()
        val gen = OCSPReqBuilder()
        val issuerHolder = X509CertificateHolder(issuerCert.encoded)
        val certId = org.bouncycastle.cert.ocsp.CertificateID(
            digestCalcProv.get(digestAlgorithm),
            issuerHolder,
            cert.serialNumber
        )
        gen.addRequest(certId)

        val nonce = ByteArray(16)
        SecureRandom().nextBytes(nonce)
        val extOid = Extension.nonce.id
        gen.setRequestExtensions(org.bouncycastle.asn1.x509.Extensions(arrayOf(org.bouncycastle.asn1.x509.Extension(org.bouncycastle.asn1.ASN1ObjectIdentifier(extOid), false, org.bouncycastle.asn1.DEROctetString(nonce)))))

        val ocspReq: OCSPReq = gen.build()
        return ocspReq.encoded
    }

    private fun parseOcspResponse(respBytes: ByteArray): OcspResult {
        return try {
            val ocspResp = OCSPResp(respBytes)
            when (ocspResp.status) {
                OCSPRespStatus.SUCCESSFUL -> {
                    val basicResp = ocspResp.responseObject as? BasicOCSPResp
                    if (basicResp == null) return OcspResult(OcspStatus.ERROR, "No BasicOCSPResp")

                    val responses: Array<out SingleResp> = basicResp.responses
                    if (responses.isEmpty()) return OcspResult(OcspStatus.UNKNOWN, "No responses in OCSP reply")

                    val single = responses[0]
                    val certStatus = single.certStatus
                    when {
                        certStatus == org.bouncycastle.cert.ocsp.UnknownStatus.INSTANCE -> OcspResult(OcspStatus.UNKNOWN, "Unknown")
                        certStatus is org.bouncycastle.cert.ocsp.RevokedStatus -> {
                            val rs = certStatus as org.bouncycastle.cert.ocsp.RevokedStatus
                            val revTime = rs.revocationTime
                            OcspResult(OcspStatus.REVOKED, "Revoked at $revTime")
                        }
                        else -> OcspResult(OcspStatus.GOOD, null)
                    }
                }
                else -> OcspResult(OcspStatus.ERROR, "OCSP responder returned status ${ocspResp.status}")
            }
        } catch (e: Exception) {
            OcspResult(OcspStatus.ERROR, e.message ?: e.toString())
        }
    }
}
