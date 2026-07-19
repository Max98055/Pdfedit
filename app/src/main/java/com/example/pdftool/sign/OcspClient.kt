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

object OcspClient {
    private val client = OkHttpClient()

    enum class OcspStatus { GOOD, REVOKED, UNKNOWN, ERROR }

    data class OcspResult(val status: OcspStatus, val details: String? = null)

    fun checkOcsp(ocspUrl: String, cert: X509Certificate, issuerCert: X509Certificate, timeoutMs: Int = 10000): OcspResult {
        return try {
            val reqBytes = buildOcspRequestBytes(cert, issuerCert)
            val mediaType = "application/ocsp-request".toMediaType()
            val body = RequestBody.create(mediaType, reqBytes)
            val req = Request.Builder()
                .url(ocspUrl)
                .post(body)
                .header("Accept", "application/ocsp-response")
                .build()

            val call = client.newBuilder().callTimeout(java.time.Duration.ofMillis(timeoutMs.toLong())).build().newCall(req)
            val resp = call.execute()
            if (!resp.isSuccessful) {
                return OcspResult(OcspStatus.ERROR, "HTTP ${resp.code}: ${resp.message}")
            }
            val respBytes = resp.body?.bytes()
            if (respBytes == null) return OcspResult(OcspStatus.ERROR, "Empty response body")

            parseOcspResponse(respBytes)
        } catch (e: Exception) {
            OcspResult(OcspStatus.ERROR, e.message ?: e.toString())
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
        val ocspResp = OCSPResp(respBytes)
        when (ocspResp.status) {
            OCSPRespStatus.SUCCESSFUL -> {
                val basicResp = ocspResp.responseObject as? BasicOCSPResp
                if (basicResp == null) return OcspResult(OcspStatus.ERROR, "No BasicOCSPResp")

                val responses: Array<out SingleResp> = basicResp.responses
                if (responses.isEmpty()) return OcspResult(OcspStatus.UNKNOWN, "No responses in OCSP reply")

                val single = responses[0]
                val certStatus = single.certStatus
                return when {
                    certStatus == org.bouncycastle.cert.ocsp.UnknownStatus.INSTANCE -> OcspResult(OcspStatus.UNKNOWN, "Unknown")
                    certStatus is org.bouncycastle.cert.ocsp.RevokedStatus -> {
                        val rs = certStatus as org.bouncycastle.cert.ocsp.RevokedStatus
                        val revTime = rs.revocationTime
                        OcspResult(OcspStatus.REVOKED, "Revoked at $revTime")
                    }
                    else -> OcspResult(OcspStatus.GOOD, null)
                }
            }
            else -> return OcspResult(OcspStatus.ERROR, "OCSP responder returned status ${ocspResp.status}")
        }
    }
}
