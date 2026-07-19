package com.example.pdftool.sign

import com.tom_roush.pdfbox.pdmodel.interactive.digitalsignature.PDSignature
import org.bouncycastle.cert.X509CertificateHolder
import org.bouncycastle.cms.CMSSignedData
import org.bouncycastle.cms.SignerInformation
import org.bouncycastle.cms.SignerInformationStore
import org.bouncycastle.cms.jcajce.JcaSimpleSignerInfoVerifierBuilder
import org.bouncycastle.jce.provider.BouncyCastleProvider
import org.bouncycastle.cms.CMSProcessableByteArray
import java.io.ByteArrayInputStream
import java.io.File
import java.security.Security
import java.security.cert.*
import javax.net.ssl.TrustManagerFactory
import javax.net.ssl.X509TrustManager

data class SignatureVerificationResult(
    val signatureName: String?,
    val coversWholeDocument: Boolean,
    val signatureValid: Boolean,
    val signerCert: X509Certificate?,
    val chainValid: Boolean,
    val ocspStatus: OcspStatus = OcspStatus.NOT_CHECKED,
    val error: String? = null
)

enum class OcspStatus { NOT_CHECKED, GOOD, REVOKED, UNKNOWN, ERROR }

object SignatureVerifier {
    init {
        if (Security.getProvider(BouncyCastleProvider.PROVIDER_NAME) == null) {
            Security.addProvider(BouncyCastleProvider())
        }
    }

    fun listSignatures(document: org.apache.pdfbox.pdmodel.PDDocument): List<PDSignature> {
        // Note: PDFBox-Android package uses com.tom_roush.pdfbox.pdmodel.PDDocument; in runtime we'll pass that in.
        return document.signatureDictionaries
    }

    fun verifySignature(originalPdfFile: File, sig: PDSignature, checkOcspOnline: Boolean = false, ocspTimeoutMs: Int = 10000): SignatureVerificationResult {
        try {
            val fileBytes = originalPdfFile.readBytes()

            val byteRange = sig.byteRange ?: throw IllegalStateException("PDSignature byteRange missing")
            if (byteRange.size < 4) throw IllegalStateException("Unexpected byteRange: ${byteRange.contentToString()}")

            val off0 = byteRange[0]
            val len0 = byteRange[1]
            val off1 = byteRange[2]
            val len1 = byteRange[3]

            val signedLen = len0 + len1
            val signedContent = ByteArray(signedLen)
            System.arraycopy(fileBytes, off0, signedContent, 0, len0)
            System.arraycopy(fileBytes, off1, signedContent, len0, len1)

            val sigContents = sig.contents ?: throw IllegalStateException("Signature contents missing")

            val cmsProcessable = CMSProcessableByteArray(signedContent)
            val cms = CMSSignedData(cmsProcessable, sigContents)

            val signers: SignerInformationStore = cms.signerInfos
            val signerIterator = signers.signers.iterator()
            if (!signerIterator.hasNext()) throw IllegalStateException("No signer information found in CMS")

            val signer: SignerInformation = signerIterator.next()

            val certs = cms.certificates
            val certMatches = certs.getMatches(signer.sid)
            if (certMatches.isEmpty()) throw IllegalStateException("No matching signer certificate found in CMS")
            val certHolder = certMatches.iterator().next() as X509CertificateHolder
            val cf = CertificateFactory.getInstance("X.509")
            val signerCert = cf.generateCertificate(ByteArrayInputStream(certHolder.encoded)) as X509Certificate

            val verifier = JcaSimpleSignerInfoVerifierBuilder().build(signerCert)
            val signatureValid = signer.verify(verifier)

            val chainValid = try {
                validateCertificateChain(signerCert, certs)
            } catch (e: Exception) {
                false
            }

            var ocspStatus = OcspStatus.NOT_CHECKED
            if (checkOcspOnline) {
                try {
                    val issuerHolder = findIssuerHolder(certHolder, certs)
                    val issuerCert = issuerHolder?.let { cf.generateCertificate(ByteArrayInputStream(it.encoded)) as X509Certificate }
                    val ocspUrl = findOcspUrlFromCert(certHolder)
                    if (ocspUrl != null && issuerCert != null) {
                        val ocspRes = OcspClient.checkOcsp(ocspUrl, signerCert, issuerCert, timeoutMs = ocspTimeoutMs)
                        ocspStatus = when (ocspRes.status) {
                            OcspClient.OcspStatus.GOOD -> OcspStatus.GOOD
                            OcspClient.OcspStatus.REVOKED -> OcspStatus.REVOKED
                            OcspClient.OcspStatus.UNKNOWN -> OcspStatus.UNKNOWN
                            OcspClient.OcspStatus.ERROR -> OcspStatus.ERROR
                        }
                    } else {
                        ocspStatus = OcspStatus.UNKNOWN
                    }
                } catch (e: Exception) {
                    ocspStatus = OcspStatus.ERROR
                }
            }

            return SignatureVerificationResult(sig.name, sig.byteRange?.isNotEmpty() == true, signatureValid, signerCert, chainValid, ocspStatus, null)
        } catch (e: Exception) {
            return SignatureVerificationResult(sig.name, false, false, null, false, OcspStatus.ERROR, e.message)
        }
    }

    private fun findIssuerHolder(signerHolder: X509CertificateHolder, certStore: org.bouncycastle.util.Store): X509CertificateHolder? {
        val all = certStore.getMatches(null)
        val it = all.iterator()
        while (it.hasNext()) {
            val candidate = it.next() as X509CertificateHolder
            if (candidate.subject == signerHolder.issuer) {
                return candidate
            }
        }
        return null
    }

    private fun findOcspUrlFromCert(holder: X509CertificateHolder): String? {
        try {
            val aia = holder.extensions.getExtension(org.bouncycastle.asn1.x509.Extension.authorityInfoAccess)
            if (aia != null) {
                val aiaObj = org.bouncycastle.asn1.x509.AuthorityInformationAccess.getInstance(aia.parsedValue)
                val accessDescriptions = aiaObj.getAccessDescriptions()
                for (ad in accessDescriptions) {
                    val accessMethod = ad.accessMethod
                    if (accessMethod.equals(org.bouncycastle.asn1.x509.AccessDescription.id_ad_ocsp)) {
                        val accessLocation = ad.accessLocation
                        val name = accessLocation.name
                        val uri = name.toString()
                        if (uri.startsWith("http")) return uri
                    }
                }
            }
        } catch (_: Exception) {
        }
        return null
    }

    private fun validateCertificateChain(signerCert: X509Certificate, certStore: org.bouncycastle.util.Store): Boolean {
        val certs = mutableListOf<X509Certificate>()
        val cf = CertificateFactory.getInstance("X.509")
        val certHolders = certStore.getMatches(null)
        val it = certHolders.iterator()
        while (it.hasNext()) {
            val holder = it.next() as X509CertificateHolder
            val cert = cf.generateCertificate(ByteArrayInputStream(holder.encoded)) as X509Certificate
            certs.add(cert)
        }

        val certPathList = mutableListOf<X509Certificate>()
        certPathList.add(signerCert)
        for (c in certs) {
            if (c == signerCert) continue
            certPathList.add(c)
        }
        val certPath = cf.generateCertPath(certPathList)

        val tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm())
        tmf.init(null as KeyStore?)
        val tms = tmf.trustManagers
        val acceptedIssuers: Array<X509Certificate> = when {
            tms.isNotEmpty() && tms[0] is X509TrustManager -> (tms[0] as X509TrustManager).acceptedIssuers
            else -> emptyArray()
        }
        val trustAnchors = HashSet<TrustAnchor>()
        for (ti in acceptedIssuers) {
            trustAnchors.add(TrustAnchor(ti, null))
        }
        if (trustAnchors.isEmpty()) {
            try {
                val ks = KeyStore.getInstance("AndroidCAStore")
                ks.load(null)
                val aliases = ks.aliases()
                while (aliases.hasMoreElements()) {
                    val alias = aliases.nextElement()
                    val cert = ks.getCertificate(alias)
                    if (cert is X509Certificate) {
                        trustAnchors.add(TrustAnchor(cert, null))
                    }
                }
            } catch (_: Exception) {
            }
        }

        val params = PKIXParameters(trustAnchors)
        params.isRevocationEnabled = false

        val validator = CertPathValidator.getInstance("PKIX")
        validator.validate(certPath, params)
        return true
    }
}
