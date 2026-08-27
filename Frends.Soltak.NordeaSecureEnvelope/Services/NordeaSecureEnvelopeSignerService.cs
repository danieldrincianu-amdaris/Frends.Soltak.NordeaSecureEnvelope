using System.Security.Cryptography.X509Certificates;
using System.Security.Cryptography.Xml;
using System.Xml;

namespace Frends.Soltak.NordeaSecureEnvelope.Services
{
    internal static class NordeaSecureEnvelopeSignerService
    {
        private const string ApplicationRequestNamespace = "http://bxd.fi/xmldata/";

        /// <summary>
        /// Builds an ApplicationRequest XML envelope, embeds the payload as Base64 content,
        /// signs it with an enveloped XMLDSig signature, and writes the result to <paramref name="outputPath"/>.
        /// </summary>
        internal static void CreateSignedApplicationRequest(
            string p12Path,
            string p12Password,
            string senderId,
            string signerId,
            string softwareId,
            string environment,
            string fileType,
            string inputPath,
            string outputPath)
        {
            var cert = LoadCertificate(p12Path, p12Password);

            if (!File.Exists(inputPath))
                throw new FileNotFoundException("Input file not found.", inputPath);

            byte[] payloadBytes = File.ReadAllBytes(inputPath);

            var xmlDoc = BuildApplicationRequestXml(
                senderId, signerId, softwareId, environment, fileType, payloadBytes);

            SignXmlDocument(xmlDoc, cert);

            Directory.CreateDirectory(Path.GetDirectoryName(outputPath)!);
            xmlDoc.Save(outputPath);
        }

        /// <summary>
        /// Verifies the XMLDSig signature of a signed ApplicationRequest and returns the decoded payload.
        /// </summary>
        /// <returns>A tuple of (isValid, payload bytes, signer certificate).</returns>
        internal static (bool isValid, byte[] payload, X509Certificate2? signerCert)
            VerifyAndUnwrapApplicationRequest(string signedXmlPath)
        {
            var xmlDoc = new XmlDocument { PreserveWhitespace = true };
            xmlDoc.Load(signedXmlPath);

            var signatureNode = GetSignatureNode(xmlDoc);
            var signedXml = new SignedXml(xmlDoc);
            signedXml.LoadXml(signatureNode);

            var signerCert = ExtractSignerCertificate(signedXml);
            bool isValid = VerifySignature(signedXml, signerCert);
            byte[] payload = ExtractPayload(xmlDoc);

            return (isValid, payload, signerCert);
        }

        // -----------------------------------------------------------------------
        // Private helpers
        // -----------------------------------------------------------------------

        private static X509Certificate2 LoadCertificate(string p12Path, string p12Password)
        {
            var cert = new X509Certificate2(
                p12Path,
                p12Password,
                X509KeyStorageFlags.Exportable | X509KeyStorageFlags.MachineKeySet);

            if (!cert.HasPrivateKey)
                throw new InvalidOperationException("The certificate does not contain a private key.");

            return cert;
        }

        private static XmlDocument BuildApplicationRequestXml(
            string senderId,
            string signerId,
            string softwareId,
            string environment,
            string fileType,
            byte[] payloadBytes)
        {
            // Build with indentation so the saved file is human-readable.
            // The whitespace text nodes must exist before signing so that the
            // canonical form is consistent between sign and verify.
            var sb = new System.Text.StringBuilder();
            var writerSettings = new XmlWriterSettings
            {
                Indent = true,
                IndentChars = "  ",
                OmitXmlDeclaration = true
            };

            using (var writer = XmlWriter.Create(sb, writerSettings))
            {
                writer.WriteStartElement("ApplicationRequest", ApplicationRequestNamespace);
                writer.WriteElementString("CustomerId", ApplicationRequestNamespace, senderId);
                writer.WriteElementString("Command",     ApplicationRequestNamespace, "UploadFile");
                writer.WriteElementString("Timestamp",   ApplicationRequestNamespace, XmlConvert.ToString(DateTimeOffset.UtcNow));
                writer.WriteElementString("Environment", ApplicationRequestNamespace, environment);
                writer.WriteElementString("TargetId",    ApplicationRequestNamespace, signerId);
                writer.WriteElementString("SoftwareId",  ApplicationRequestNamespace, softwareId);
                writer.WriteElementString("FileType",    ApplicationRequestNamespace, fileType);
                writer.WriteElementString("Content",     ApplicationRequestNamespace, Convert.ToBase64String(payloadBytes));
                writer.WriteEndElement();
            }

            var xmlDoc = new XmlDocument { PreserveWhitespace = true };
            xmlDoc.LoadXml(sb.ToString());
            return xmlDoc;
        }

        private static void SignXmlDocument(XmlDocument xmlDoc, X509Certificate2 cert)
        {
            var privateKey = cert.GetRSAPrivateKey()
                ?? throw new InvalidOperationException("Unable to retrieve RSA private key from the certificate.");

            var signedXml = new SignedXml(xmlDoc) { SigningKey = privateKey };

            // Nordea requirement: canonicalization with comments
            signedXml.SignedInfo.CanonicalizationMethod =
                "http://www.w3.org/TR/2001/REC-xml-c14n-20010315#WithComments";

            signedXml.SignedInfo.SignatureMethod =
                "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256";

            // Sign the entire document using an enveloped transform
            var reference = new Reference { Uri = "" };
            reference.AddTransform(new XmlDsigEnvelopedSignatureTransform());
            reference.DigestMethod = "http://www.w3.org/2001/04/xmlenc#sha256";
            signedXml.AddReference(reference);

            // Embed the signing certificate in KeyInfo
            var keyInfo = new KeyInfo();
            var x509Data = new KeyInfoX509Data(cert);
            x509Data.AddIssuerSerial(cert.Issuer, cert.SerialNumber);
            keyInfo.AddClause(x509Data);
            signedXml.KeyInfo = keyInfo;

            signedXml.ComputeSignature();
            xmlDoc.DocumentElement!.AppendChild(xmlDoc.ImportNode(signedXml.GetXml(), true));
        }

        private static XmlElement GetSignatureNode(XmlDocument xmlDoc)
        {
            var nsMgr = new XmlNamespaceManager(xmlDoc.NameTable);
            nsMgr.AddNamespace("ds", "http://www.w3.org/2000/09/xmldsig#");

            return (XmlElement?)xmlDoc.SelectSingleNode("//ds:Signature", nsMgr)
                ?? throw new InvalidOperationException("No <Signature> element found in the document.");
        }

        private static X509Certificate2? ExtractSignerCertificate(SignedXml signedXml)
        {
            foreach (KeyInfoClause clause in signedXml.KeyInfo)
                if (clause is KeyInfoX509Data x509Data && x509Data.Certificates != null)
                    foreach (var cert in x509Data.Certificates)
                        if (cert is X509Certificate2 x509Cert)
                            return x509Cert;

            return null;
        }

        private static bool VerifySignature(SignedXml signedXml, X509Certificate2? signerCert)
        {
            if (signerCert != null)
            {
                using var rsa = signerCert.GetRSAPublicKey();
                if (rsa != null)
                    return signedXml.CheckSignature(rsa);
            }

            return signedXml.CheckSignature();
        }

        private static byte[] ExtractPayload(XmlDocument xmlDoc)
        {
            var contentNode = xmlDoc.SelectSingleNode("//*[local-name()='Content']")
                ?? throw new InvalidOperationException("<Content> element not found in the document.");

            return Convert.FromBase64String(contentNode.InnerText);
        }
    }
}
