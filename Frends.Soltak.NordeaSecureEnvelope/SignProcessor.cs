using System.IO.Compression;
using System.Xml;
using Frends.Soltak.NordeaSecureEnvelope.Services;

namespace Frends.Soltak.NordeaSecureEnvelope
{
    public class SignProcessor
    {
        /// <summary>
        /// Signs a file, wraps it in a Nordea ApplicationRequest XML envelope, and saves the signed result.
        /// </summary>
        /// <param name="input">Task input parameters.</param>
        /// <returns>A result object containing the path to the signed output file.</returns>
        public static Output SignXML(Input input)
        {
            NordeaSecureEnvelopeSignerService.CreateSignedApplicationRequest(
                p12Path: input.P12Path,
                p12Password: input.P12Password,
                senderId: input.SenderId,
                signerId: input.SignerId,
                softwareId: input.SoftwareId,
                environment: input.Environment,
                fileType: input.FileType,
                inputPath: input.InputPath,
                outputPath: input.OutputPath
            );

            return new Output { OutputPath = input.OutputPath };
        }

        /// <summary>
        /// Verifies the XMLDSig signature of a Nordea ApplicationRequest and extracts the payload.
        /// </summary>
        /// <param name="input">Task input parameters.</param>
        /// <returns>A result object containing the path to the extracted payload file.</returns>
        public static Output VerifySignAndUnwrap(InputUnwrap input)
        {
            var xmlDoc = new XmlDocument();
            xmlDoc.Load(input.InputPath);

            var nsmgr = new XmlNamespaceManager(xmlDoc.NameTable);
            nsmgr.AddNamespace("ns", "http://bxd.fi/xmldata/");

            var compressedNode = xmlDoc.SelectSingleNode("//ns:Compressed", nsmgr);
            bool isCompressed = compressedNode?.InnerText.Equals("true", StringComparison.OrdinalIgnoreCase) == true;

            var (isValid, payload, signerCert) =
                NordeaSecureEnvelopeSignerService.VerifyAndUnwrapApplicationRequest(input.InputPath);

            Console.WriteLine($"Signature valid: {isValid}");
            if (signerCert != null)
                Console.WriteLine($"Signed by: {signerCert.Subject}");

            if (isCompressed)
            {
                Console.WriteLine("Content is compressed — decompressing...");
                payload = DecompressGzip(payload);
            }

            File.WriteAllBytes(input.OutputPath, FormatXmlIfPossible(payload));
            Console.WriteLine($"Payload extracted and saved to: {input.OutputPath}");

            return new Output { OutputPath = input.OutputPath };
        }

        private static byte[] DecompressGzip(byte[] gzipData)
        {
            using var inputStream = new MemoryStream(gzipData);
            using var gzipStream = new GZipStream(inputStream, CompressionMode.Decompress);
            using var outputStream = new MemoryStream();
            gzipStream.CopyTo(outputStream);
            return outputStream.ToArray();
        }

        private static byte[] FormatXmlIfPossible(byte[] data)
        {
            try
            {
                var xmlDoc = new XmlDocument();
                xmlDoc.LoadXml(System.Text.Encoding.UTF8.GetString(data));

                using var ms = new MemoryStream();
                using var writer = new XmlTextWriter(ms, System.Text.Encoding.UTF8)
                {
                    Formatting = Formatting.Indented,
                    IndentChar = ' ',
                    Indentation = 2
                };
                xmlDoc.WriteContentTo(writer);
                writer.Flush();
                return ms.ToArray();
            }
            catch
            {
                // Not XML — return the original bytes unchanged
                return data;
            }
        }
    }
}
