namespace Frends.Soltak.NordeaSecureEnvelope
{
    /// <summary>Input parameters for signing a Nordea Secure Envelope ApplicationRequest.</summary>
    public class Input
    {
        /// <summary>Path to the .p12 certificate file used for signing.</summary>
        public string P12Path { get; set; }

        /// <summary>Password for the .p12 certificate.</summary>
        public string P12Password { get; set; }

        /// <summary>Sender ID from the Nordea agreement (transmitted as CustomerId in the XML envelope).</summary>
        public string SenderId { get; set; }

        /// <summary>Signer ID from the Nordea agreement (transmitted as TargetId in the XML envelope).</summary>
        public string SignerId { get; set; }

        /// <summary>Software ID identifying your application.</summary>
        public string SoftwareId { get; set; }

        /// <summary>Optional unique execution serial number for this request.</summary>
        public string? ExecutionSerial { get; set; }

        /// <summary>Environment — typically "PRODUCTION" or "TEST".</summary>
        public string Environment { get; set; }

        /// <summary>File type, e.g. "pain.001.001.03".</summary>
        public string FileType { get; set; }

        /// <summary>Full path to the input file to be embedded as the payload.</summary>
        public string InputPath { get; set; }

        /// <summary>Full path where the signed XML output should be saved.</summary>
        public string OutputPath { get; set; }
    }
}
