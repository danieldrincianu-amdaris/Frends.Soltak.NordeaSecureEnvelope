namespace Frends.Soltak.NordeaSecureEnvelope
{
    /// <summary>Result returned after signing or unwrapping a Nordea Secure Envelope.</summary>
    public class Output
    {
        /// <summary>Full path to the output file produced by the task.</summary>
        public string OutputPath { get; set; }
    }
}
