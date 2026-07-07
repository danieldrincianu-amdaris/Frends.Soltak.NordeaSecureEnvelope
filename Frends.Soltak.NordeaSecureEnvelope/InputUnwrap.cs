namespace Frends.Soltak.NordeaSecureEnvelope
{
    /// <summary>Input parameters for verifying and unwrapping a signed ApplicationRequest.</summary>
    public class InputUnwrap
    {
        /// <summary>Full path to the signed XML file to verify and unwrap.</summary>
        public string InputPath { get; set; }

        /// <summary>Full path where the extracted payload should be saved.</summary>
        public string OutputPath { get; set; }
    }
}
