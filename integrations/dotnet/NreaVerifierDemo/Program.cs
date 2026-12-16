// Demo CLI for Nrea.Verifier.NreaVerifier (manifest integrity verification).
// Usage: dotnet run --project NreaVerifierDemo -- <artifact-dir> [--require-signature] [--json]
//
// Note: .NET has no built-in Ed25519 API, so this demo verifies manifest/file integrity and
// the signature envelope's manifest_sha256 against canonical manifest bytes, but does not
// perform Ed25519 verification. For signature authenticity use the NREA CLI
// (`nrea verify --public-key ...`) or the JavaScript verifier, or pass an ed25519Verifier
// callback to NreaVerifier.VerifyManifest (the callback receives canonical manifest bytes).

using System;
using System.Text.Json;
using Nrea.Verifier;

namespace NreaVerifierDemo
{
    internal static class Program
    {
        private static int Main(string[] args)
        {
            string? dir = null;
            bool requireSignature = false;
            bool json = false;
            string? publicKey = null;

            for (int i = 0; i < args.Length; i++)
            {
                switch (args[i])
                {
                    case "-h":
                    case "--help":
                        Console.WriteLine("Usage: NreaVerifierDemo <artifact-dir> [--require-signature] [--json]");
                        return 0;
                    case "--require-signature":
                        requireSignature = true;
                        break;
                    case "--json":
                        json = true;
                        break;
                    case "--public-key":
                        if (i + 1 >= args.Length)
                        {
                            Console.Error.WriteLine("error: missing value for --public-key");
                            return 2;
                        }
                        publicKey = args[++i];
                        break;
                    default:
                        if (args[i].StartsWith("-", StringComparison.Ordinal))
                        {
                            Console.Error.WriteLine("error: unknown option: " + args[i]);
                            return 2;
                        }
                        if (dir != null)
                        {
                            Console.Error.WriteLine("error: unexpected argument: " + args[i]);
                            return 2;
                        }
                        dir = args[i];
                        break;
                }
            }

            if (dir == null)
            {
                Console.Error.WriteLine("error: missing <artifact-dir>");
                return 2;
            }

            NreaVerificationResult result;
            try
            {
                result = NreaVerifier.VerifyManifest(dir, publicKey, requireSignature);
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine("error: " + ex.Message);
                return 2;
            }

            if (json)
            {
                Console.WriteLine(JsonSerializer.Serialize(result, new JsonSerializerOptions { WriteIndented = true }));
            }
            else
            {
                Console.WriteLine(
                    "verify '" + dir + "': " + (result.Ok ? "OK" : "FAILED") +
                    " (expected " + result.FilesExpected +
                    ", verified " + result.FilesVerified +
                    ", missing " + result.FilesMissing +
                    ", modified " + result.FilesModified +
                    ", unexpected " + result.FilesUnexpected +
                    ", signature present: " + (result.SignaturePresent ? "yes" : "no") + ")");
                foreach (var issue in result.Issues)
                {
                    Console.WriteLine("  [" + issue.Kind + "] " + issue.Path + ": " + issue.Detail);
                }
                foreach (var note in result.Notes)
                {
                    Console.WriteLine("  note: " + note);
                }
            }
            return result.Ok ? 0 : 1;
        }
    }
}
